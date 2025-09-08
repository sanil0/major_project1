#!/usr/bin/env python3
"""
DDoS Guard Service API
Multi-tenant API for DDoS protection as a service
"""

from flask import Flask, request, jsonify, abort
from flask_cors import CORS
import os
import json
import time
from datetime import datetime, timezone
import hashlib
import hmac
from functools import wraps
from typing import Dict, List, Optional
import logging

# Import your existing DDoS Guard components
from ddos_guard.utils import SharedState, log_info
from ddos_guard.multi_target_config import MultiTargetConfigManager
from ddos_guard.config import DETECTION_THRESHOLDS

app = Flask(__name__)
CORS(app)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In-memory storage (use PostgreSQL in production)
customers = {}
api_keys = {}
protection_stats = {}

class Customer:
    def __init__(self, customer_id: str, name: str, email: str):
        self.id = customer_id
        self.name = name
        self.email = email
        self.created_at = datetime.now(timezone.utc)
        self.targets = []
        self.api_key = self.generate_api_key()
        
    def generate_api_key(self) -> str:
        """Generate secure API key for customer"""
        raw_key = f"{self.id}:{self.email}:{time.time()}"
        return f"dg_{hashlib.sha256(raw_key.encode()).hexdigest()[:32]}"

class ProtectionTarget:
    def __init__(self, target_id: str, customer_id: str, name: str, domain: str, 
                 aws_config: Dict, protection_rules: Dict):
        self.id = target_id
        self.customer_id = customer_id
        self.name = name
        self.domain = domain
        self.aws_config = aws_config
        self.protection_rules = protection_rules
        self.created_at = datetime.now(timezone.utc)
        self.enabled = True
        self.stats = {
            "requests_today": 0,
            "attacks_blocked": 0,
            "last_attack": None,
            "uptime": 100.0
        }

def require_api_key(f):
    """Decorator to require valid API key"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        if not api_key:
            abort(401, description="API key required")
        
        customer = api_keys.get(api_key)
        if not customer:
            abort(401, description="Invalid API key")
        
        # Add customer to request context
        request.customer = customer
        return f(*args, **kwargs)
    
    return decorated_function

def validate_webhook_signature(payload: bytes, signature: str, secret: str) -> bool:
    """Validate webhook signature"""
    expected_signature = hmac.new(
        secret.encode(), payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(f"sha256={expected_signature}", signature)

# === CUSTOMER MANAGEMENT API ===

@app.route('/api/v1/customers', methods=['POST'])
def create_customer():
    """Create new customer account"""
    data = request.get_json()
    
    customer_id = f"cust_{int(time.time())}"
    customer = Customer(
        customer_id=customer_id,
        name=data['name'],
        email=data['email']
    )
    
    customers[customer_id] = customer
    api_keys[customer.api_key] = customer
    
    return jsonify({
        "status": "created",
        "customer_id": customer_id,
        "api_key": customer.api_key
    }), 201

@app.route('/api/v1/customers/<customer_id>', methods=['GET'])
@require_api_key
def get_customer(customer_id):
    """Get customer information"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    customer = request.customer
    return jsonify({
        "id": customer.id,
        "name": customer.name,
        "email": customer.email,
        "plan": customer.plan,
        "created_at": customer.created_at.isoformat(),
        "targets_count": len(customer.targets)
    })

# === TARGET MANAGEMENT API ===

@app.route('/api/v1/customers/<customer_id>/targets', methods=['POST'])
@require_api_key
def add_protection_target(customer_id):
    """Add new protection target"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    data = request.get_json()
    
    # Validate required fields
    required_fields = ['name', 'domain', 'aws_config']
    for field in required_fields:
        if field not in data:
            abort(400, description=f"Missing required field: {field}")
    
    target_id = f"target_{int(time.time())}"
    target = ProtectionTarget(
        target_id=target_id,
        customer_id=customer_id,
        name=data['name'],
        domain=data['domain'],
        aws_config=data['aws_config'],
        protection_rules=data.get('protection_rules', {
            "rate_limit": 100,
            "geo_block": [],
            "custom_rules": []
        })
    )
    
    # Add to customer's targets
    request.customer.targets.append(target)
    
    # Initialize protection (integrate with your existing DDoS Guard)
    try:
        config_manager = MultiTargetConfigManager()
        # Add target to config manager
        log_info(f"Added protection target: {target.name} for customer {customer_id}")
    except Exception as e:
        logger.error(f"Failed to initialize protection: {e}")
    
    return jsonify({
        "status": "created",
        "target_id": target_id,
        "name": target.name,
        "domain": target.domain,
        "protection_enabled": True
    }), 201

@app.route('/api/v1/customers/<customer_id>/targets', methods=['GET'])
@require_api_key
def list_targets(customer_id):
    """List customer's protection targets"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    targets = []
    for target in request.customer.targets:
        targets.append({
            "id": target.id,
            "name": target.name,
            "domain": target.domain,
            "enabled": target.enabled,
            "created_at": target.created_at.isoformat(),
            "stats": target.stats
        })
    
    return jsonify({"targets": targets})

@app.route('/api/v1/customers/<customer_id>/targets/<target_id>', methods=['DELETE'])
@require_api_key
def remove_target(customer_id, target_id):
    """Remove protection target"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    # Find and remove target
    customer = request.customer
    target_index = None
    for i, target in enumerate(customer.targets):
        if target.id == target_id:
            target_index = i
            break
    
    if target_index is None:
        abort(404, description="Target not found")
    
    removed_target = customer.targets.pop(target_index)
    log_info(f"Removed protection target: {removed_target.name}")
    
    return jsonify({"status": "deleted", "target_id": target_id})

# === PROTECTION API ===

@app.route('/api/v1/check', methods=['POST'])
@require_api_key
def check_request():
    """Check if request should be blocked"""
    data = request.get_json()
    
    client_ip = data.get('client_ip')
    user_agent = data.get('user_agent', '')
    domain = data.get('domain')
    path = data.get('path', '/')
    method = data.get('method', 'GET')
    
    if not client_ip or not domain:
        abort(400, description="client_ip and domain are required")
    
    # Find target configuration
    target = None
    for t in request.customer.targets:
        if t.domain == domain:
            target = t
            break
    
    if not target:
        return jsonify({
            "blocked": False,
            "reason": "Domain not configured for protection"
        })
    
    # Apply protection rules
    blocked = False
    reason = None
    
    # Check rate limiting (simplified example)
    current_minute = int(time.time() // 60)
    key = f"rate:{client_ip}:{current_minute}"
    
    # In production, use Redis for rate limiting
    # For now, simple in-memory check
    if client_ip in protection_stats:
        if protection_stats[client_ip].get('requests', 0) > target.protection_rules.get('rate_limit', 100):
            blocked = True
            reason = "Rate limit exceeded"
    
    # Check geographic blocking
    geo_blocked_countries = target.protection_rules.get('geo_block', [])
    if geo_blocked_countries:
        # In production, use IP geolocation service
        # For demo, block if IP starts with certain patterns
        for country_code in geo_blocked_countries:
            if country_code == 'CN' and client_ip.startswith('203.'):
                blocked = True
                reason = f"Geographic blocking: {country_code}"
    
    # Update stats
    if client_ip not in protection_stats:
        protection_stats[client_ip] = {'requests': 0}
    protection_stats[client_ip]['requests'] += 1
    
    # Update target stats
    target.stats['requests_today'] += 1
    if blocked:
        target.stats['attacks_blocked'] += 1
        target.stats['last_attack'] = datetime.now(timezone.utc).isoformat()
    
    return jsonify({
        "blocked": blocked,
        "reason": reason,
        "client_ip": client_ip,
        "timestamp": datetime.now(timezone.utc).isoformat()
    })

@app.route('/api/v1/customers/<customer_id>/metrics', methods=['GET'])
@require_api_key
def get_metrics(customer_id):
    """Get customer metrics and statistics"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    # Aggregate metrics across all targets
    total_requests = 0
    total_attacks_blocked = 0
    targets_count = len(request.customer.targets)
    
    recent_threats = []
    
    for target in request.customer.targets:
        total_requests += target.stats['requests_today']
        total_attacks_blocked += target.stats['attacks_blocked']
        
        if target.stats['last_attack']:
            recent_threats.append({
                "target": target.name,
                "domain": target.domain,
                "last_attack": target.stats['last_attack'],
                "blocked_count": target.stats['attacks_blocked']
            })
    
    return jsonify({
        "requests_today": total_requests,
        "attacks_blocked": total_attacks_blocked,
        "uptime": 99.9,  # Calculate from service monitoring
        "targets_protected": targets_count,
        "recent_threats": recent_threats[-10:]  # Last 10 threats
    })

# === WEBHOOK API ===

@app.route('/api/v1/customers/<customer_id>/webhooks', methods=['POST'])
@require_api_key
def configure_webhook(customer_id):
    """Configure webhook for attack notifications"""
    if request.customer.id != customer_id:
        abort(403, description="Access denied")
    
    data = request.get_json()
    webhook_url = data.get('webhook_url')
    events = data.get('events', ['attack_detected', 'attack_mitigated'])
    
    if not webhook_url:
        abort(400, description="webhook_url is required")
    
    # Store webhook configuration
    # In production, save to database
    
    return jsonify({
        "status": "configured",
        "webhook_url": webhook_url,
        "events": events
    })

# === STATUS AND HEALTH ===

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0",
        "customers": len(customers),
        "active_protections": sum(len(c.targets) for c in customers.values())
    })

@app.route('/api/v1/status', methods=['GET'])
def service_status():
    """Public service status"""
    return jsonify({
        "service": "DDoS Guard Protection Service",
        "status": "operational",
        "uptime": "99.9%",
        "protected_domains": sum(len(c.targets) for c in customers.values()),
        "attacks_blocked_today": sum(
            sum(t.stats['attacks_blocked'] for t in c.targets)
            for c in customers.values()
        )
    })

if __name__ == '__main__':
    print("🛡️ Starting DDoS Guard Protection Service...")
    print("📍 Multi-tenant API for DDoS protection")
    print("🔗 Access API at: http://localhost:8000/api/v1/")
    print("📊 Health check: http://localhost:8000/health")
    print("")
    
    app.run(host='0.0.0.0', port=8000, debug=False)
