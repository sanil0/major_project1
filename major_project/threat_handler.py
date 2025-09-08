#!/usr/bin/env python3
"""
Server-side Threat Handler for Ultra-Low Latency DDoS Protection
Handles client-side threat reports and triggers immediate responses

Integrate this with your web application framework (Flask, Django, FastAPI, etc.)
"""

import json
import time
import threading
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
import ipaddress
import boto3
from flask import Flask, request, jsonify, abort

from .utils import log_info, log_warn, log_error, SharedState
from .aws_nacl import NetworkAclManager


@dataclass
class ClientThreat:
    """Client-side threat report"""
    src_ip: str
    threat_type: str
    confidence: float
    timestamp: float
    session_id: str
    user_agent: str
    data: Dict[str, Any]
    immediate_block: bool = False


class ThreatAggregator:
    """
    Aggregates and correlates client-side threat reports
    Prevents false positives and reduces server load
    """
    
    def __init__(self):
        self.ip_threats = defaultdict(list)
        self.session_threats = defaultdict(list)
        self.blocked_ips = set()
        self.whitelist_ips = set(['127.0.0.1', '::1'])  # Always allow localhost
        self.lock = threading.RLock()
        
        # Thresholds for aggregation
        self.min_reports_for_block = 3
        self.min_confidence_for_block = 0.8
        self.honeypot_immediate_block = True
        
        # Cleanup
        self.cleanup_interval = 300  # 5 minutes
        self.max_threat_age = 3600   # 1 hour
        
        # Start cleanup thread
        threading.Thread(target=self._cleanup_loop, daemon=True).start()
    
    def add_client_threats(self, client_ip: str, threats: List[Dict]) -> List[ClientThreat]:
        """Process threats from client-side detection"""
        processed_threats = []
        current_time = time.time()
        
        with self.lock:
            for threat_data in threats:
                threat = ClientThreat(
                    src_ip=client_ip,
                    threat_type=threat_data.get('type', 'unknown'),
                    confidence=threat_data.get('confidence', 0.5),
                    timestamp=threat_data.get('timestamp', current_time) / 1000,  # Convert from JS ms
                    session_id=threat_data.get('session_id', ''),
                    user_agent=threat_data.get('user_agent', ''),
                    data=threat_data.get('data', {}),
                    immediate_block=threat_data.get('immediate_block', False)
                )
                
                # Skip if IP is whitelisted
                if self._is_whitelisted(client_ip):
                    continue
                
                # Add to aggregation
                self.ip_threats[client_ip].append(threat)
                self.session_threats[threat.session_id].append(threat)
                
                processed_threats.append(threat)
        
        return processed_threats
    
    def should_block_ip(self, ip: str) -> tuple[bool, str, float]:
        """Determine if IP should be blocked based on aggregated threats"""
        if self._is_whitelisted(ip):
            return False, "whitelisted", 0.0
        
        if ip in self.blocked_ips:
            return True, "already_blocked", 1.0
        
        with self.lock:
            ip_threat_list = self.ip_threats.get(ip, [])
            if not ip_threat_list:
                return False, "no_threats", 0.0
            
            # Check for immediate block conditions
            for threat in ip_threat_list:
                if threat.immediate_block or threat.threat_type == 'honeypot_triggered':
                    return True, f"immediate_block_{threat.threat_type}", 1.0
            
            # Aggregate confidence scoring
            recent_threats = [
                t for t in ip_threat_list 
                if time.time() - t.timestamp < 300  # Last 5 minutes
            ]
            
            if len(recent_threats) < self.min_reports_for_block:
                return False, "insufficient_reports", 0.0
            
            # Calculate combined confidence
            confidence_scores = [t.confidence for t in recent_threats]
            avg_confidence = sum(confidence_scores) / len(confidence_scores)
            
            # Multi-source boost
            unique_sources = len(set(t.session_id for t in recent_threats))
            if unique_sources > 1:
                avg_confidence += 0.2
            
            # High-frequency boost
            if len(recent_threats) > 10:
                avg_confidence += 0.3
            
            avg_confidence = min(1.0, avg_confidence)
            
            should_block = avg_confidence >= self.min_confidence_for_block
            reason = f"aggregated_confidence_{avg_confidence:.2f}"
            
            return should_block, reason, avg_confidence
    
    def mark_ip_blocked(self, ip: str):
        """Mark IP as blocked"""
        with self.lock:
            self.blocked_ips.add(ip)
    
    def _is_whitelisted(self, ip: str) -> bool:
        """Check if IP is whitelisted"""
        return ip in self.whitelist_ips
    
    def _cleanup_loop(self):
        """Cleanup old threat data"""
        while True:
            try:
                time.sleep(self.cleanup_interval)
                current_time = time.time()
                
                with self.lock:
                    # Clean up old threats
                    for ip in list(self.ip_threats.keys()):
                        self.ip_threats[ip] = [
                            t for t in self.ip_threats[ip]
                            if current_time - t.timestamp < self.max_threat_age
                        ]
                        if not self.ip_threats[ip]:
                            del self.ip_threats[ip]
                    
                    # Clean up old sessions
                    for session_id in list(self.session_threats.keys()):
                        self.session_threats[session_id] = [
                            t for t in self.session_threats[session_id]
                            if current_time - t.timestamp < self.max_threat_age
                        ]
                        if not self.session_threats[session_id]:
                            del self.session_threats[session_id]
                
                log_info(f"Cleaned up old threat data. Active IPs: {len(self.ip_threats)}")
                
            except Exception as e:
                log_error(f"Cleanup loop error: {e}")


class UltraFastThreatHandler:
    """
    Ultra-fast threat handler for immediate response
    Latency target: <50ms response time
    """
    
    def __init__(self, shared_state: SharedState, nacl_manager: NetworkAclManager):
        self.shared_state = shared_state
        self.nacl_manager = nacl_manager
        self.aggregator = ThreatAggregator()
        
        # Performance tracking
        self.request_times = deque(maxlen=1000)
        self.block_actions = []
        
        # Flask app for HTTP endpoints
        self.app = Flask(__name__)
        self._setup_routes()
    
    def _setup_routes(self):
        """Setup Flask routes for threat handling"""
        
        @self.app.route('/api/ddos-threat-report', methods=['POST'])
        def handle_threat_report():
            """Handle client-side threat reports"""
            start_time = time.time()
            
            try:
                # Get client IP
                client_ip = self._get_client_ip(request)
                
                # Parse request data
                data = request.get_json()
                if not data or 'threats' not in data:
                    abort(400, 'Invalid threat report format')
                
                threats = data['threats']
                client_info = data.get('client_info', {})
                
                log_info(f"Received {len(threats)} threat reports from {client_ip}")
                
                # Process threats
                processed_threats = self.aggregator.add_client_threats(client_ip, threats)
                
                # Check if IP should be blocked
                should_block, reason, confidence = self.aggregator.should_block_ip(client_ip)
                
                response_data = {
                    'status': 'received',
                    'processed_threats': len(processed_threats),
                    'action_taken': 'none',
                    'processing_time_ms': int((time.time() - start_time) * 1000)
                }
                
                if should_block:
                    # Trigger immediate blocking
                    block_success = self._trigger_immediate_block(client_ip, reason, confidence)
                    
                    response_data['action_taken'] = 'blocked' if block_success else 'block_failed'
                    response_data['block_reason'] = reason
                    response_data['confidence'] = confidence
                    
                    log_warn(f"BLOCKED IP: {client_ip} - {reason} (confidence: {confidence:.2f})")
                
                # Track performance
                processing_time = time.time() - start_time
                self.request_times.append(processing_time * 1000)  # Convert to ms
                
                return jsonify(response_data)
                
            except Exception as e:
                log_error(f"Error handling threat report: {e}")
                return jsonify({
                    'status': 'error',
                    'error': str(e),
                    'processing_time_ms': int((time.time() - start_time) * 1000)
                }), 500
        
        @self.app.route('/api/immediate-block', methods=['POST'])
        def handle_immediate_block():
            """Handle immediate block requests from client"""
            start_time = time.time()
            
            try:
                client_ip = self._get_client_ip(request)
                data = request.get_json()
                
                reason = data.get('reason', 'client_requested_block')
                confidence = 1.0  # Immediate blocks have high confidence
                
                block_success = self._trigger_immediate_block(client_ip, reason, confidence)
                
                return jsonify({
                    'status': 'blocked' if block_success else 'failed',
                    'reason': reason,
                    'processing_time_ms': int((time.time() - start_time) * 1000)
                })
                
            except Exception as e:
                log_error(f"Error handling immediate block: {e}")
                return jsonify({'status': 'error', 'error': str(e)}), 500
        
        @self.app.route('/api/threat-stats', methods=['GET'])
        def get_threat_stats():
            """Get threat handling statistics"""
            with self.aggregator.lock:
                stats = {
                    'active_threatened_ips': len(self.aggregator.ip_threats),
                    'blocked_ips': len(self.aggregator.blocked_ips),
                    'total_sessions': len(self.aggregator.session_threats),
                    'avg_response_time_ms': sum(self.request_times) / len(self.request_times) if self.request_times else 0,
                    'recent_blocks': len([b for b in self.block_actions if time.time() - b.get('timestamp', 0) < 300]),
                    'performance': {
                        'p95_response_time_ms': sorted(self.request_times)[int(len(self.request_times) * 0.95)] if self.request_times else 0,
                        'total_requests': len(self.request_times)
                    }
                }
            
            return jsonify(stats)
    
    def _get_client_ip(self, request) -> str:
        """Extract client IP from request"""
        # Check for forwarded headers first
        if 'X-Forwarded-For' in request.headers:
            # Take the first IP in the chain
            forwarded_ips = request.headers['X-Forwarded-For'].split(',')
            return forwarded_ips[0].strip()
        elif 'X-Real-IP' in request.headers:
            return request.headers['X-Real-IP']
        else:
            return request.remote_addr
    
    def _trigger_immediate_block(self, ip: str, reason: str, confidence: float) -> bool:
        """Trigger immediate IP blocking"""
        try:
            # Add to shared state blocked list
            from .utils import BlockRecord
            
            block_record = BlockRecord(
                source_ip=ip,
                first_blocked_at=datetime.now(timezone.utc),
                last_seen_at=datetime.now(timezone.utc),
                packet_rate_per_min=100,  # Estimated based on client reports
                bytes_per_min=10000,      # Estimated
                reason=reason,
                confidence=confidence,
                source='client_side_detection'
            )
            
            self.shared_state.add_block(block_record)
            
            # Apply NACL block (async for speed)
            threading.Thread(target=self._apply_nacl_block, args=(ip, reason), daemon=True).start()
            
            # Mark as blocked in aggregator
            self.aggregator.mark_ip_blocked(ip)
            
            # Track block action
            self.block_actions.append({
                'ip': ip,
                'reason': reason,
                'confidence': confidence,
                'timestamp': time.time()
            })
            
            return True
            
        except Exception as e:
            log_error(f"Failed to trigger immediate block for {ip}: {e}")
            return False
    
    def _apply_nacl_block(self, ip: str, reason: str):
        """Apply NACL blocking (runs in background thread)"""
        try:
            from .config import MONITORED_PORTS
            
            self.nacl_manager.add_deny(ip, MONITORED_PORTS)
            log_info(f"Applied NACL block for {ip}: {reason}")
            
        except Exception as e:
            log_error(f"Failed to apply NACL block for {ip}: {e}")
    
    def start_server(self, host='127.0.0.1', port=5001, debug=False):
        """Start the threat handler server"""
        log_info(f"Starting Ultra-Fast Threat Handler on {host}:{port}")
        self.app.run(host=host, port=port, debug=debug, threaded=True)
    
    def get_performance_stats(self) -> Dict[str, Any]:
        """Get performance statistics"""
        if not self.request_times:
            return {'avg_response_time_ms': 0, 'total_requests': 0}
        
        times_list = list(self.request_times)
        times_list.sort()
        
        return {
            'avg_response_time_ms': sum(times_list) / len(times_list),
            'p50_response_time_ms': times_list[len(times_list) // 2],
            'p95_response_time_ms': times_list[int(len(times_list) * 0.95)],
            'p99_response_time_ms': times_list[int(len(times_list) * 0.99)],
            'total_requests': len(times_list),
            'blocked_ips_count': len(self.aggregator.blocked_ips),
            'active_threats_count': len(self.aggregator.ip_threats)
        }


def create_threat_handler_app(shared_state: SharedState, nacl_manager: NetworkAclManager) -> Flask:
    """
    Factory function to create threat handler Flask app
    Use this to integrate with your existing web application
    """
    handler = UltraFastThreatHandler(shared_state, nacl_manager)
    return handler.app


# Example integration with existing Flask app
def integrate_with_flask_app(existing_app: Flask, shared_state: SharedState, nacl_manager: NetworkAclManager):
    """
    Integrate threat handling with existing Flask application
    """
    handler = UltraFastThreatHandler(shared_state, nacl_manager)
    
    # Register routes with existing app
    existing_app.register_blueprint(handler.app, url_prefix='/ddos-protection')
    
    return handler


if __name__ == "__main__":
    # Example standalone usage
    from .utils import SharedState
    from .aws_nacl import NetworkAclManager
    
    # Initialize components
    shared_state = SharedState()
    nacl_manager = NetworkAclManager()
    
    # Create and start handler
    handler = UltraFastThreatHandler(shared_state, nacl_manager)
    handler.start_server(host='0.0.0.0', port=5001, debug=True)
