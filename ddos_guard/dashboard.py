#!/usr/bin/env python3
"""
DDoS Guard Dashboard - Web interface for proxy management
Provides real-time monitoring, configuration, and analytics for the reverse proxy
"""

import json
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any

from flask import Flask, jsonify, render_template_string, request, redirect, url_for, flash, session
from werkzeug.security import check_password_hash, generate_password_hash

from .utils import log_info, log_warn, log_error


def create_dashboard_app(proxy_engine) -> Flask:
    """Create Flask dashboard application for proxy monitoring"""
    
    app = Flask(__name__)
    app.secret_key = os.getenv('DASHBOARD_SECRET_KEY', 'ddos-guard-proxy-secret')
    
    # Admin credentials
    ADMIN_USERNAME = os.getenv("DASH_ADMIN_USER", "admin")
    ADMIN_PASSWORD_HASH = os.getenv("DASH_ADMIN_PWHASH") or generate_password_hash(
        os.getenv("DASH_ADMIN_PASS", "ddos123")
    )
    
    def require_auth():
        if 'authenticated' not in session:
            return redirect(url_for('login'))
        return None
    
    @app.route("/login", methods=['GET', 'POST'])
    def login():
        if request.method == 'GET':
            return render_template_string(LOGIN_TEMPLATE)
        
        username = request.form.get('username')
        password = request.form.get('password')
        
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session['authenticated'] = True
            session['username'] = username
            return redirect(url_for('index'))
        else:
            flash('Invalid credentials')
            return redirect(url_for('login'))
    
    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for('login'))
    
    @app.route("/")
    def index():
        """Main dashboard"""
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        # Get proxy statistics
        proxy_stats = proxy_engine.get_stats()
        threat_stats = proxy_engine.threat_detector.get_stats()
        analyzer_stats = proxy_engine.request_analyzer.get_global_stats()
        
        # Get route information
        routes_info = []
        for route in proxy_engine.routes:
            healthy_backends = sum(
                1 for target in route.backend_targets
                if proxy_engine.health_checker.is_healthy(target)
            )
            
            routes_info.append({
                'domain': route.domain,
                'path_prefix': route.path_prefix,
                'total_backends': len(route.backend_targets),
                'healthy_backends': healthy_backends,
                'enabled': route.enabled,
                'load_balance_method': route.load_balance_method
            })
        
        return render_template_string(
            MAIN_DASHBOARD_TEMPLATE,
            proxy_stats=proxy_stats,
            threat_stats=threat_stats,
            analyzer_stats=analyzer_stats,
            routes=routes_info,
            username=session.get('username', 'Admin')
        )
    
    @app.route("/api/stats")
    def api_stats():
        """API endpoint for real-time statistics"""
        return jsonify({
            'proxy': proxy_engine.get_stats(),
            'threats': proxy_engine.threat_detector.get_stats(),
            'analyzer': proxy_engine.request_analyzer.get_global_stats(),
            'timestamp': datetime.utcnow().isoformat()
        })
    
    @app.route("/api/blocked")
    def api_blocked():
        """API endpoint for blocked IPs"""
        blocked_ips = proxy_engine.threat_detector.get_blocked_ips()
        return jsonify(blocked_ips)
    
    @app.route("/api/routes")
    def api_routes():
        """API endpoint for route information"""
        routes_data = []
        for route in proxy_engine.routes:
            backends_data = []
            for target in route.backend_targets:
                backends_data.append({
                    'name': target.name,
                    'host': target.host,
                    'port': target.port,
                    'protocol': target.protocol,
                    'healthy': proxy_engine.health_checker.is_healthy(target),
                    'weight': target.weight
                })
            
            routes_data.append({
                'domain': route.domain,
                'path_prefix': route.path_prefix,
                'backends': backends_data,
                'enabled': route.enabled,
                'load_balance_method': route.load_balance_method
            })
        
        return jsonify(routes_data)
    
    @app.route("/api/ip/<ip_address>")
    def api_ip_details(ip_address: str):
        """Get detailed information about a specific IP"""
        ip_stats = proxy_engine.request_analyzer.get_ip_stats(ip_address)
        
        # Check if IP is blocked
        is_blocked = ip_address in proxy_engine.threat_detector.blocked_ips
        block_info = None
        
        if is_blocked:
            block_entry = proxy_engine.threat_detector.blocked_ips[ip_address]
            block_info = {
                'reason': block_entry.reason.value,
                'blocked_at': block_entry.blocked_at,
                'expires_at': block_entry.expires_at,
                'time_remaining': block_entry.time_remaining,
                'request_count': block_entry.request_count
            }
        
        return jsonify({
            'ip_address': ip_address,
            'stats': ip_stats,
            'is_blocked': is_blocked,
            'block_info': block_info,
            'is_whitelisted': ip_address in proxy_engine.threat_detector.whitelisted_ips,
            'is_blacklisted': ip_address in proxy_engine.threat_detector.blacklisted_ips
        })
    
    @app.route("/api/whitelist", methods=['POST'])
    def api_whitelist():
        """Add IP to whitelist"""
        data = request.get_json()
        ip_address = data.get('ip_address')
        
        if not ip_address:
            return jsonify({'error': 'IP address required'}), 400
        
        try:
            proxy_engine.threat_detector.add_whitelist_ip(ip_address)
            return jsonify({'success': True, 'message': f'Added {ip_address} to whitelist'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route("/api/blacklist", methods=['POST'])
    def api_blacklist():
        """Add IP to blacklist"""
        data = request.get_json()
        ip_address = data.get('ip_address')
        
        if not ip_address:
            return jsonify({'error': 'IP address required'}), 400
        
        try:
            proxy_engine.threat_detector.add_blacklist_ip(ip_address)
            return jsonify({'success': True, 'message': f'Added {ip_address} to blacklist'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route("/api/unblock", methods=['POST'])
    def api_unblock():
        """Unblock an IP address"""
        data = request.get_json()
        ip_address = data.get('ip_address')
        
        if not ip_address:
            return jsonify({'error': 'IP address required'}), 400
        
        try:
            proxy_engine.threat_detector.unblock_ip(ip_address)
            return jsonify({'success': True, 'message': f'Unblocked {ip_address}'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    return app


# HTML Templates
LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - Login</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; padding: 20px; }
        .login-container { max-width: 400px; margin: 100px auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .logo { text-align: center; margin-bottom: 30px; font-size: 24px; }
        .form-group { margin-bottom: 20px; }
        .form-group label { display: block; margin-bottom: 5px; font-weight: bold; }
        .form-group input { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 5px; box-sizing: border-box; }
        .btn { width: 100%; padding: 12px; background: #007bff; color: white; border: none; border-radius: 5px; font-size: 16px; cursor: pointer; }
        .btn:hover { background: #0056b3; }
        .alert { padding: 10px; margin-bottom: 20px; background: #f8d7da; border: 1px solid #f5c6cb; color: #721c24; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">🛡️ DDoS Guard</div>
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                {% for message in messages %}
                    <div class="alert">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        <form method="post">
            <div class="form-group">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Password:</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit" class="btn">Login</button>
        </form>
    </div>
</body>
</html>
"""

MAIN_DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard Proxy Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; padding: 20px; }
        .header { background: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; }
        .logo { font-size: 24px; font-weight: bold; }
        .user-info { display: flex; align-items: center; gap: 15px; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-bottom: 20px; }
        .card { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }
        .card h3 { margin: 0 0 15px 0; color: #333; border-bottom: 2px solid #007bff; padding-bottom: 10px; }
        .stat-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
        .stat-item { text-align: center; padding: 10px; background: #f8f9fa; border-radius: 5px; }
        .stat-value { font-size: 24px; font-weight: bold; color: #007bff; }
        .stat-label { font-size: 14px; color: #666; margin-top: 5px; }
        .routes-table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        .routes-table th, .routes-table td { padding: 8px 12px; text-align: left; border-bottom: 1px solid #eee; }
        .routes-table th { background: #f8f9fa; font-weight: bold; }
        .status-indicator { padding: 4px 8px; border-radius: 15px; font-size: 12px; font-weight: bold; }
        .status-enabled { background: #d4edda; color: #155724; }
        .status-disabled { background: #f8d7da; color: #721c24; }
        .btn { padding: 8px 16px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn:hover { background: #0056b3; }
        .btn-danger { background: #dc3545; }
        .btn-danger:hover { background: #c82333; }
    </style>
    <script>
        // Auto-refresh every 30 seconds
        setInterval(() => location.reload(), 30000);
    </script>
</head>
<body>
    <div class="header">
        <div class="logo">🛡️ DDoS Guard Proxy</div>
        <div class="user-info">
            <span>Welcome, {{ username }}</span>
            <a href="/logout" class="btn">Logout</a>
        </div>
    </div>

    <div class="grid">
        <div class="card">
            <h3>Proxy Statistics</h3>
            <div class="stat-grid">
                <div class="stat-item">
                    <div class="stat-value">{{ proxy_stats.total_requests }}</div>
                    <div class="stat-label">Total Requests</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ proxy_stats.blocked_requests }}</div>
                    <div class="stat-label">Blocked</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ proxy_stats.forwarded_requests }}</div>
                    <div class="stat-label">Forwarded</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ "%.3f"|format(proxy_stats.avg_response_time) }}s</div>
                    <div class="stat-label">Avg Response Time</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h3>Threat Detection</h3>
            <div class="stat-grid">
                <div class="stat-item">
                    <div class="stat-value">{{ threat_stats.active_blocks }}</div>
                    <div class="stat-label">Active Blocks</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ threat_stats.whitelisted_ips }}</div>
                    <div class="stat-label">Whitelisted IPs</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ threat_stats.blacklisted_ips }}</div>
                    <div class="stat-label">Blacklisted IPs</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ threat_stats.active_challenges }}</div>
                    <div class="stat-label">Active Challenges</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h3>Request Analysis</h3>
            <div class="stat-grid">
                <div class="stat-item">
                    <div class="stat-value">{{ analyzer_stats.tracked_ips }}</div>
                    <div class="stat-label">Tracked IPs</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ analyzer_stats.fingerprints_cached }}</div>
                    <div class="stat-label">Fingerprints</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ analyzer_stats.suspicious_fingerprints }}</div>
                    <div class="stat-label">Suspicious</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">{{ analyzer_stats.behavioral_profiles }}</div>
                    <div class="stat-label">Behavior Profiles</div>
                </div>
            </div>
        </div>
    </div>

    <div class="card">
        <h3>Configured Routes</h3>
        <table class="routes-table">
            <thead>
                <tr>
                    <th>Domain</th>
                    <th>Path</th>
                    <th>Backends</th>
                    <th>Healthy</th>
                    <th>Load Balancer</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                {% for route in routes %}
                <tr>
                    <td>{{ route.domain }}</td>
                    <td>{{ route.path_prefix }}</td>
                    <td>{{ route.total_backends }}</td>
                    <td>{{ route.healthy_backends }}</td>
                    <td>{{ route.load_balance_method }}</td>
                    <td>
                        <span class="status-indicator {{ 'status-enabled' if route.enabled else 'status-disabled' }}">
                            {{ 'Enabled' if route.enabled else 'Disabled' }}
                        </span>
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>

    <div class="card">
        <h3>Real-time Monitoring</h3>
        <p>📊 <a href="/api/stats" target="_blank" class="btn">API Stats</a></p>
        <p>🚫 <a href="/api/blocked" target="_blank" class="btn">Blocked IPs</a></p>
        <p>🛣️ <a href="/api/routes" target="_blank" class="btn">Routes Info</a></p>
        <p><small>Dashboard auto-refreshes every 30 seconds</small></p>
    </div>
</body>
</html>
"""