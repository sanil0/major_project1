from __future__ import annotations

import os
import subprocess
import psutil
from datetime import datetime
from flask import Flask, jsonify, render_template_string, request, redirect, url_for, flash, session
from werkzeug.security import check_password_hash, generate_password_hash

from .utils import SharedState
from .config import ENABLE_MIRROR_INGEST
from .dashboard_templates import (
    WEBAPP_MANAGEMENT_TEMPLATE,
    PROTECTION_MANAGEMENT_TEMPLATE, 
    SYSTEM_MANAGEMENT_TEMPLATE,
    LOGS_TEMPLATE
)
from .multi_target_config import MultiTargetConfigManager
from .cross_vpc_monitor import CrossVPCMonitor
from .dynamic_discovery import DynamicTargetDiscovery
from .cloudwatch_integration import CloudWatchIntegration


def create_app(state: SharedState, 
               hybrid_detector=None, 
               config_manager: MultiTargetConfigManager = None,
               cross_vpc_monitor: CrossVPCMonitor = None,
               dynamic_discovery: DynamicTargetDiscovery = None,
               cloudwatch_integration: CloudWatchIntegration = None) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.urandom(24)
    
    # Admin credentials (can be set via environment variables)
    ADMIN_USERNAME = os.getenv("DASH_ADMIN_USER", "admin")
    # Prefer hashed password from env; else hash plaintext from env; else default 'ddos123'
    ADMIN_PASSWORD_HASH = os.getenv("DASH_ADMIN_PWHASH") or generate_password_hash(os.getenv("DASH_ADMIN_PASS", "ddos123"))
    
    def require_auth():
        if 'authenticated' not in session:
            return redirect(url_for('login'))
        return None
    
    @app.get("/login")
    def login():
        return render_template_string(LOGIN_TEMPLATE)
    
    @app.post("/login")
    def login_post():
        username = request.form.get('username')
        password = request.form.get('password')
        
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session['authenticated'] = True
            session['username'] = username
            return redirect(url_for('index'))
        else:
            flash('Invalid credentials')
            return redirect(url_for('login'))
    
    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for('login'))
    
    @app.get("/")
    def index():
        auth_check = require_auth()
        if auth_check:
            return auth_check
            
        # Get system statistics
        system_stats = get_system_stats()
        detection_stats = get_detection_stats(state, hybrid_detector)
        
        # Get multi-target stats
        multi_target_stats = {}
        if config_manager:
            multi_target_stats = config_manager.get_summary()
        
        # Get cross-VPC monitoring stats
        cross_vpc_stats = {}
        if cross_vpc_monitor:
            cross_vpc_stats = cross_vpc_monitor.get_monitoring_status()
        
        # Get dynamic discovery stats
        discovery_stats_data = {}
        if dynamic_discovery:
            discovery_stats_data = dynamic_discovery.get_discovery_statistics()
        
        # Get CloudWatch monitoring summary
        cloudwatch_stats = {}
        if cloudwatch_integration:
            cloudwatch_stats = cloudwatch_integration.get_monitoring_summary()
        
        return render_template_string(
            ENHANCED_MAIN_DASHBOARD_TEMPLATE,
            detection_mode="Hybrid Real-time" if hybrid_detector else "Legacy Flow Logs",
            active_blocks=len(state.blocked),
            threats_detected=state.metrics.get('threats_detected', 0),
            system_stats=system_stats,
            detection_stats=detection_stats,
            multi_target_stats=multi_target_stats,
            cross_vpc_stats=cross_vpc_stats,
            discovery_stats=discovery_stats_data,
            cloudwatch_stats=cloudwatch_stats,
            username=session.get('username', 'Admin')
        )

    @app.get("/metrics")
    def metrics():
        return jsonify(state.metrics)

    @app.get("/blocked")
    def blocked():
        with state.lock:
            blocked = {
                ip: {
                    "first_blocked_at": rec.first_blocked_at.isoformat(),
                    "last_seen_at": rec.last_seen_at.isoformat(),
                    "packet_rate_per_min": rec.packet_rate_per_min,
                    "bytes_per_min": rec.bytes_per_min,
                }
                for ip, rec in state.blocked.items()
            }
        return jsonify(blocked)

    @app.get("/stats")
    def stats():
        """Get comprehensive real-time statistics"""
        if hybrid_detector:
            return jsonify(hybrid_detector.get_comprehensive_stats())
        else:
            return jsonify({
                "mode": "legacy",
                "metrics": state.metrics,
                "active_blocks": len(state.blocked)
            })
    
    @app.get("/threats")
    def threats():
        """Get active threats information"""
        if not hybrid_detector:
            return jsonify({"error": "Threats endpoint only available in hybrid mode"}), 404
        
        confirmed_threats = hybrid_detector.correlator.get_confirmed_threats()
        return jsonify({
            "confirmed_threats": [
                {
                    "src_ip": threat.src_ip,
                    "threat_type": threat.threat_type,
                    "severity": threat.severity,
                    "confidence": threat.confidence,
                    "reason": threat.reason,
                    "source": threat.source,
                    "timestamp": threat.timestamp
                }
                for threat in confirmed_threats
            ],
            "total_threats": len(confirmed_threats)
        })
    
    @app.get("/threat-details/<ip>")
    def threat_details(ip: str):
        """Get detailed information about a specific IP threat"""
        if not hybrid_detector:
            return jsonify({"error": "Threat details only available in hybrid mode"}), 404
        
        details = hybrid_detector.get_threat_details(ip)
        if not details:
            return jsonify({"error": "No threat data found for this IP"}), 404
        
        return jsonify(details)

    @app.post("/ingest-mirror")
    def ingest_mirror():
        if not ENABLE_MIRROR_INGEST:
            return jsonify({"error": "mirror ingest disabled"}), 403
        data = request.get_json(silent=True) or {}
        # Expect [{ "source_ip": "1.2.3.4", "connections_per_min": 123, "bytes_per_min": 45678 }, ...]
        items = data if isinstance(data, list) else [data]
        accepted = 0
        
        # If hybrid detector is available, feed data directly to it
        if hybrid_detector:
            hybrid_detector.feed_mirror_data(items)
            accepted = len(items)
        else:
            # Fallback to original mirror suggestion system
            for item in items:
                src = item.get("source_ip")
                try:
                    cpm = int(item.get("connections_per_min", 0))
                    bpm = int(item.get("bytes_per_min", 0))
                except Exception:
                    continue
                if src:
                    state.enqueue_mirror_suggestion(src, cpm, bpm)
                    accepted += 1
        
        return jsonify({"accepted": accepted})
    
    # Multi-Target Management Endpoints
    @app.get("/targets")
    def targets_management():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        targets = []
        if config_manager:
            targets = config_manager.targets
        
        discovered_services = []
        if dynamic_discovery:
            discovered_services = dynamic_discovery.get_discovered_services()
        
        return render_template_string(
            MULTI_TARGET_MANAGEMENT_TEMPLATE,
            targets=targets,
            discovered_services=discovered_services[:10]  # Show first 10
        )
    
    @app.post("/targets/add")
    def add_target():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if not config_manager:
            flash("Multi-target configuration not available")
            return redirect(url_for('targets_management'))
        
        try:
            from .multi_target_config import TargetWebApp
            
            target = TargetWebApp(
                name=request.form.get('name', 'New Target'),
                instance_id=request.form.get('instance_id', ''),
                private_ip=request.form.get('private_ip', ''),
                public_ip=request.form.get('public_ip', ''),
                vpc_id=request.form.get('vpc_id', ''),
                region=request.form.get('region', 'us-east-1'),
                ports=[int(p.strip()) for p in request.form.get('ports', '80,443').split(',')],
                description=request.form.get('description', ''),
                enabled=request.form.get('enabled') == 'on'
            )
            
            config_manager.add_target(target)
            flash(f'Added target: {target.name}')
            
        except Exception as e:
            flash(f'Error adding target: {str(e)}')
        
        return redirect(url_for('targets_management'))
    
    @app.post("/targets/discovery/refresh")
    def refresh_discovery():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if dynamic_discovery:
            dynamic_discovery.refresh_discovery()
            flash("Service discovery refreshed")
        else:
            flash("Dynamic discovery not available")
        
        return redirect(url_for('targets_management'))
    
    # Cross-VPC Monitoring Endpoints
    @app.get("/cross-vpc")
    def cross_vpc_monitoring():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        vpc_targets = []
        monitoring_status = {}
        if cross_vpc_monitor:
            vpc_targets = cross_vpc_monitor.get_vpc_targets()
            monitoring_status = cross_vpc_monitor.get_monitoring_status()
        
        return render_template_string(
            CROSS_VPC_MONITORING_TEMPLATE,
            vpc_targets=vpc_targets,
            monitoring_status=monitoring_status
        )
    
    @app.post("/cross-vpc/start")
    def start_cross_vpc_monitoring():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cross_vpc_monitor:
            cross_vpc_monitor.start_cross_vpc_monitoring()
            flash("Cross-VPC monitoring started")
        else:
            flash("Cross-VPC monitor not available")
        
        return redirect(url_for('cross_vpc_monitoring'))
    
    @app.post("/cross-vpc/stop")
    def stop_cross_vpc_monitoring():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cross_vpc_monitor:
            cross_vpc_monitor.stop_cross_vpc_monitoring()
            flash("Cross-VPC monitoring stopped")
        else:
            flash("Cross-VPC monitor not available")
        
        return redirect(url_for('cross_vpc_monitoring'))
    
    # CloudWatch Integration Endpoints
    @app.get("/cloudwatch")
    def cloudwatch_management():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        monitoring_summary = {}
        if cloudwatch_integration:
            monitoring_summary = cloudwatch_integration.get_monitoring_summary()
        
        return render_template_string(
            CLOUDWATCH_MANAGEMENT_TEMPLATE,
            monitoring_summary=monitoring_summary
        )
    
    @app.post("/cloudwatch/start-publishing")
    def start_metric_publishing():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cloudwatch_integration:
            interval = int(request.form.get('interval', 60))
            cloudwatch_integration.start_metric_publishing(interval)
            flash(f"Started CloudWatch metric publishing (interval: {interval}s)")
        else:
            flash("CloudWatch integration not available")
        
        return redirect(url_for('cloudwatch_management'))
    
    @app.post("/cloudwatch/stop-publishing")
    def stop_metric_publishing():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cloudwatch_integration:
            cloudwatch_integration.stop_metric_publishing()
            flash("Stopped CloudWatch metric publishing")
        else:
            flash("CloudWatch integration not available")
        
        return redirect(url_for('cloudwatch_management'))
    
    @app.post("/cloudwatch/create-dashboard")
    def create_cloudwatch_dashboard():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cloudwatch_integration:
            dashboard_name = request.form.get('dashboard_name', 'DDoSGuard-MultiTarget-Dashboard')
            if cloudwatch_integration.create_dashboard(dashboard_name):
                flash(f"Created CloudWatch dashboard: {dashboard_name}")
            else:
                flash("Failed to create CloudWatch dashboard")
        else:
            flash("CloudWatch integration not available")
        
        return redirect(url_for('cloudwatch_management'))
    
    @app.post("/cloudwatch/create-alarms")
    def create_default_alarms():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        
        if cloudwatch_integration:
            created_alarms = cloudwatch_integration.create_default_alarms()
            flash(f"Created {len(created_alarms)} CloudWatch alarms")
        else:
            flash("CloudWatch integration not available")
        
        return redirect(url_for('cloudwatch_management'))
    
    # Web App Management Endpoints (Legacy)
    @app.get("/webapp")
    def webapp_management():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        return render_template_string(WEBAPP_MANAGEMENT_TEMPLATE)
    
    @app.post("/webapp/restart")
    def restart_webapp():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        try:
            # Add your web app restart logic here
            result = subprocess.run(['sudo', 'systemctl', 'restart', 'your-webapp'], capture_output=True, text=True)
            if result.returncode == 0:
                flash('Web app restarted successfully')
            else:
                flash(f'Restart failed: {result.stderr}')
        except Exception as e:
            flash(f'Error: {str(e)}')
        return redirect(url_for('webapp_management'))
    
    @app.post("/webapp/stop")
    def stop_webapp():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        try:
            result = subprocess.run(['sudo', 'systemctl', 'stop', 'your-webapp'], capture_output=True, text=True)
            flash('Web app stopped')
        except Exception as e:
            flash(f'Error: {str(e)}')
        return redirect(url_for('webapp_management'))
    
    @app.post("/webapp/start")
    def start_webapp():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        try:
            result = subprocess.run(['sudo', 'systemctl', 'start', 'your-webapp'], capture_output=True, text=True)
            flash('Web app started')
        except Exception as e:
            flash(f'Error: {str(e)}')
        return redirect(url_for('webapp_management'))
    
    # DDoS Protection Management
    @app.get("/protection")
    def protection_management():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        return render_template_string(PROTECTION_MANAGEMENT_TEMPLATE, hybrid_detector=hybrid_detector)
    
    @app.post("/protection/toggle")
    def toggle_protection():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        # Toggle protection logic here
        flash('Protection mode toggled')
        return redirect(url_for('protection_management'))
    
    @app.post("/protection/unblock/<ip>")
    def unblock_ip(ip):
        auth_check = require_auth()
        if auth_check:
            return auth_check
        try:
            # Remove from blocked state
            if ip in state.blocked:
                del state.blocked[ip]
                # Remove from NACL if hybrid_detector available
                if hybrid_detector:
                    # Add logic to remove NACL rules
                    pass
                flash(f'Unblocked IP: {ip}')
            else:
                flash(f'IP {ip} was not blocked')
        except Exception as e:
            flash(f'Error unblocking IP: {str(e)}')
        return redirect(url_for('protection_management'))
    
    # System Management
    @app.get("/system")
    def system_management():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        system_info = get_detailed_system_info()
        return render_template_string(SYSTEM_MANAGEMENT_TEMPLATE, system_info=system_info)
    
    @app.get("/logs")
    def view_logs():
        auth_check = require_auth()
        if auth_check:
            return auth_check
        try:
            # Get recent system logs
            result = subprocess.run(['journalctl', '-n', '100', '--no-pager'], capture_output=True, text=True)
            logs = result.stdout if result.returncode == 0 else "Error fetching logs"
        except Exception as e:
            logs = f"Error: {str(e)}"
        return render_template_string(LOGS_TEMPLATE, logs=logs)
    
    return app


def get_system_stats():
    """Get basic system statistics"""
    try:
        cpu_percent = psutil.cpu_percent(interval=1)
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage('/')
        network = psutil.net_io_counters()
        
        return {
            'cpu_percent': cpu_percent,
            'memory_percent': memory.percent,
            'memory_used_gb': round(memory.used / (1024**3), 2),
            'memory_total_gb': round(memory.total / (1024**3), 2),
            'disk_percent': round((disk.used / disk.total) * 100, 1),
            'disk_used_gb': round(disk.used / (1024**3), 2),
            'disk_total_gb': round(disk.total / (1024**3), 2),
            'network_bytes_sent': network.bytes_sent,
            'network_bytes_recv': network.bytes_recv,
            'uptime': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }
    except Exception as e:
        return {'error': str(e)}


def get_detection_stats(state, hybrid_detector):
    """Get DDoS detection statistics"""
    try:
        stats = {
            'active_blocks': len(state.blocked),
            'total_threats': state.metrics.get('threats_detected', 0),
            'detection_mode': 'Hybrid Real-time' if hybrid_detector else 'Legacy Flow Logs'
        }
        
        if hybrid_detector:
            comprehensive_stats = hybrid_detector.get_comprehensive_stats()
            stats.update(comprehensive_stats)
        
        return stats
    except Exception as e:
        return {'error': str(e)}


def get_detailed_system_info():
    """Get detailed system information"""
    try:
        return {
            'hostname': os.uname().nodename,
            'os': f"{os.uname().sysname} {os.uname().release}",
            'architecture': os.uname().machine,
            'python_version': os.sys.version,
            'processes': len(psutil.pids()),
            'boot_time': datetime.fromtimestamp(psutil.boot_time()).strftime('%Y-%m-%d %H:%M:%S')
        }
    except Exception as e:
        return {'error': str(e)}


# HTML Templates
LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - Login</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .login-container {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 15px 35px rgba(0,0,0,0.1);
            width: 100%;
            max-width: 400px;
        }
        .logo {
            text-align: center;
            margin-bottom: 2rem;
        }
        .logo h1 {
            color: #333;
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }
        .form-group {
            margin-bottom: 1.5rem;
        }
        label {
            display: block;
            margin-bottom: 0.5rem;
            color: #555;
            font-weight: 500;
        }
        input[type="text"], input[type="password"] {
            width: 100%;
            padding: 0.75rem;
            border: 2px solid #e1e5e9;
            border-radius: 5px;
            font-size: 1rem;
            transition: border-color 0.3s;
        }
        input[type="text"]:focus, input[type="password"]:focus {
            outline: none;
            border-color: #667eea;
        }
        .btn {
            width: 100%;
            padding: 0.75rem;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 1rem;
            cursor: pointer;
            transition: transform 0.2s;
        }
        .btn:hover {
            transform: translateY(-2px);
        }
        .alert {
            padding: 0.75rem;
            margin-bottom: 1rem;
            border-radius: 5px;
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">
            <h1>🛡️ DDoS Guard</h1>
            <p>Secure Login Required</p>
        </div>
        
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="alert">
                    {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit" class="btn">Login</button>
        </form>
        
        <div style="margin-top: 2rem; text-align: center; color: #666; font-size: 0.9rem;">
            <p>Default: admin / ddos123</p>
        </div>
    </div>
</body>
</html>
"""

# Enhanced Main Dashboard Template with multi-target support
ENHANCED_MAIN_DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f7fa;
            line-height: 1.6;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 1rem 2rem;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .header-content {
            display: flex;
            justify-content: space-between;
            align-items: center;
            max-width: 1200px;
            margin: 0 auto;
        }
        .logo h1 {
            font-size: 1.5rem;
            font-weight: 600;
        }
        .user-info {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        .nav {
            background: white;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            padding: 0;
        }
        .nav-content {
            max-width: 1200px;
            margin: 0 auto;
            display: flex;
            gap: 0;
        }
        .nav-item {
            flex: 1;
            text-align: center;
        }
        .nav-item a {
            display: block;
            padding: 1rem;
            color: #333;
            text-decoration: none;
            border-bottom: 3px solid transparent;
            transition: all 0.3s;
        }
        .nav-item a:hover, .nav-item a.active {
            color: #667eea;
            border-bottom-color: #667eea;
        }
        .container {
            max-width: 1200px;
            margin: 2rem auto;
            padding: 0 2rem;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        .stat-card {
            background: white;
            padding: 1.5rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            transition: transform 0.2s;
        }
        .stat-card:hover {
            transform: translateY(-2px);
        }
        .stat-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }
        .stat-title {
            color: #666;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .stat-icon {
            font-size: 1.5rem;
        }
        .stat-value {
            font-size: 2rem;
            font-weight: bold;
            color: #333;
        }
        .stat-change {
            font-size: 0.9rem;
            margin-top: 0.5rem;
        }
        .positive { color: #10b981; }
        .negative { color: #ef4444; }
        .neutral { color: #6b7280; }
        .status-indicator {
            display: inline-block;
            width: 10px;
            height: 10px;
            border-radius: 50%;
            margin-right: 0.5rem;
        }
        .status-online { background: #10b981; }
        .status-warning { background: #f59e0b; }
        .status-offline { background: #ef4444; }
        .btn {
            padding: 0.5rem 1rem;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            transition: all 0.2s;
            font-size: 0.9rem;
        }
        .btn-primary {
            background: #667eea;
            color: white;
        }
        .btn-danger {
            background: #ef4444;
            color: white;
        }
        .btn-success {
            background: #10b981;
            color: white;
        }
        .btn:hover {
            transform: translateY(-1px);
            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
        }
        .table {
            width: 100%;
            background: white;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }
        .table th, .table td {
            padding: 1rem;
            text-align: left;
            border-bottom: 1px solid #e5e7eb;
        }
        .table th {
            background: #f9fafb;
            font-weight: 600;
            color: #374151;
        }
        .auto-refresh {
            position: fixed;
            bottom: 20px;
            right: 20px;
            background: #667eea;
            color: white;
            padding: 0.5rem 1rem;
            border-radius: 25px;
            font-size: 0.8rem;
            box-shadow: 0 2px 10px rgba(0,0,0,0.2);
        }
    </style>
    <script>
        // Auto-refresh every 5 seconds
        setTimeout(function() {
            location.reload();
        }, 5000);
        
        // Real-time clock
        function updateClock() {
            const now = new Date();
            document.getElementById('current-time').textContent = now.toLocaleTimeString();
        }
        setInterval(updateClock, 1000);
    </script>
</head>
<body>
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <h1>🛡️ DDoS Guard Dashboard</h1>
            </div>
            <div class="user-info">
                <span>Welcome, {{ username }}</span>
                <span id="current-time"></span>
                <a href="/logout" class="btn btn-danger">Logout</a>
            </div>
        </div>
    </header>
    
    <nav class="nav">
        <div class="nav-content">
            <div class="nav-item">
                <a href="/" class="active">📊 Dashboard</a>
            </div>
            <div class="nav-item">
                <a href="/targets">🎯 Targets</a>
            </div>
            <div class="nav-item">
                <a href="/cross-vpc">🌐 Cross-VPC</a>
            </div>
            <div class="nav-item">
                <a href="/cloudwatch">☁️ CloudWatch</a>
            </div>
            <div class="nav-item">
                <a href="/protection">🛡️ Protection</a>
            </div>
            <div class="nav-item">
                <a href="/system">⚙️ System</a>
            </div>
        </div>
    </nav>
    
    <main class="container">
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Protection Status</span>
                    <span class="stat-icon">🛡️</span>
                </div>
                <div class="stat-value">
                    <span class="status-indicator status-online"></span>
                    {{ detection_mode }}
                </div>
                <div class="stat-change neutral">Multi-target monitoring active</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Monitored Targets</span>
                    <span class="stat-icon">🎯</span>
                </div>
                <div class="stat-value">{{ multi_target_stats.get('enabled_targets', 0) }}</div>
                <div class="stat-change positive">{{ multi_target_stats.get('regions', 0) }} regions</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Active Blocks</span>
                    <span class="stat-icon">🚫</span>
                </div>
                <div class="stat-value">{{ active_blocks }}</div>
                <div class="stat-change {% if active_blocks > 0 %}negative{% else %}positive{% endif %}">
                    {% if active_blocks > 0 %}{{ active_blocks }} IPs blocked{% else %}No active blocks{% endif %}
                </div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Threats Detected</span>
                    <span class="stat-icon">⚠️</span>
                </div>
                <div class="stat-value">{{ threats_detected }}</div>
                <div class="stat-change neutral">Total lifetime threats</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">System Load</span>
                    <span class="stat-icon">📈</span>
                </div>
                <div class="stat-value">{{ system_stats.cpu_percent }}%</div>
                <div class="stat-change {% if system_stats.cpu_percent > 80 %}negative{% elif system_stats.cpu_percent > 50 %}neutral{% else %}positive{% endif %}">
                    CPU Usage
                </div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Memory Usage</span>
                    <span class="stat-icon">💾</span>
                </div>
                <div class="stat-value">{{ system_stats.memory_percent }}%</div>
                <div class="stat-change neutral">
                    {{ system_stats.memory_used_gb }}GB / {{ system_stats.memory_total_gb }}GB
                </div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Cross-VPC Monitoring</span>
                    <span class="stat-icon">🌐</span>
                </div>
                <div class="stat-value">{{ cross_vpc_stats.get('total_vpc_targets', 0) }}</div>
                <div class="stat-change {% if cross_vpc_stats.get('active_monitoring_threads', 0) > 0 %}positive{% else %}neutral{% endif %}">
                    {{ cross_vpc_stats.get('active_monitoring_threads', 0) }} active threads
                </div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">Discovered Services</span>
                    <span class="stat-icon">🔍</span>
                </div>
                <div class="stat-value">{{ discovery_stats.get('total_discovered', 0) }}</div>
                <div class="stat-change positive">{{ discovery_stats.get('auto_monitored', 0) }} auto-enabled</div>
            </div>
            
            <div class="stat-card">
                <div class="stat-header">
                    <span class="stat-title">CloudWatch Status</span>
                    <span class="stat-icon">☁️</span>
                </div>
                <div class="stat-value">
                    <span class="status-indicator {% if cloudwatch_stats.get('metric_publishing_active', False) %}status-online{% else %}status-offline{% endif %}"></span>
                    {% if cloudwatch_stats.get('metric_publishing_active', False) %}Active{% else %}Inactive{% endif %}
                </div>
                <div class="stat-change neutral">{{ cloudwatch_stats.get('active_alarms', 0) }} alarms</div>
            </div>
        </div>
        
        {% if active_blocks > 0 %}
        <div class="stat-card">
            <h3>🚫 Currently Blocked IPs</h3>
            <table class="table">
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>First Blocked</th>
                        <th>Last Seen</th>
                        <th>Threat Rate</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <!-- This would be populated with blocked IPs -->
                    <tr>
                        <td colspan="5" style="text-align: center; color: #666;">
                            Use API endpoints /blocked to view detailed blocked IP data
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
        {% endif %}
        
        <div class="stat-card">
            <h3>📊 Multi-Target Operations</h3>
            <p>Manage targets and monitoring across environments:</p>
            <div style="margin-top: 1rem; display: flex; gap: 1rem; flex-wrap: wrap;">
                <a href="/targets" class="btn btn-primary">🎯 Manage Targets</a>
                <a href="/cross-vpc" class="btn btn-primary">🌐 Cross-VPC Monitor</a>
                <a href="/cloudwatch" class="btn btn-primary">☁️ CloudWatch</a>
                <a href="/stats" class="btn btn-success">📈 Live Stats</a>
                <a href="/threats" class="btn btn-success">⚠️ Active Threats</a>
            </div>
        </div>
        
        {% if discovery_stats.get('total_discovered', 0) > 0 %}
        <div class="stat-card">
            <h3>🔍 Recently Discovered Services</h3>
            <table class="table">
                <thead>
                    <tr>
                        <th>Service Name</th>
                        <th>Type</th>
                        <th>Region</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td colspan="4" style="text-align: center; color: #666;">
                            View full list at <a href="/targets">/targets</a>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
        {% endif %}
    </main>
    
    <div class="auto-refresh">
        🔄 Auto-refresh: 5s
    </div>
</body>
</html>
"""

# Multi-Target Management Template
MULTI_TARGET_MANAGEMENT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - Target Management</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f7fa;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 1rem 2rem; }
        .btn { padding: 0.5rem 1rem; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn-primary { background: #667eea; color: white; }
        .btn-success { background: #10b981; color: white; }
        .card { background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); margin-bottom: 2rem; }
        .table { width: 100%; border-collapse: collapse; }
        .table th, .table td { padding: 0.75rem; text-align: left; border-bottom: 1px solid #e5e7eb; }
        .table th { background: #f9fafb; font-weight: 600; }
        .form-group { margin-bottom: 1rem; }
        .form-group label { display: block; margin-bottom: 0.5rem; font-weight: 500; }
        .form-group input, .form-group select, .form-group textarea { width: 100%; padding: 0.75rem; border: 1px solid #d1d5db; border-radius: 5px; }
        .status-enabled { color: #10b981; }
        .status-disabled { color: #ef4444; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🎯 Target Management</h1>
        <p>Configure and monitor multiple web application targets</p>
    </div>
    
    <div class="container">
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="card" style="background: #f0f9ff; border-left: 4px solid #0ea5e9; margin-bottom: 2rem;">
                    <strong>Info:</strong> {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <div class="card">
            <h2>Add New Target</h2>
            <form method="POST" action="/targets/add">
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label>Target Name</label>
                        <input type="text" name="name" required placeholder="Web App Name">
                    </div>
                    <div class="form-group">
                        <label>Instance ID</label>
                        <input type="text" name="instance_id" required placeholder="i-1234567890abcdef0">
                    </div>
                    <div class="form-group">
                        <label>Private IP</label>
                        <input type="text" name="private_ip" required placeholder="10.0.1.100">
                    </div>
                    <div class="form-group">
                        <label>Public IP</label>
                        <input type="text" name="public_ip" placeholder="3.238.134.197">
                    </div>
                    <div class="form-group">
                        <label>VPC ID</label>
                        <input type="text" name="vpc_id" required placeholder="vpc-1234567890abcdef0">
                    </div>
                    <div class="form-group">
                        <label>Region</label>
                        <select name="region">
                            <option value="us-east-1">US East 1</option>
                            <option value="us-west-2">US West 2</option>
                            <option value="eu-west-1">EU West 1</option>
                            <option value="ap-southeast-1">AP Southeast 1</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Ports (comma-separated)</label>
                        <input type="text" name="ports" value="80,443" placeholder="80,443,8080">
                    </div>
                    <div class="form-group">
                        <label>Description</label>
                        <input type="text" name="description" placeholder="Target description">
                    </div>
                </div>
                <div class="form-group">
                    <label>
                        <input type="checkbox" name="enabled" checked>
                        Enable monitoring for this target
                    </label>
                </div>
                <button type="submit" class="btn btn-primary">Add Target</button>
            </form>
        </div>
        
        <div class="card">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                <h2>Configured Targets ({{ targets|length }})</h2>
                <form method="POST" action="/targets/discovery/refresh" style="display: inline;">
                    <button type="submit" class="btn btn-success">🔍 Refresh Discovery</button>
                </form>
            </div>
            <table class="table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Instance ID</th>
                        <th>Private IP</th>
                        <th>Region</th>
                        <th>Ports</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    {% for name, target in targets.items() %}
                    <tr>
                        <td><strong>{{ target.name }}</strong></td>
                        <td>{{ target.instance_id }}</td>
                        <td>{{ target.private_ip }}</td>
                        <td>{{ target.region }}</td>
                        <td>{{ target.ports|join(', ') }}</td>
                        <td class="{% if target.enabled %}status-enabled{% else %}status-disabled{% endif %}">
                            {% if target.enabled %}✓ Enabled{% else %}✗ Disabled{% endif %}
                        </td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="6" style="text-align: center; color: #666;">No targets configured</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        {% if discovered_services %}
        <div class="card">
            <h2>🔍 Recently Discovered Services ({{ discovered_services|length }})</h2>
            <table class="table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Type</th>
                        <th>Instance ID</th>
                        <th>Region</th>
                        <th>Discovered At</th>
                        <th>Confidence</th>
                    </tr>
                </thead>
                <tbody>
                    {% for service in discovered_services %}
                    <tr>
                        <td>{{ service.name }}</td>
                        <td>{{ service.service_type }}</td>
                        <td>{{ service.instance_id[:20] }}...</td>
                        <td>{{ service.region }}</td>
                        <td>{{ service.discovered_at.strftime('%Y-%m-%d %H:%M') }}</td>
                        <td>{{ (service.confidence_score * 100)|round }}%</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        {% endif %}
        
        <div style="margin-top: 2rem;">
            <a href="/" class="btn btn-primary">← Back to Dashboard</a>
        </div>
    </div>
</body>
</html>
"""

# Cross-VPC Monitoring Template
CROSS_VPC_MONITORING_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - Cross-VPC Monitoring</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f7fa;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 1rem 2rem; }
        .btn { padding: 0.5rem 1rem; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn-primary { background: #667eea; color: white; }
        .btn-success { background: #10b981; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .card { background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); margin-bottom: 2rem; }
        .table { width: 100%; border-collapse: collapse; }
        .table th, .table td { padding: 0.75rem; text-align: left; border-bottom: 1px solid #e5e7eb; }
        .table th { background: #f9fafb; font-weight: 600; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .stat-card { background: white; padding: 1rem; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .stat-value { font-size: 2rem; font-weight: bold; color: #333; }
        .stat-label { color: #666; font-size: 0.9rem; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🌐 Cross-VPC Monitoring</h1>
        <p>Monitor web applications across multiple VPCs and AWS accounts</p>
    </div>
    
    <div class="container">
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="card" style="background: #f0f9ff; border-left: 4px solid #0ea5e9; margin-bottom: 2rem;">
                    <strong>Info:</strong> {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{{ monitoring_status.get('total_vpc_targets', 0) }}</div>
                <div class="stat-label">VPC Targets</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ monitoring_status.get('active_monitoring_threads', 0) }}</div>
                <div class="stat-label">Active Monitors</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ monitoring_status.get('cross_accounts_configured', 0) }}</div>
                <div class="stat-label">Cross Accounts</div>
            </div>
        </div>
        
        <div class="card">
            <div style="display: flex; gap: 1rem; margin-bottom: 1rem;">
                <form method="POST" action="/cross-vpc/start" style="display: inline;">
                    <button type="submit" class="btn btn-success">▶️ Start Monitoring</button>
                </form>
                <form method="POST" action="/cross-vpc/stop" style="display: inline;">
                    <button type="submit" class="btn btn-danger">⏹️ Stop Monitoring</button>
                </form>
            </div>
        </div>
        
        <div class="card">
            <h2>VPC Monitoring Targets</h2>
            <table class="table">
                <thead>
                    <tr>
                        <th>VPC ID</th>
                        <th>Region</th>
                        <th>Account ID</th>
                        <th>Web Apps</th>
                        <th>Flow Logs Group</th>
                        <th>Subnets</th>
                    </tr>
                </thead>
                <tbody>
                    {% for target in vpc_targets %}
                    <tr>
                        <td>{{ target.vpc_id }}</td>
                        <td>{{ target.region }}</td>
                        <td>{{ target.account_id }}</td>
                        <td>{{ target.web_apps|length }}</td>
                        <td>{{ target.flow_logs_group or 'Not configured' }}</td>
                        <td>{{ target.subnets|length }}</td>
                    </tr>
                    {% else %}
                    <tr>
                        <td colspan="6" style="text-align: center; color: #666;">No VPC targets discovered</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        <div style="margin-top: 2rem;">
            <a href="/" class="btn btn-primary">← Back to Dashboard</a>
        </div>
    </div>
</body>
</html>
"""

# CloudWatch Management Template
CLOUDWATCH_MANAGEMENT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Guard - CloudWatch Integration</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #f5f7fa;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 1rem 2rem; }
        .btn { padding: 0.5rem 1rem; border: none; border-radius: 5px; cursor: pointer; text-decoration: none; display: inline-block; }
        .btn-primary { background: #667eea; color: white; }
        .btn-success { background: #10b981; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .card { background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); margin-bottom: 2rem; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .stat-card { background: white; padding: 1rem; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .stat-value { font-size: 2rem; font-weight: bold; color: #333; }
        .stat-label { color: #666; font-size: 0.9rem; }
        .status-active { color: #10b981; }
        .status-inactive { color: #ef4444; }
        .form-group { margin-bottom: 1rem; }
        .form-group label { display: block; margin-bottom: 0.5rem; font-weight: 500; }
        .form-group input { padding: 0.75rem; border: 1px solid #d1d5db; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="header">
        <h1>☁️ CloudWatch Integration</h1>
        <p>Manage CloudWatch metrics, alarms, and dashboards</p>
    </div>
    
    <div class="container">
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="card" style="background: #f0f9ff; border-left: 4px solid #0ea5e9; margin-bottom: 2rem;">
                    <strong>Info:</strong> {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value {% if monitoring_summary.get('metric_publishing_active') %}status-active{% else %}status-inactive{% endif %}">
                    {% if monitoring_summary.get('metric_publishing_active') %}Active{% else %}Inactive{% endif %}
                </div>
                <div class="stat-label">Metric Publishing</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ monitoring_summary.get('active_alarms', 0) }}</div>
                <div class="stat-label">Active Alarms</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ monitoring_summary.get('monitored_regions', 0) }}</div>
                <div class="stat-label">Regions</div>
            </div>
        </div>
        
        <div class="card">
            <h2>Metric Publishing</h2>
            <p>Publish custom DDoS protection metrics to CloudWatch</p>
            <div style="margin-top: 1rem; display: flex; gap: 1rem; align-items: end;">
                <form method="POST" action="/cloudwatch/start-publishing" style="display: inline;">
                    <div class="form-group">
                        <label>Publishing Interval (seconds)</label>
                        <input type="number" name="interval" value="60" min="30" max="300" style="width: 100px;">
                    </div>
                    <button type="submit" class="btn btn-success">▶️ Start Publishing</button>
                </form>
                <form method="POST" action="/cloudwatch/stop-publishing" style="display: inline;">
                    <button type="submit" class="btn btn-danger">⏹️ Stop Publishing</button>
                </form>
            </div>
        </div>
        
        <div class="card">
            <h2>CloudWatch Dashboard</h2>
            <p>Create a comprehensive dashboard for all monitored targets</p>
            <div style="margin-top: 1rem; display: flex; gap: 1rem; align-items: end;">
                <form method="POST" action="/cloudwatch/create-dashboard" style="display: inline;">
                    <div class="form-group">
                        <label>Dashboard Name</label>
                        <input type="text" name="dashboard_name" value="DDoSGuard-MultiTarget-Dashboard" style="width: 300px;">
                    </div>
                    <button type="submit" class="btn btn-primary">📊 Create Dashboard</button>
                </form>
            </div>
        </div>
        
        <div class="card">
            <h2>CloudWatch Alarms</h2>
            <p>Create default alarms for threat detection and system monitoring</p>
            <div style="margin-top: 1rem;">
                <form method="POST" action="/cloudwatch/create-alarms" style="display: inline;">
                    <button type="submit" class="btn btn-primary">🚨 Create Default Alarms</button>
                </form>
            </div>
        </div>
        
        <div class="card">
            <h3>Configuration Summary</h3>
            <ul>
                <li><strong>Namespace:</strong> {{ monitoring_summary.get('metric_namespace', 'DDoSGuard/Protection') }}</li>
                <li><strong>Dashboard:</strong> {{ monitoring_summary.get('dashboard_name', 'DDoSGuard-MultiTarget-Dashboard') }}</li>
                <li><strong>Publishing Interval:</strong> {{ monitoring_summary.get('publishing_interval', 60) }} seconds</li>
                <li><strong>CloudWatch Clients:</strong> {{ monitoring_summary.get('cloudwatch_clients', 0) }}</li>
                <li><strong>Logs Clients:</strong> {{ monitoring_summary.get('logs_clients', 0) }}</li>
            </ul>
            
            {% if monitoring_summary.get('cross_account_monitoring') %}
            <h4 style="margin-top: 1rem;">Cross-Account Monitoring</h4>
            <ul>
                <li><strong>Accounts:</strong> {{ monitoring_summary['cross_account_monitoring']['accounts_configured'] }}</li>
                <li><strong>VPC Targets:</strong> {{ monitoring_summary['cross_account_monitoring']['vpc_targets'] }}</li>
            </ul>
            {% endif %}
            
            {% if monitoring_summary.get('service_discovery') %}
            <h4 style="margin-top: 1rem;">Service Discovery</h4>
            <ul>
                <li><strong>Discovered Services:</strong> {{ monitoring_summary['service_discovery']['discovered_services'] }}</li>
                <li><strong>Auto-Monitored:</strong> {{ monitoring_summary['service_discovery']['auto_monitored'] }}</li>
            </ul>
            {% endif %}
        </div>
        
        <div style="margin-top: 2rem;">
            <a href="/" class="btn btn-primary">← Back to Dashboard</a>
        </div>
    </div>
</body>
</html>
"""
