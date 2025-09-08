# Additional HTML Templates for DDoS Guard Dashboard

WEBAPP_MANAGEMENT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web App Management - DDoS Guard</title>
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
        .logo h1 { font-size: 1.5rem; font-weight: 600; }
        .user-info { display: flex; align-items: center; gap: 1rem; }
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
        .nav-item { flex: 1; text-align: center; }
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
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .card {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            margin-bottom: 2rem;
        }
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            transition: all 0.2s;
            font-size: 1rem;
            margin-right: 1rem;
            margin-bottom: 1rem;
        }
        .btn-primary { background: #667eea; color: white; }
        .btn-success { background: #10b981; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .btn-warning { background: #f59e0b; color: white; }
        .btn:hover {
            transform: translateY(-1px);
            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
        }
        .status-card {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        .status-item {
            background: white;
            padding: 1.5rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            text-align: center;
        }
        .status-icon { font-size: 2rem; margin-bottom: 1rem; }
        .status-title { font-size: 1.1rem; font-weight: 600; margin-bottom: 0.5rem; }
        .status-value { font-size: 0.9rem; color: #666; }
        .alert {
            padding: 1rem;
            margin-bottom: 1rem;
            border-radius: 5px;
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        .alert.error {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
    </style>
</head>
<body>
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <h1>🌐 Web App Management</h1>
            </div>
            <div class="user-info">
                <a href="/" class="btn btn-primary">← Dashboard</a>
                <a href="/logout" class="btn btn-danger">Logout</a>
            </div>
        </div>
    </header>
    
    <nav class="nav">
        <div class="nav-content">
            <div class="nav-item">
                <a href="/">📊 Dashboard</a>
            </div>
            <div class="nav-item">
                <a href="/webapp" class="active">🌐 Web App</a>
            </div>
            <div class="nav-item">
                <a href="/protection">🛡️ Protection</a>
            </div>
            <div class="nav-item">
                <a href="/system">⚙️ System</a>
            </div>
            <div class="nav-item">
                <a href="/logs">📋 Logs</a>
            </div>
        </div>
    </nav>
    
    <main class="container">
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="alert">
                    {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <div class="status-card">
            <div class="status-item">
                <div class="status-icon">🌐</div>
                <div class="status-title">Calculator Web App</div>
                <div class="status-value">Running on port 80/443</div>
            </div>
            <div class="status-item">
                <div class="status-icon">🔗</div>
                <div class="status-title">Public URL</div>
                <div class="status-value">http://3.238.134.197</div>
            </div>
            <div class="status-item">
                <div class="status-icon">📊</div>
                <div class="status-title">Status</div>
                <div class="status-value" style="color: #10b981; font-weight: 600;">Online</div>
            </div>
            <div class="status-item">
                <div class="status-icon">🛡️</div>
                <div class="status-title">Protection</div>
                <div class="status-value" style="color: #10b981; font-weight: 600;">Active</div>
            </div>
        </div>
        
        <div class="card">
            <h2>🎛️ Web App Controls</h2>
            <p>Manage your calculator web application:</p>
            <div style="margin-top: 1.5rem;">
                <form method="POST" action="/webapp/restart" style="display: inline;">
                    <button type="submit" class="btn btn-warning" onclick="return confirm('Restart the web application?')">
                        🔄 Restart App
                    </button>
                </form>
                <form method="POST" action="/webapp/stop" style="display: inline;">
                    <button type="submit" class="btn btn-danger" onclick="return confirm('Stop the web application?')">
                        ⏹️ Stop App
                    </button>
                </form>
                <form method="POST" action="/webapp/start" style="display: inline;">
                    <button type="submit" class="btn btn-success">
                        ▶️ Start App
                    </button>
                </form>
            </div>
        </div>
        
        <div class="card">
            <h2>🔗 Quick Access</h2>
            <p>Direct links to your web application:</p>
            <div style="margin-top: 1.5rem;">
                <a href="http://3.238.134.197" target="_blank" class="btn btn-primary">
                    🌐 Open Calculator App
                </a>
                <a href="http://3.238.134.197" target="_blank" class="btn btn-primary">
                    📱 Mobile View
                </a>
            </div>
        </div>
        
        <div class="card">
            <h2>📊 App Statistics</h2>
            <p>Current web application metrics:</p>
            <div style="margin-top: 1.5rem; color: #666;">
                <p>• Uptime: Active</p>
                <p>• Response Time: < 100ms</p>
                <p>• Active Connections: Monitoring via DDoS Guard</p>
                <p>• Last Restart: Check system logs</p>
            </div>
        </div>
    </main>
</body>
</html>
"""

PROTECTION_MANAGEMENT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DDoS Protection - DDoS Guard</title>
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
        .logo h1 { font-size: 1.5rem; font-weight: 600; }
        .user-info { display: flex; align-items: center; gap: 1rem; }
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
        .nav-item { flex: 1; text-align: center; }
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
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .card {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            margin-bottom: 2rem;
        }
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            transition: all 0.2s;
            font-size: 1rem;
            margin-right: 1rem;
            margin-bottom: 1rem;
        }
        .btn-primary { background: #667eea; color: white; }
        .btn-success { background: #10b981; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .btn-warning { background: #f59e0b; color: white; }
        .btn:hover {
            transform: translateY(-1px);
            box-shadow: 0 2px 4px rgba(0,0,0,0.2);
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        .stat-item {
            background: white;
            padding: 1.5rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            text-align: center;
        }
        .stat-icon { font-size: 2rem; margin-bottom: 1rem; }
        .stat-title { font-size: 1.1rem; font-weight: 600; margin-bottom: 0.5rem; }
        .stat-value { font-size: 1.5rem; font-weight: bold; color: #333; }
        .alert {
            padding: 1rem;
            margin-bottom: 1rem;
            border-radius: 5px;
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        .table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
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
    </style>
</head>
<body>
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <h1>🛡️ DDoS Protection</h1>
            </div>
            <div class="user-info">
                <a href="/" class="btn btn-primary">← Dashboard</a>
                <a href="/logout" class="btn btn-danger">Logout</a>
            </div>
        </div>
    </header>
    
    <nav class="nav">
        <div class="nav-content">
            <div class="nav-item">
                <a href="/">📊 Dashboard</a>
            </div>
            <div class="nav-item">
                <a href="/webapp">🌐 Web App</a>
            </div>
            <div class="nav-item">
                <a href="/protection" class="active">🛡️ Protection</a>
            </div>
            <div class="nav-item">
                <a href="/system">⚙️ System</a>
            </div>
            <div class="nav-item">
                <a href="/logs">📋 Logs</a>
            </div>
        </div>
    </nav>
    
    <main class="container">
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                <div class="alert">
                    {{ messages[0] }}
                </div>
            {% endif %}
        {% endwith %}
        
        <div class="stats-grid">
            <div class="stat-item">
                <div class="stat-icon">🛡️</div>
                <div class="stat-title">Protection Mode</div>
                <div class="stat-value" style="color: #10b981;">
                    {% if hybrid_detector %}Hybrid Real-time{% else %}Legacy{% endif %}
                </div>
            </div>
            <div class="stat-item">
                <div class="stat-icon">🚫</div>
                <div class="stat-title">Blocked IPs</div>
                <div class="stat-value">0</div>
            </div>
            <div class="stat-item">
                <div class="stat-icon">⚠️</div>
                <div class="stat-title">Active Threats</div>
                <div class="stat-value">0</div>
            </div>
            <div class="stat-item">
                <div class="stat-icon">📊</div>
                <div class="stat-title">Detection Rate</div>
                <div class="stat-value">Real-time</div>
            </div>
        </div>
        
        <div class="card">
            <h2>🎛️ Protection Controls</h2>
            <p>Manage DDoS protection settings:</p>
            <div style="margin-top: 1.5rem;">
                <form method="POST" action="/protection/toggle" style="display: inline;">
                    <button type="submit" class="btn btn-warning">
                        🔄 Toggle Protection Mode
                    </button>
                </form>
                <a href="/stats" class="btn btn-primary">📊 View Live Stats</a>
                <a href="/threats" class="btn btn-warning">⚠️ Active Threats</a>
                <a href="/blocked" class="btn btn-danger">🚫 Blocked IPs</a>
            </div>
        </div>
        
        <div class="card">
            <h2>🔧 Detection Settings</h2>
            <p>Current detection thresholds:</p>
            <table class="table">
                <tr>
                    <th>Setting</th>
                    <th>Current Value</th>
                    <th>Description</th>
                </tr>
                <tr>
                    <td>Connection Threshold</td>
                    <td>100/minute</td>
                    <td>Max connections per IP per minute</td>
                </tr>
                <tr>
                    <td>Unique Sources</td>
                    <td>200/minute</td>
                    <td>Spike detection threshold</td>
                </tr>
                <tr>
                    <td>Block Duration</td>
                    <td>60 minutes</td>
                    <td>Auto-unblock after this time</td>
                </tr>
                <tr>
                    <td>Max Active Blocks</td>
                    <td>500</td>
                    <td>Maximum concurrent blocks</td>
                </tr>
            </table>
        </div>
        
        <div class="card">
            <h2>📈 Real-time Monitoring</h2>
            <p>Live protection statistics and controls:</p>
            <div style="margin-top: 1.5rem;">
                <iframe src="/stats" width="100%" height="400" frameborder="0" style="border-radius: 5px; background: white;"></iframe>
            </div>
        </div>
    </main>
</body>
</html>
"""

SYSTEM_MANAGEMENT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Management - DDoS Guard</title>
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
        .logo h1 { font-size: 1.5rem; font-weight: 600; }
        .user-info { display: flex; align-items: center; gap: 1rem; }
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
        .nav-item { flex: 1; text-align: center; }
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
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .card {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            margin-bottom: 2rem;
        }
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            transition: all 0.2s;
            font-size: 1rem;
            margin-right: 1rem;
            margin-bottom: 1rem;
        }
        .btn-primary { background: #667eea; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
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
    </style>
</head>
<body>
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <h1>⚙️ System Management</h1>
            </div>
            <div class="user-info">
                <a href="/" class="btn btn-primary">← Dashboard</a>
                <a href="/logout" class="btn btn-danger">Logout</a>
            </div>
        </div>
    </header>
    
    <nav class="nav">
        <div class="nav-content">
            <div class="nav-item">
                <a href="/">📊 Dashboard</a>
            </div>
            <div class="nav-item">
                <a href="/webapp">🌐 Web App</a>
            </div>
            <div class="nav-item">
                <a href="/protection">🛡️ Protection</a>
            </div>
            <div class="nav-item">
                <a href="/system" class="active">⚙️ System</a>
            </div>
            <div class="nav-item">
                <a href="/logs">📋 Logs</a>
            </div>
        </div>
    </nav>
    
    <main class="container">
        <div class="card">
            <h2>🖥️ System Information</h2>
            <table class="table">
                <tr>
                    <th>Property</th>
                    <th>Value</th>
                </tr>
                <tr>
                    <td>Hostname</td>
                    <td>{{ system_info.hostname | default('Unknown') }}</td>
                </tr>
                <tr>
                    <td>Operating System</td>
                    <td>{{ system_info.os | default('Unknown') }}</td>
                </tr>
                <tr>
                    <td>Architecture</td>
                    <td>{{ system_info.architecture | default('Unknown') }}</td>
                </tr>
                <tr>
                    <td>Python Version</td>
                    <td>{{ system_info.python_version | default('Unknown') }}</td>
                </tr>
                <tr>
                    <td>Boot Time</td>
                    <td>{{ system_info.boot_time | default('Unknown') }}</td>
                </tr>
                <tr>
                    <td>Active Processes</td>
                    <td>{{ system_info.processes | default('Unknown') }}</td>
                </tr>
            </table>
        </div>
        
        <div class="card">
            <h2>🔧 System Controls</h2>
            <p>System management and maintenance:</p>
            <div style="margin-top: 1.5rem;">
                <a href="/logs" class="btn btn-primary">📋 View System Logs</a>
                <a href="/stats" class="btn btn-primary">📊 Performance Stats</a>
            </div>
        </div>
    </main>
</body>
</html>
"""

LOGS_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Logs - DDoS Guard</title>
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
        .logo h1 { font-size: 1.5rem; font-weight: 600; }
        .user-info { display: flex; align-items: center; gap: 1rem; }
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
        .nav-item { flex: 1; text-align: center; }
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
        .container { max-width: 1200px; margin: 2rem auto; padding: 0 2rem; }
        .card {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            margin-bottom: 2rem;
        }
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
            transition: all 0.2s;
            font-size: 1rem;
            margin-right: 1rem;
        }
        .btn-primary { background: #667eea; color: white; }
        .btn-danger { background: #ef4444; color: white; }
        .log-container {
            background: #1a1a1a;
            color: #00ff00;
            padding: 1rem;
            border-radius: 5px;
            font-family: 'Courier New', monospace;
            font-size: 0.9rem;
            height: 600px;
            overflow-y: auto;
            white-space: pre-wrap;
            word-wrap: break-word;
        }
    </style>
    <script>
        // Auto-refresh logs every 10 seconds
        setTimeout(function() {
            location.reload();
        }, 10000);
    </script>
</head>
<body>
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <h1>📋 System Logs</h1>
            </div>
            <div class="user-info">
                <a href="/" class="btn btn-primary">← Dashboard</a>
                <a href="/logout" class="btn btn-danger">Logout</a>
            </div>
        </div>
    </header>
    
    <nav class="nav">
        <div class="nav-content">
            <div class="nav-item">
                <a href="/">📊 Dashboard</a>
            </div>
            <div class="nav-item">
                <a href="/webapp">🌐 Web App</a>
            </div>
            <div class="nav-item">
                <a href="/protection">🛡️ Protection</a>
            </div>
            <div class="nav-item">
                <a href="/system">⚙️ System</a>
            </div>
            <div class="nav-item">
                <a href="/logs" class="active">📋 Logs</a>
            </div>
        </div>
    </nav>
    
    <main class="container">
        <div class="card">
            <h2>📋 Recent System Logs (Last 100 entries)</h2>
            <p>Real-time system logs - auto-refreshes every 10 seconds</p>
            <div class="log-container">{{ logs }}</div>
        </div>
    </main>
</body>
</html>
"""
