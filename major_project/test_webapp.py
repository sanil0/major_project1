#!/usr/bin/env python3
"""
Simple test web application to demonstrate DDoS detection and mitigation.
This simulates your actual web application.
"""

from flask import Flask, request, jsonify
import time
import threading
from collections import defaultdict, deque
import datetime

app = Flask(__name__)

# Track request statistics
request_stats = defaultdict(lambda: {'count': 0, 'last_requests': deque(maxlen=100)})
stats_lock = threading.Lock()

@app.route('/')
def home():
    """Main page - simulates your web application"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR') or \
                request.environ.get('HTTP_X_REAL_IP') or \
                request.remote_addr
    
    # Track this request
    with stats_lock:
        request_stats[client_ip]['count'] += 1
        request_stats[client_ip]['last_requests'].append(time.time())
    
    return f"""
    <html>
    <head><title>Test Web Application</title></head>
    <body>
        <h1>🌐 Test Web Application</h1>
        <p><strong>Your IP:</strong> {client_ip}</p>
        <p><strong>Time:</strong> {datetime.datetime.now()}</p>
        <p><strong>Total Requests from your IP:</strong> {request_stats[client_ip]['count']}</p>
        <hr>
        <p>This is a test application for DDoS Guard demonstration.</p>
        <p>Normal users should see this page. Attack traffic will be blocked by DDoS Guard.</p>
    </body>
    </html>
    """

@app.route('/api/status')
def api_status():
    """API endpoint - another target for attacks"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR') or \
                request.environ.get('HTTP_X_REAL_IP') or \
                request.remote_addr
    
    with stats_lock:
        request_stats[client_ip]['count'] += 1
        request_stats[client_ip]['last_requests'].append(time.time())
    
    return jsonify({
        'status': 'ok',
        'client_ip': client_ip,
        'timestamp': datetime.datetime.now().isoformat(),
        'requests_from_ip': request_stats[client_ip]['count']
    })

@app.route('/api/heavy')
def api_heavy():
    """Heavy computation endpoint - simulates resource-intensive operation"""
    client_ip = request.environ.get('HTTP_X_FORWARDED_FOR') or \
                request.environ.get('HTTP_X_REAL_IP') or \
                request.remote_addr
    
    with stats_lock:
        request_stats[client_ip]['count'] += 1
        request_stats[client_ip]['last_requests'].append(time.time())
    
    # Simulate some processing time
    time.sleep(0.1)
    
    return jsonify({
        'result': 'heavy_computation_complete',
        'client_ip': client_ip,
        'processing_time': '0.1s'
    })

@app.route('/stats')
def stats():
    """Show request statistics"""
    current_time = time.time()
    stats_data = {}
    
    with stats_lock:
        for ip, data in request_stats.items():
            recent_requests = [t for t in data['last_requests'] if current_time - t <= 60]  # Last minute
            stats_data[ip] = {
                'total_requests': data['count'],
                'requests_last_minute': len(recent_requests),
                'requests_per_minute': len(recent_requests)
            }
    
    return jsonify({
        'current_time': datetime.datetime.now().isoformat(),
        'client_statistics': stats_data
    })

if __name__ == '__main__':
    print("🌐 Starting Test Web Application...")
    print("📍 This simulates your actual web application")
    print("🔗 Access from other devices at: http://<your-local-ip>:8000")
    print("🛡️ DDoS Guard should detect and block attack traffic to this server")
    print("")
    
    # Run on all interfaces so it can be accessed from other devices
    app.run(host='0.0.0.0', port=8000, debug=False, threaded=True)
