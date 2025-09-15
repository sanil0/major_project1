# 🧪 DDoS Guard Testing Guide

## 📋 **Testing Overview**

This guide will help you thoroughly test your DDoS Guard project across all components and scenarios. We'll test everything from basic functionality to production load scenarios.

## 🎯 **Testing Phases**

### **Phase 1: Environment Setup & Basic Tests**
### **Phase 2: Core Functionality Tests**
### **Phase 3: DDoS Protection Tests**
### **Phase 4: Load & Performance Tests**
### **Phase 5: Production Readiness Tests**

---

## 🚀 **Phase 1: Environment Setup & Basic Tests**

### **1.1 Prerequisites Check**

First, let's verify your environment:

```bash
# Check Python version (3.8+ required)
python --version

# Check if virtual environment exists
ls -la .venv/

# Check Docker (if using containerized testing)
docker --version
docker-compose --version
```

### **1.2 Install Dependencies**

```bash
# Activate virtual environment
# Windows:
.venv\Scripts\activate
# Linux/Mac:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
pip install -r service_requirements.txt

# Install additional testing dependencies
pip install pytest pytest-asyncio pytest-cov requests locust
```

### **1.3 Basic Configuration Test**

```bash
# Test configuration loading
python -m ddos_guard.main --create-sample-config

# Verify configuration file was created
ls -la proxy_config.yaml

# Test configuration validation
python -m ddos_guard.main --config proxy_config.yaml --dry-run --once --no-dashboard
```

---

## 🔧 **Phase 2: Core Functionality Tests**

### **2.1 Proxy Engine Tests**

Let's test the core proxy functionality:

```bash
# Start a simple test backend server
python test_webapp.py &
BACKEND_PID=$!

# Wait for backend to start
sleep 3

# Test proxy with sample configuration
python -m ddos_guard.main --config proxy_config.yaml --no-dashboard &
PROXY_PID=$!

# Wait for proxy to start
sleep 5

# Test basic proxy functionality
curl -v http://localhost:80/
curl -v http://localhost:80/health

# Test with different headers
curl -H "User-Agent: TestBot" http://localhost:80/
curl -H "X-Forwarded-For: 192.168.1.100" http://localhost:80/

# Cleanup
kill $PROXY_PID $BACKEND_PID
```

### **2.2 Dashboard Tests**

```bash
# Start proxy with dashboard
python -m ddos_guard.main --config proxy_config.yaml &
PROXY_PID=$!

# Wait for services to start
sleep 5

# Test dashboard endpoints
curl http://localhost:5000/
curl http://localhost:5000/api/stats
curl http://localhost:5000/api/blocked
curl http://localhost:5000/api/routes

# Test dashboard authentication
curl -u admin:ddos123 http://localhost:5000/api/stats

# Cleanup
kill $PROXY_PID
```

### **2.3 Health Monitoring Tests**

```bash
# Test health monitoring system
python -c "
from ddos_guard.health_monitor import HealthMonitor
import yaml

# Load config
with open('config/production.yaml', 'r') as f:
    config = yaml.safe_load(f)

# Create health monitor
monitor = HealthMonitor(config)

# Run health checks
import asyncio
async def test_health():
    checks = await monitor.run_health_checks()
    for check in checks:
        print(f'{check.name}: {check.status} - {check.message}')

asyncio.run(test_health())
"
```

---

## 🛡️ **Phase 3: DDoS Protection Tests**

### **3.1 Rate Limiting Tests**

```bash
# Start proxy
python -m ddos_guard.main --config proxy_config.yaml --no-dashboard &
PROXY_PID=$!

# Wait for startup
sleep 5

# Test rate limiting
echo "Testing rate limiting..."

# Send requests rapidly to trigger rate limiting
for i in {1..200}; do
    curl -s -o /dev/null -w "%{http_code}\n" http://localhost:80/ &
done

# Wait for all requests to complete
wait

# Check if rate limiting kicked in
curl -v http://localhost:80/

# Cleanup
kill $PROXY_PID
```

### **3.2 Bot Detection Tests**

```bash
# Start proxy
python -m ddos_guard.main --config proxy_config.yaml --no-dashboard &
PROXY_PID=$!

sleep 5

# Test with suspicious user agents
echo "Testing bot detection..."

# Test various bot user agents
curl -H "User-Agent: BadBot/1.0" http://localhost:80/
curl -H "User-Agent: python-requests/2.25.1" http://localhost:80/
curl -H "User-Agent: curl/7.68.0" http://localhost:80/
curl -H "User-Agent: wget/1.20.3" http://localhost:80/

# Test with missing user agent
curl -H "User-Agent:" http://localhost:80/

# Cleanup
kill $PROXY_PID
```

### **3.3 Geographic Filtering Tests**

```bash
# Test with different IP addresses
echo "Testing geographic filtering..."

# Simulate requests from different countries
curl -H "X-Forwarded-For: 1.1.1.1" http://localhost:80/  # US
curl -H "X-Forwarded-For: 8.8.8.8" http://localhost:80/  # US
curl -H "X-Forwarded-For: 114.114.114.114" http://localhost:80/  # China (should be blocked)
curl -H "X-Forwarded-For: 1.2.3.4" http://localhost:80/  # Test IP
```

### **3.4 Challenge Page Tests**

```bash
# Test challenge page functionality
echo "Testing challenge pages..."

# Send request that should trigger challenge
curl -H "User-Agent: SuspiciousBot" -H "X-Forwarded-For: 1.2.3.4" http://localhost:80/

# Check if challenge page is served
curl -v http://localhost:80/ | grep -i "challenge\|javascript"
```

---

## 📊 **Phase 4: Load & Performance Tests**

### **4.1 Basic Load Testing**

```bash
# Install Apache Bench (if not installed)
# Ubuntu/Debian: sudo apt-get install apache2-utils
# Windows: Download from Apache website
# Mac: brew install httpd

# Start proxy
python -m ddos_guard.main --config proxy_config.yaml --no-dashboard &
PROXY_PID=$!

sleep 5

# Basic load test
echo "Running basic load test..."
ab -n 1000 -c 10 http://localhost:80/

# Higher load test
echo "Running high load test..."
ab -n 5000 -c 50 http://localhost:80/

# Cleanup
kill $PROXY_PID
```

### **4.2 Advanced Load Testing with Locust**

```python
# Create locustfile.py for advanced testing
cat > locustfile.py << 'EOF'
from locust import HttpUser, task, between
import random

class DDoSGuardUser(HttpUser):
    wait_time = between(1, 3)
    
    @task(3)
    def normal_request(self):
        """Normal user behavior"""
        self.client.get("/")
    
    @task(1)
    def suspicious_request(self):
        """Suspicious user behavior"""
        headers = {
            "User-Agent": random.choice([
                "BadBot/1.0",
                "python-requests/2.25.1",
                "curl/7.68.0"
            ])
        }
        self.client.get("/", headers=headers)
    
    @task(1)
    def rapid_requests(self):
        """Rapid requests to test rate limiting"""
        for _ in range(10):
            self.client.get("/")
EOF

# Run Locust test
echo "Starting Locust load test..."
locust -f locustfile.py --host=http://localhost:80 --users=100 --spawn-rate=10 --run-time=60s --headless
```

### **4.3 Memory and CPU Monitoring**

```bash
# Monitor system resources during testing
echo "Monitoring system resources..."

# Start monitoring in background
top -b -n 1 > system_baseline.txt &

# Run load test
ab -n 10000 -c 100 http://localhost:80/ &

# Monitor during test
top -b -n 1 > system_under_load.txt

# Compare results
echo "Baseline:"
cat system_baseline.txt | head -20
echo "Under Load:"
cat system_under_load.txt | head -20
```

---

## 🏭 **Phase 5: Production Readiness Tests**

### **5.1 Docker Container Tests**

```bash
# Test Docker build
echo "Testing Docker build..."
docker build -f Dockerfile.proxy -t ddos-guard-proxy:test .

# Test Docker Compose
echo "Testing Docker Compose..."
docker-compose -f docker-compose.production.yml up -d

# Wait for services to start
sleep 30

# Test all services
curl http://localhost:80/
curl http://localhost:5000/
curl http://localhost:9090/metrics

# Check container health
docker-compose -f docker-compose.production.yml ps

# Cleanup
docker-compose -f docker-compose.production.yml down
```

### **5.2 Configuration Validation**

```bash
# Test production configuration
echo "Testing production configuration..."

# Validate YAML syntax
python -c "
import yaml
with open('config/production.yaml', 'r') as f:
    config = yaml.safe_load(f)
print('✅ Production config is valid YAML')
"

# Test environment variable loading
python -c "
import os
from dotenv import load_dotenv
load_dotenv('env.production.template')
print('✅ Environment template loaded successfully')
"
```

### **5.3 Security Tests**

```bash
# Test SSL/TLS configuration
echo "Testing SSL configuration..."

# Generate test certificates
mkdir -p ssl
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout ssl/key.pem -out ssl/cert.pem \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost"

# Test HTTPS
python -m ddos_guard.main --config config/production.yaml --ssl-cert ssl/cert.pem --ssl-key ssl/key.pem &
PROXY_PID=$!

sleep 5

# Test HTTPS endpoint
curl -k https://localhost:443/

# Cleanup
kill $PROXY_PID
```

### **5.4 Database and Cache Tests**

```bash
# Test database connectivity
echo "Testing database connectivity..."

# Start with database
docker-compose -f docker-compose.production.yml up -d postgres redis

sleep 10

# Test database connection
docker exec ddos-guard-postgres psql -U ddos_guard -d ddos_guard -c "SELECT 1;"

# Test Redis connection
docker exec ddos-guard-redis redis-cli ping

# Cleanup
docker-compose -f docker-compose.production.yml down
```

---

## 📈 **Phase 6: Monitoring and Alerting Tests**

### **6.1 Health Check Tests**

```bash
# Test health check endpoints
echo "Testing health check endpoints..."

# Start proxy with health monitoring
python -m ddos_guard.main --config config/production.yaml &
PROXY_PID=$!

sleep 5

# Test health endpoints
curl http://localhost:8080/health
curl http://localhost:9090/metrics

# Test health monitoring
python -c "
import asyncio
from ddos_guard.health_monitor import HealthMonitor
import yaml

async def test_health_monitoring():
    with open('config/production.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    monitor = HealthMonitor(config)
    checks = await monitor.run_health_checks()
    
    print('Health Check Results:')
    for check in checks:
        print(f'  {check.name}: {check.status}')
    
    summary = monitor.get_health_summary()
    print(f'Overall Status: {summary[\"status\"]}')

asyncio.run(test_health_monitoring())
"

# Cleanup
kill $PROXY_PID
```

### **6.2 Alert Testing**

```bash
# Test alert system
echo "Testing alert system..."

# Configure test alerts
export ALERT_FROM_EMAIL="test@example.com"
export ALERT_TO_EMAIL="admin@example.com"

# Test alert conditions
python -c "
import asyncio
from ddos_guard.health_monitor import HealthMonitor
import yaml

async def test_alerts():
    with open('config/production.yaml', 'r') as f:
        config = yaml.safe_load(f)
    
    monitor = HealthMonitor(config)
    alerts = await monitor.check_alerts()
    
    print(f'Triggered alerts: {len(alerts)}')
    for alert in alerts:
        print(f'  {alert[\"name\"]}: {alert[\"severity\"]}')

asyncio.run(test_alerts())
"
```

---

## 🎯 **Phase 7: Integration Tests**

### **7.1 Website Frontend Tests**

```bash
# Test website functionality
echo "Testing website frontend..."

# Start a simple web server for the website
cd website
python -m http.server 8080 &
WEB_PID=$!

sleep 2

# Test website pages
curl http://localhost:8080/
curl http://localhost:8080/dashboard.html
curl http://localhost:8080/integration-guide.html

# Test JavaScript functionality
echo "Testing JavaScript functionality..."
# Open browser and test:
# 1. Login modal
# 2. Contact form
# 3. Signup process
# 4. Dashboard navigation

# Cleanup
kill $WEB_PID
cd ..
```

### **7.2 API Integration Tests**

```bash
# Test API endpoints
echo "Testing API integration..."

# Start proxy with API
python -m ddos_guard.main --config proxy_config.yaml &
PROXY_PID=$!

sleep 5

# Test API endpoints
curl -X POST http://localhost:8000/api/v1/customers \
    -H "Content-Type: application/json" \
    -d '{"name":"Test Company","email":"test@example.com","website":"https://example.com","plan":"free"}'

curl http://localhost:8000/api/v1/status
curl http://localhost:8000/api/v1/stats

# Cleanup
kill $PROXY_PID
```

---

## 📋 **Test Results Checklist**

### **✅ Basic Functionality**
- [ ] Proxy starts successfully
- [ ] Backend connections work
- [ ] Dashboard loads and functions
- [ ] Configuration loads correctly
- [ ] Health checks pass

### **✅ DDoS Protection**
- [ ] Rate limiting works
- [ ] Bot detection functions
- [ ] Geographic filtering works
- [ ] Challenge pages display
- [ ] Threat scoring operates

### **✅ Performance**
- [ ] Handles 1000+ RPS
- [ ] Memory usage < 2GB
- [ ] CPU usage < 80%
- [ ] Response time < 100ms
- [ ] No memory leaks

### **✅ Production Readiness**
- [ ] Docker containers work
- [ ] SSL/TLS functions
- [ ] Database connectivity
- [ ] Monitoring works
- [ ] Alerts function

### **✅ Security**
- [ ] SSL certificates work
- [ ] Security headers present
- [ ] Input validation works
- [ ] Authentication functions
- [ ] No security vulnerabilities

---

## 🚨 **Troubleshooting Common Issues**

### **Issue: Proxy won't start**
```bash
# Check port availability
netstat -tulpn | grep :80
netstat -tulpn | grep :443

# Check configuration
python -m ddos_guard.main --config proxy_config.yaml --dry-run --once --no-dashboard
```

### **Issue: Backend connection failed**
```bash
# Check backend connectivity
curl http://backend-host:port/health

# Check network connectivity
ping backend-host
telnet backend-host port
```

### **Issue: High memory usage**
```bash
# Monitor memory usage
top -p $(pgrep -f "ddos_guard")
ps aux | grep ddos_guard

# Check for memory leaks
python -c "
import psutil
import time
while True:
    process = psutil.Process()
    print(f'Memory: {process.memory_info().rss / 1024 / 1024:.2f} MB')
    time.sleep(5)
"
```

### **Issue: Rate limiting too aggressive**
```bash
# Adjust rate limiting in config
# Edit proxy_config.yaml or production.yaml
# Reduce rate_limit_per_ip or rate_limit_global
```

---

## 📊 **Performance Benchmarks**

### **Expected Performance Metrics**

| Metric | Target | Acceptable | Poor |
|--------|--------|------------|------|
| **Response Time** | < 10ms | < 100ms | > 500ms |
| **Throughput** | > 10,000 RPS | > 1,000 RPS | < 100 RPS |
| **Memory Usage** | < 1GB | < 2GB | > 4GB |
| **CPU Usage** | < 50% | < 80% | > 95% |
| **Error Rate** | < 0.1% | < 1% | > 5% |

### **Load Testing Scenarios**

1. **Light Load**: 100 users, 1 RPS per user
2. **Medium Load**: 1,000 users, 5 RPS per user
3. **Heavy Load**: 10,000 users, 10 RPS per user
4. **DDoS Simulation**: 100,000+ requests from multiple IPs

---

## 🎉 **Testing Complete!**

Once you've completed all testing phases, your DDoS Guard system will be fully validated and ready for production deployment. The comprehensive testing ensures:

- ✅ **Functionality**: All features work as expected
- ✅ **Performance**: System can handle production loads
- ✅ **Security**: Protection mechanisms are effective
- ✅ **Reliability**: System is stable and robust
- ✅ **Monitoring**: Health checks and alerts function properly

Your DDoS Guard is now ready to protect applications in production! 🛡️
