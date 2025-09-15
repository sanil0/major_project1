# 🌍 Universal Deployment Guide - DDoS Guard Proxy

Deploy your **Cloudflare-like DDoS protection proxy** on ANY platform, cloud provider, or server worldwide!

## 🎯 **Deployment Options Overview**

Your DDoS Guard Proxy can be deployed **anywhere** with network connectivity:

| Platform | Deployment Method | Monthly Cost | Setup Time |
|----------|------------------|--------------|-------------|
| **Docker** | `docker-compose up` | $0 (your server) | 5 minutes |
| **Kubernetes** | `kubectl apply` | Varies by cluster | 10 minutes |
| **DigitalOcean** | Automated script | ~$24/month | 15 minutes |
| **AWS EC2** | Docker/K8s | ~$50/month | 10 minutes |
| **Google Cloud** | Docker/K8s | ~$45/month | 10 minutes |
| **Azure** | Docker/K8s | ~$48/month | 10 minutes |
| **Linode** | Docker | ~$20/month | 10 minutes |
| **Vultr** | Docker | ~$24/month | 10 minutes |
| **Bare Metal** | Docker/Native | $0 (your server) | 15 minutes |

---

## 🐳 **Method 1: Docker (Universal - Works Anywhere)**

**Best for**: Testing, development, small to medium deployments

### **Prerequisites**
- Docker and Docker Compose installed
- Server with 2GB+ RAM and network access to your backends

### **Quick Start**
```bash
# 1. Clone and setup
git clone <your-repo>
cd major_project

# 2. Create configuration
python -m ddos_guard.main --create-sample-config
mkdir -p config ssl logs data

# 3. Edit configuration
cp examples/proxy_config.yaml config/
# Edit config/proxy_config.yaml with your backends

# 4. Start the proxy
docker-compose up -d

# 5. Access services
# Proxy: http://your-server-ip:80
# Dashboard: http://your-server-ip:5000 (admin/ddos123)
```

### **Production Docker Setup**
```bash
# 1. Create production directories
mkdir -p config ssl logs data
chmod 755 config ssl logs data

# 2. Generate SSL certificates (or use Let's Encrypt)
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout ssl/key.pem -out ssl/cert.pem

# 3. Create production config
cp config/production.yaml config/proxy_config.yaml
# Edit with your backends and domains

# 4. Set secure environment variables
export SECRET_KEY="$(openssl rand -base64 32)"
export DASH_ADMIN_PASS="$(openssl rand -base64 16)"

# 5. Start with production settings
docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

---

## ☸️ **Method 2: Kubernetes (Any K8s Cluster)**

**Best for**: High availability, auto-scaling, enterprise deployments

### **Works on any Kubernetes cluster:**
- **AWS EKS**
- **Google GKE** 
- **Azure AKS**
- **DigitalOcean Kubernetes**
- **Self-hosted Kubernetes**
- **Local minikube/kind**

### **Deploy to Kubernetes**
```bash
# 1. Build and push image (optional - use pre-built)
docker build -f Dockerfile.proxy -t your-registry/ddos-guard-proxy:latest .
docker push your-registry/ddos-guard-proxy:latest

# 2. Update image in k8s/ddos-guard-deployment.yaml
sed -i 's/ddos-guard-proxy:latest/your-registry\/ddos-guard-proxy:latest/g' k8s/ddos-guard-deployment.yaml

# 3. Deploy to cluster
kubectl apply -f k8s/ddos-guard-deployment.yaml

# 4. Check status
kubectl get pods -n ddos-guard
kubectl get services -n ddos-guard

# 5. Access dashboard (port-forward or LoadBalancer)
kubectl port-forward -n ddos-guard svc/ddos-guard-dashboard 5000:5000
```

### **Scale the deployment**
```bash
# Manual scaling
kubectl scale deployment ddos-guard-proxy --replicas=5 -n ddos-guard

# Auto-scaling is configured via HPA (2-10 replicas based on CPU/memory)
kubectl get hpa -n ddos-guard
```

---

## 🌊 **Method 3: DigitalOcean (Automated)**

**Best for**: Quick cloud deployment, managed infrastructure

### **One-Command Deployment**
```bash
# 1. Install DigitalOcean CLI
curl -sL https://github.com/digitalocean/doctl/releases/download/v1.92.0/doctl-1.92.0-linux-amd64.tar.gz | tar -xzv
sudo mv doctl /usr/local/bin

# 2. Authenticate
doctl auth init

# 3. Deploy (creates droplet, configures firewall, deploys proxy)
chmod +x deploy/digitalocean-deploy.sh
./deploy/digitalocean-deploy.sh

# 4. Manage deployment
./manage-droplet.sh status    # Check status
./manage-droplet.sh logs      # View logs
./manage-droplet.sh ssh       # SSH into server
./manage-droplet.sh update    # Update code
./manage-droplet.sh destroy   # Delete everything
```

**Cost**: ~$24/month (2 vCPU, 4GB RAM droplet)

---

## ☁️ **Method 4: Major Cloud Providers**

### **AWS EC2**
```bash
# 1. Launch EC2 instance (Ubuntu 22.04, t3.large)
aws ec2 run-instances \
  --image-id ami-0c7217cdde317cfec \
  --instance-type t3.large \
  --key-name your-key \
  --security-groups ddos-guard-sg \
  --user-data file://deploy/cloud-init.sh

# 2. SSH and deploy
ssh -i your-key.pem ubuntu@instance-ip
git clone <your-repo> && cd major_project
docker-compose up -d
```

### **Google Cloud Platform**
```bash
# 1. Create VM
gcloud compute instances create ddos-guard-proxy \
  --zone=us-central1-a \
  --machine-type=e2-standard-2 \
  --image-family=ubuntu-2204-lts \
  --image-project=ubuntu-os-cloud \
  --tags=ddos-guard

# 2. Configure firewall
gcloud compute firewall-rules create ddos-guard-allow \
  --allow tcp:80,tcp:443,tcp:5000 \
  --source-ranges 0.0.0.0/0 \
  --target-tags ddos-guard

# 3. Deploy via SSH
gcloud compute ssh ddos-guard-proxy --zone=us-central1-a
# ... same deployment steps
```

### **Azure**
```bash
# 1. Create resource group and VM
az group create --name ddos-guard-rg --location eastus
az vm create \
  --resource-group ddos-guard-rg \
  --name ddos-guard-proxy \
  --image Ubuntu2204 \
  --size Standard_B2s \
  --admin-username azureuser \
  --generate-ssh-keys

# 2. Open ports
az vm open-port --resource-group ddos-guard-rg --name ddos-guard-proxy --port 80,443,5000

# 3. Deploy via SSH
# ... same deployment steps
```

---

## 🖥️ **Method 5: VPS Providers**

### **Linode**
```bash
# Similar to DigitalOcean
linode-cli linodes create \
  --type g6-standard-2 \
  --region us-east \
  --image linode/ubuntu22.04 \
  --authorized_keys "ssh-rsa YOUR_KEY"
```

### **Vultr**
```bash
# Use Vultr CLI or web interface
# Deploy Ubuntu 22.04, 2GB+ RAM
# Follow Docker deployment steps
```

### **Hetzner Cloud**
```bash
hcloud server create \
  --type cx21 \
  --image ubuntu-22.04 \
  --name ddos-guard-proxy \
  --ssh-key your-key
```

---

## 🏠 **Method 6: Bare Metal / On-Premises**

**Best for**: Maximum control, existing infrastructure, compliance requirements

### **Linux Server Setup**
```bash
# 1. Install Docker (Ubuntu/Debian)
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh
sudo usermod -aG docker $USER

# 2. Install Docker Compose
sudo curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose

# 3. Deploy
git clone <your-repo> && cd major_project
docker-compose up -d
```

### **Native Python Setup (without Docker)**
```bash
# 1. Install Python 3.11+
sudo apt update && sudo apt install -y python3.11 python3.11-venv python3-pip

# 2. Create virtual environment
python3.11 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
pip install -r service_requirements.txt

# 4. Create systemd service
sudo tee /etc/systemd/system/ddos-guard.service << EOF
[Unit]
Description=DDoS Guard Proxy
After=network.target

[Service]
Type=simple
User=$USER
WorkingDirectory=$(pwd)
Environment=PATH=$(pwd)/.venv/bin
ExecStart=$(pwd)/.venv/bin/python -m ddos_guard.main --config config/proxy_config.yaml
Restart=always

[Install]
WantedBy=multi-user.target
EOF

# 5. Start service
sudo systemctl enable ddos-guard
sudo systemctl start ddos-guard
```

---

## 🔧 **Configuration Guide**

### **Basic Configuration (`config/proxy_config.yaml`)**
```yaml
routes:
  - domain: "yourdomain.com"
    path_prefix: "/"
    backends:
      - name: "Your Backend Server"
        host: "10.0.1.100"    # Your backend IP/hostname
        port: 80              # Backend port
        protocol: "http"      # http or https
        health_check_path: "/health"
    load_balance_method: "round_robin"
    rate_limit_rps: 1000
    enabled: true
```

### **Multi-Backend Setup**
```yaml
routes:
  - domain: "api.example.com"
    backends:
      - name: "API Server 1"
        host: "10.0.1.10"  # Different VPC
        port: 8000
      - name: "API Server 2" 
        host: "52.1.2.3"   # Different cloud/region
        port: 8000
      - name: "API Server 3"
        host: "api-backup.partner.com"  # External partner
        port: 443
        protocol: "https"
```

### **Environment Variables**
```bash
# Security
export SECRET_KEY="your-secret-key"
export DASH_ADMIN_USER="admin"
export DASH_ADMIN_PASS="secure-password"

# Rate Limiting
export RATE_LIMIT_PER_IP=100
export RATE_LIMIT_GLOBAL=10000

# Geographic Filtering
export BLOCKED_COUNTRIES="CN,RU,KP,IR"
export SUSPICIOUS_COUNTRIES="CN,RU,KP,IR"

# SSL (if using)
export SSL_CERT_PATH="/app/ssl/cert.pem"
export SSL_KEY_PATH="/app/ssl/key.pem"
```

---

## 📊 **Post-Deployment Verification**

### **1. Health Checks**
```bash
# Check proxy health
curl http://your-server:5000/api/stats

# Check backend connectivity
curl -H "Host: yourdomain.com" http://your-server/

# Check challenge pages
curl -H "User-Agent: BadBot" http://your-server/
```

### **2. Performance Testing**
```bash
# Load testing with Apache Bench
ab -n 1000 -c 10 http://your-server/

# DDoS simulation
for i in {1..100}; do curl -H "X-Forwarded-For: 1.1.1.$i" http://your-server/ & done
```

### **3. Monitoring Dashboard**
- **URL**: `http://your-server:5000`
- **Login**: admin / your-password
- **Real-time stats**: Requests, blocks, backend health
- **API endpoints**: `/api/stats`, `/api/blocked`, `/api/routes`

---

## 🎯 **Next Steps After Deployment**

### **1. DNS Configuration**
```bash
# Point your domain to the proxy
# A record: yourdomain.com -> your-proxy-ip
# CNAME: www.yourdomain.com -> yourdomain.com
```

### **2. SSL Certificate Setup**
```bash
# Option 1: Let's Encrypt (recommended)
certbot certonly --standalone -d yourdomain.com

# Option 2: Self-signed (testing)
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout ssl/key.pem -out ssl/cert.pem

# Option 3: Commercial certificate (production)
# Upload your cert.pem and key.pem to ssl/ directory
```

### **3. Monitoring Setup**
- Set up log aggregation (ELK stack, Grafana)
- Configure alerting (PagerDuty, Slack)
- Monitor backend health and response times

### **4. Security Hardening**
- Review and adjust rate limiting thresholds
- Configure IP whitelists for admin access
- Enable geographic filtering if needed
- Regular security updates

---

## 🚨 **Troubleshooting**

### **Common Issues**

**1. Proxy not starting**
```bash
# Check logs
docker-compose logs ddos-guard-proxy
# or
systemctl status ddos-guard

# Common causes:
# - Port 80/443 already in use
# - Invalid configuration
# - Missing SSL certificates
```

**2. Backend connection issues**
```bash
# Test backend connectivity from proxy
docker exec -it ddos-guard-proxy curl http://backend-host:port/health

# Check network connectivity
# Ensure proxy can reach backends (VPC peering, firewall rules, etc.)
```

**3. High false positive rate**
```bash
# Adjust thresholds in config
BLOCK_THREAT_SCORE=0.9     # More lenient (default 0.8)
CHALLENGE_THREAT_SCORE=0.7 # More lenient (default 0.5)

# Add legitimate IPs to whitelist
WHITELISTED_IPS="203.0.113.0/24,198.51.100.0/24"
```

### **Performance Optimization**
```bash
# Scale horizontally
docker-compose up -d --scale ddos-guard-proxy=3

# Kubernetes scaling
kubectl scale deployment ddos-guard-proxy --replicas=5 -n ddos-guard

# Enable caching (Redis)
export REDIS_URL="redis://your-redis:6379/0"
```

---

## ✅ **Production Checklist**

- [ ] **Configuration**: Backend servers configured correctly
- [ ] **SSL/TLS**: Valid certificates installed
- [ ] **DNS**: Domain pointing to proxy IP
- [ ] **Security**: Strong passwords, secure keys
- [ ] **Monitoring**: Dashboard accessible, logs configured
- [ ] **Testing**: Load testing completed
- [ ] **Backup**: Configuration and certificates backed up
- [ ] **Documentation**: Team trained on operations

---

## 🎉 **You're All Set!**

Your **Cloudflare-like DDoS protection proxy** is now deployed and protecting your applications! 

🛡️ **Your applications in ANY VPC, cloud, or location are now protected from DDoS attacks!**

For support, check the troubleshooting section or review the logs for any issues.