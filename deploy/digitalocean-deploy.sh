#!/bin/bash
# DDoS Guard Proxy - DigitalOcean VPS Deployment Script
# Deploy the proxy on any DigitalOcean droplet

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration
DROPLET_NAME=${DROPLET_NAME:-"ddos-guard-proxy"}
DROPLET_SIZE=${DROPLET_SIZE:-"s-2vcpu-4gb"}  # 2 vCPU, 4GB RAM
DROPLET_REGION=${DROPLET_REGION:-"nyc1"}      # New York
DROPLET_IMAGE=${DROPLET_IMAGE:-"ubuntu-22-04-x64"}
SSH_KEY_NAME=${SSH_KEY_NAME:-"ddos-guard-key"}

echo -e "${GREEN}🚀 DDoS Guard Proxy - DigitalOcean Deployment${NC}"
echo "=================================================="

# Function to check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check prerequisites
echo -e "${YELLOW}📋 Checking prerequisites...${NC}"

if ! command_exists doctl; then
    echo -e "${RED}❌ DigitalOcean CLI (doctl) not found${NC}"
    echo "Install it from: https://docs.digitalocean.com/reference/doctl/"
    exit 1
fi

if ! command_exists docker; then
    echo -e "${RED}❌ Docker not found${NC}"
    echo "Install Docker from: https://docs.docker.com/get-docker/"
    exit 1
fi

# Authenticate with DigitalOcean
echo -e "${YELLOW}🔐 Checking DigitalOcean authentication...${NC}"
if ! doctl account get >/dev/null 2>&1; then
    echo -e "${RED}❌ Not authenticated with DigitalOcean${NC}"
    echo "Run: doctl auth init"
    exit 1
fi

echo -e "${GREEN}✅ Prerequisites check passed${NC}"

# Create SSH key if it doesn't exist
echo -e "${YELLOW}🔑 Setting up SSH key...${NC}"
if ! doctl compute ssh-key get "$SSH_KEY_NAME" >/dev/null 2>&1; then
    if [ ! -f ~/.ssh/id_rsa ]; then
        ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa -N ""
    fi
    doctl compute ssh-key import "$SSH_KEY_NAME" --public-key-file ~/.ssh/id_rsa.pub
    echo -e "${GREEN}✅ SSH key created and uploaded${NC}"
else
    echo -e "${GREEN}✅ SSH key already exists${NC}"
fi

# Create droplet
echo -e "${YELLOW}💧 Creating DigitalOcean droplet...${NC}"
if doctl compute droplet get "$DROPLET_NAME" >/dev/null 2>&1; then
    echo -e "${YELLOW}⚠️  Droplet '$DROPLET_NAME' already exists${NC}"
    DROPLET_IP=$(doctl compute droplet get "$DROPLET_NAME" --format PublicIPv4 --no-header)
else
    doctl compute droplet create "$DROPLET_NAME" \
        --size "$DROPLET_SIZE" \
        --region "$DROPLET_REGION" \
        --image "$DROPLET_IMAGE" \
        --ssh-keys "$SSH_KEY_NAME" \
        --enable-monitoring \
        --enable-ipv6 \
        --wait

    DROPLET_IP=$(doctl compute droplet get "$DROPLET_NAME" --format PublicIPv4 --no-header)
    echo -e "${GREEN}✅ Droplet created with IP: $DROPLET_IP${NC}"
fi

# Wait for droplet to be ready
echo -e "${YELLOW}⏳ Waiting for droplet to be ready...${NC}"
sleep 30

# Setup firewall
echo -e "${YELLOW}🔥 Configuring firewall...${NC}"
FIREWALL_NAME="ddos-guard-fw"
if ! doctl compute firewall get "$FIREWALL_NAME" >/dev/null 2>&1; then
    doctl compute firewall create \
        --name "$FIREWALL_NAME" \
        --inbound-rules "protocol:tcp,ports:22,sources:0.0.0.0/0,::0/0 protocol:tcp,ports:80,sources:0.0.0.0/0,::0/0 protocol:tcp,ports:443,sources:0.0.0.0/0,::0/0 protocol:tcp,ports:5000,sources:0.0.0.0/0,::0/0" \
        --outbound-rules "protocol:tcp,ports:all,destinations:0.0.0.0/0,::0/0 protocol:udp,ports:all,destinations:0.0.0.0/0,::0/0"
    
    doctl compute firewall add-droplets "$FIREWALL_NAME" --droplet-ids $(doctl compute droplet get "$DROPLET_NAME" --format ID --no-header)
    echo -e "${GREEN}✅ Firewall configured${NC}"
fi

# Create installation script
INSTALL_SCRIPT=$(cat << 'EOF'
#!/bin/bash
set -e

echo "🔧 Installing dependencies..."
apt-get update
apt-get install -y docker.io docker-compose git curl wget htop

# Start Docker
systemctl start docker
systemctl enable docker
usermod -aG docker ubuntu

echo "📁 Creating directories..."
mkdir -p /opt/ddos-guard/{config,ssl,logs,data}
chown -R ubuntu:ubuntu /opt/ddos-guard

echo "🐳 Installing Docker Compose..."
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose

echo "✅ Setup complete!"
EOF
)

# Deploy to droplet
echo -e "${YELLOW}🚀 Deploying to droplet...${NC}"

# Upload and run installation script
echo "$INSTALL_SCRIPT" | ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@$DROPLET_IP 'cat > install.sh && chmod +x install.sh && sudo ./install.sh'

# Upload project files
echo -e "${YELLOW}📦 Uploading project files...${NC}"
scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -r . ubuntu@$DROPLET_IP:/opt/ddos-guard/

# Create production configuration
PROD_CONFIG=$(cat << EOF
# DDoS Guard Proxy - Production Configuration
routes:
  - domain: "example.com"
    path_prefix: "/"
    backends:
      - name: "Backend Server"
        host: "your-backend-server.com"
        port: 80
        protocol: "http"
        health_check_path: "/health"
        weight: 100
    load_balance_method: "round_robin"
    rate_limit_rps: 1000
    enabled: true
EOF
)

echo "$PROD_CONFIG" | ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@$DROPLET_IP 'cat > /opt/ddos-guard/config/proxy_config.yaml'

# Start the service
echo -e "${YELLOW}🎬 Starting DDoS Guard Proxy...${NC}"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@$DROPLET_IP << 'EOF'
cd /opt/ddos-guard
sudo docker-compose up -d --build
echo "🎉 DDoS Guard Proxy is now running!"
EOF

# Show deployment info
echo ""
echo -e "${GREEN}🎉 Deployment Complete!${NC}"
echo "=================================="
echo -e "Droplet IP: ${GREEN}$DROPLET_IP${NC}"
echo -e "Proxy URL: ${GREEN}http://$DROPLET_IP${NC}"
echo -e "Dashboard: ${GREEN}http://$DROPLET_IP:5000${NC}"
echo -e "SSH Access: ${YELLOW}ssh ubuntu@$DROPLET_IP${NC}"
echo ""
echo -e "${YELLOW}📝 Next Steps:${NC}"
echo "1. Update config/proxy_config.yaml with your backend servers"
echo "2. Configure SSL certificates in ssl/ directory"
echo "3. Point your domain DNS to: $DROPLET_IP"
echo "4. Monitor logs: ssh ubuntu@$DROPLET_IP 'cd /opt/ddos-guard && docker-compose logs -f'"
echo ""
echo -e "${GREEN}💰 Monthly Cost: ~$24/month (2 vCPU, 4GB RAM droplet)${NC}"

# Create management script
cat > manage-droplet.sh << EOF
#!/bin/bash
# DDoS Guard Proxy Management Script

DROPLET_NAME="$DROPLET_NAME"
DROPLET_IP="$DROPLET_IP"

case "\$1" in
    status)
        doctl compute droplet get \$DROPLET_NAME
        ;;
    ssh)
        ssh ubuntu@\$DROPLET_IP
        ;;
    logs)
        ssh ubuntu@\$DROPLET_IP 'cd /opt/ddos-guard && docker-compose logs -f'
        ;;
    restart)
        ssh ubuntu@\$DROPLET_IP 'cd /opt/ddos-guard && docker-compose restart'
        ;;
    update)
        scp -r . ubuntu@\$DROPLET_IP:/opt/ddos-guard/
        ssh ubuntu@\$DROPLET_IP 'cd /opt/ddos-guard && docker-compose up -d --build'
        ;;
    destroy)
        echo "⚠️  This will permanently delete the droplet!"
        read -p "Are you sure? (yes/no): " confirm
        if [ "\$confirm" = "yes" ]; then
            doctl compute droplet delete \$DROPLET_NAME --force
            doctl compute firewall delete ddos-guard-fw --force
            echo "🗑️  Droplet destroyed"
        fi
        ;;
    *)
        echo "Usage: \$0 {status|ssh|logs|restart|update|destroy}"
        ;;
esac
EOF

chmod +x manage-droplet.sh
echo -e "${GREEN}📋 Management script created: ./manage-droplet.sh${NC}"
echo "   Usage: ./manage-droplet.sh {status|ssh|logs|restart|update|destroy}"