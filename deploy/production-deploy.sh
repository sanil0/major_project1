#!/bin/bash

# DDoS Guard Production Deployment Script
# This script deploys DDoS Guard in production with all necessary components

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
PROJECT_NAME="ddos-guard"
COMPOSE_FILE="docker-compose.production.yml"
ENV_FILE=".env"
CONFIG_FILE="config/production.yaml"

# Functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

check_requirements() {
    log_info "Checking requirements..."
    
    # Check if Docker is installed
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    
    # Check if Docker Compose is installed
    if ! command -v docker-compose &> /dev/null; then
        log_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    
    # Check if required files exist
    if [ ! -f "$COMPOSE_FILE" ]; then
        log_error "Docker Compose file not found: $COMPOSE_FILE"
        exit 1
    fi
    
    if [ ! -f "$CONFIG_FILE" ]; then
        log_error "Configuration file not found: $CONFIG_FILE"
        exit 1
    fi
    
    log_success "All requirements met"
}

generate_secrets() {
    log_info "Generating secrets..."
    
    # Generate random secrets if not set
    if [ -z "$SECRET_KEY" ]; then
        export SECRET_KEY=$(openssl rand -base64 32)
        log_info "Generated SECRET_KEY"
    fi
    
    if [ -z "$SESSION_SECRET" ]; then
        export SESSION_SECRET=$(openssl rand -base64 32)
        log_info "Generated SESSION_SECRET"
    fi
    
    if [ -z "$DB_PASSWORD" ]; then
        export DB_PASSWORD=$(openssl rand -base64 32)
        log_info "Generated DB_PASSWORD"
    fi
    
    if [ -z "$REDIS_PASSWORD" ]; then
        export REDIS_PASSWORD=$(openssl rand -base64 32)
        log_info "Generated REDIS_PASSWORD"
    fi
    
    if [ -z "$DASH_ADMIN_PASS" ]; then
        export DASH_ADMIN_PASS=$(openssl rand -base64 16)
        log_info "Generated DASH_ADMIN_PASS"
    fi
    
    if [ -z "$GRAFANA_PASSWORD" ]; then
        export GRAFANA_PASSWORD=$(openssl rand -base64 16)
        log_info "Generated GRAFANA_PASSWORD"
    fi
}

create_directories() {
    log_info "Creating necessary directories..."
    
    mkdir -p ssl
    mkdir -p logs
    mkdir -p data
    mkdir -p monitoring/prometheus
    mkdir -p monitoring/grafana/dashboards
    mkdir -p monitoring/grafana/datasources
    mkdir -p nginx
    mkdir -p scripts
    
    log_success "Directories created"
}

setup_ssl() {
    log_info "Setting up SSL certificates..."
    
    if [ ! -f "ssl/cert.pem" ] || [ ! -f "ssl/key.pem" ]; then
        log_warning "SSL certificates not found. Generating self-signed certificates..."
        
        # Generate self-signed certificate
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout ssl/key.pem \
            -out ssl/cert.pem \
            -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost"
        
        log_success "Self-signed SSL certificates generated"
        log_warning "For production, replace with real SSL certificates"
    else
        log_success "SSL certificates found"
    fi
}

setup_environment() {
    log_info "Setting up environment configuration..."
    
    if [ ! -f "$ENV_FILE" ]; then
        log_info "Creating environment file from template..."
        cp env.production.template "$ENV_FILE"
        
        # Update with generated secrets
        sed -i "s/your-secret-key-here-generate-new-one/$SECRET_KEY/g" "$ENV_FILE"
        sed -i "s/your-session-secret-here-generate-new-one/$SESSION_SECRET/g" "$ENV_FILE"
        sed -i "s/your-secure-database-password-here/$DB_PASSWORD/g" "$ENV_FILE"
        sed -i "s/your-secure-redis-password-here/$REDIS_PASSWORD/g" "$ENV_FILE"
        sed -i "s/your-secure-admin-password-here/$DASH_ADMIN_PASS/g" "$ENV_FILE"
        sed -i "s/your-secure-grafana-password-here/$GRAFANA_PASSWORD/g" "$ENV_FILE"
        
        log_success "Environment file created"
        log_warning "Please review and update $ENV_FILE with your actual values"
    else
        log_success "Environment file already exists"
    fi
}

setup_monitoring() {
    log_info "Setting up monitoring configuration..."
    
    # Create Prometheus configuration
    cat > monitoring/prometheus.yml << EOF
global:
  scrape_interval: 15s
  evaluation_interval: 15s

rule_files:
  - "rules/*.yml"

scrape_configs:
  - job_name: 'ddos-guard'
    static_configs:
      - targets: ['ddos-guard-proxy:9090']
    scrape_interval: 5s
    
  - job_name: 'postgres'
    static_configs:
      - targets: ['postgres:5432']
      
  - job_name: 'redis'
    static_configs:
      - targets: ['redis:6379']
EOF

    # Create Grafana datasource configuration
    cat > monitoring/grafana/datasources/prometheus.yml << EOF
apiVersion: 1

datasources:
  - name: Prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    editable: true
EOF

    log_success "Monitoring configuration created"
}

setup_nginx() {
    log_info "Setting up Nginx configuration..."
    
    cat > nginx/nginx.conf << EOF
events {
    worker_connections 1024;
}

http {
    upstream ddos_guard {
        server ddos-guard-proxy:80;
    }
    
    upstream dashboard {
        server ddos-guard-dashboard:5000;
    }
    
    server {
        listen 80;
        server_name _;
        
        # Redirect HTTP to HTTPS
        return 301 https://\$server_name\$request_uri;
    }
    
    server {
        listen 443 ssl http2;
        server_name _;
        
        ssl_certificate /etc/nginx/ssl/cert.pem;
        ssl_certificate_key /etc/nginx/ssl/key.pem;
        
        # SSL configuration
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
        ssl_prefer_server_ciphers on;
        
        # Security headers
        add_header X-Frame-Options DENY;
        add_header X-Content-Type-Options nosniff;
        add_header X-XSS-Protection "1; mode=block";
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        
        # Main proxy
        location / {
            proxy_pass http://ddos_guard;
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
        }
        
        # Dashboard
        location /dashboard {
            proxy_pass http://dashboard;
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
        }
    }
}
EOF

    log_success "Nginx configuration created"
}

setup_database() {
    log_info "Setting up database initialization script..."
    
    cat > scripts/init-db.sql << EOF
-- DDoS Guard Database Initialization
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create tables if they don't exist
CREATE TABLE IF NOT EXISTS customers (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    website VARCHAR(255),
    plan VARCHAR(50) DEFAULT 'free',
    api_key VARCHAR(255) UNIQUE NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS protection_targets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    customer_id UUID REFERENCES customers(id) ON DELETE CASCADE,
    domain VARCHAR(255) NOT NULL,
    backend_host VARCHAR(255) NOT NULL,
    backend_port INTEGER NOT NULL,
    enabled BOOLEAN DEFAULT true,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address INET NOT NULL,
    reason VARCHAR(255),
    threat_score FLOAT,
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    UNIQUE(ip_address)
);

CREATE TABLE IF NOT EXISTS attack_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip_address INET NOT NULL,
    domain VARCHAR(255),
    attack_type VARCHAR(100),
    threat_score FLOAT,
    blocked BOOLEAN DEFAULT false,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes
CREATE INDEX IF NOT EXISTS idx_customers_email ON customers(email);
CREATE INDEX IF NOT EXISTS idx_customers_api_key ON customers(api_key);
CREATE INDEX IF NOT EXISTS idx_protection_targets_customer_id ON protection_targets(customer_id);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_ip_address ON blocked_ips(ip_address);
CREATE INDEX IF NOT EXISTS idx_attack_logs_ip_address ON attack_logs(ip_address);
CREATE INDEX IF NOT EXISTS idx_attack_logs_created_at ON attack_logs(created_at);

-- Insert default admin user
INSERT INTO customers (name, email, website, plan, api_key) 
VALUES ('Admin', 'admin@example.com', 'https://example.com', 'enterprise', 'admin-api-key-123')
ON CONFLICT (email) DO NOTHING;
EOF

    log_success "Database initialization script created"
}

deploy_services() {
    log_info "Deploying services..."
    
    # Stop existing services
    docker-compose -f "$COMPOSE_FILE" down --remove-orphans
    
    # Build and start services
    docker-compose -f "$COMPOSE_FILE" up -d --build
    
    log_success "Services deployed"
}

wait_for_services() {
    log_info "Waiting for services to be ready..."
    
    # Wait for database
    log_info "Waiting for database..."
    timeout 60 bash -c 'until docker exec ddos-guard-postgres pg_isready -U ddos_guard -d ddos_guard; do sleep 2; done'
    
    # Wait for Redis
    log_info "Waiting for Redis..."
    timeout 60 bash -c 'until docker exec ddos-guard-redis redis-cli ping; do sleep 2; done'
    
    # Wait for main service
    log_info "Waiting for DDoS Guard proxy..."
    timeout 60 bash -c 'until curl -f http://localhost:8080/health; do sleep 2; done'
    
    log_success "All services are ready"
}

show_status() {
    log_info "Deployment Status:"
    echo ""
    
    # Show running containers
    docker-compose -f "$COMPOSE_FILE" ps
    
    echo ""
    log_info "Service URLs:"
    echo "  - DDoS Guard Proxy: http://localhost:80"
    echo "  - Dashboard: http://localhost:5000"
    echo "  - Prometheus: http://localhost:9090"
    echo "  - Grafana: http://localhost:3000"
    echo "  - Nginx: http://localhost:8080"
    
    echo ""
    log_info "Credentials:"
    echo "  - Dashboard Admin: admin / $DASH_ADMIN_PASS"
    echo "  - Grafana Admin: admin / $GRAFANA_PASSWORD"
    echo "  - Database: ddos_guard / $DB_PASSWORD"
    
    echo ""
    log_warning "Important:"
    echo "  1. Update your DNS to point to this server"
    echo "  2. Replace self-signed SSL certificates with real ones"
    echo "  3. Review and update configuration files"
    echo "  4. Set up monitoring alerts"
    echo "  5. Configure backup procedures"
}

cleanup() {
    log_info "Cleaning up..."
    # Remove any temporary files if needed
    log_success "Cleanup completed"
}

main() {
    log_info "Starting DDoS Guard Production Deployment"
    echo "=============================================="
    
    # Load environment variables if .env exists
    if [ -f "$ENV_FILE" ]; then
        source "$ENV_FILE"
    fi
    
    check_requirements
    generate_secrets
    create_directories
    setup_ssl
    setup_environment
    setup_monitoring
    setup_nginx
    setup_database
    deploy_services
    wait_for_services
    show_status
    cleanup
    
    log_success "DDoS Guard Production Deployment Completed!"
    echo "=============================================="
}

# Handle script interruption
trap cleanup EXIT

# Run main function
main "$@"
