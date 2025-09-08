# WARP.md

This file provides guidance to WARP (warp.dev) when working with code in this repository.

## Project Overview

This is an intelligent DDoS Detection and Mitigation System designed to protect cloud applications on AWS. The system analyzes VPC Flow Logs, performs real-time packet capture, and automatically applies Network ACL (NACL) rules to block malicious traffic.

### Core Architecture

The system uses a hybrid detection approach:
- **Real-time Detection**: Raw packet capture for immediate threat detection (requires admin privileges)
- **Streaming Analytics**: Sub-second processing with sliding window analysis
- **VPC Flow Logs**: Comprehensive but delayed analysis via CloudWatch Logs Insights
- **System Fallback**: Uses psutil for network monitoring when raw sockets unavailable
- **Threat Correlation**: Multi-source correlation engine to reduce false positives

## Common Development Commands

### Basic Development Setup
```bash
# Setup virtual environment and dependencies
python3 -m venv .venv && .\.venv\Scripts\activate
pip install -r requirements.txt
pip install -r service_requirements.txt
```

### Running the System

#### Local Development (Safe Mode)
```bash
# Dry run with single check - no AWS modifications
python -m ddos_guard.main --dry-run --once --no-dashboard

# Full featured development mode with all monitoring
python -m ddos_guard.main --dry-run --enable-cross-vpc --enable-discovery --enable-cloudwatch --once
```

#### Production Monitoring
```bash
# Standard monitoring with dashboard
python -m ddos_guard.main

# Enhanced multi-target monitoring
python -m ddos_guard.main --enable-cross-vpc --enable-discovery --enable-cloudwatch

# Fast NACL manager for high-performance environments
python -m ddos_guard.main --fast-nacl
```

#### Legacy Mode
```bash
# Use only VPC Flow Logs detection (no real-time)
python -m ddos_guard.main --legacy
```

### Service API Development
```bash
# Start multi-tenant service API
python service_api.py

# API available at http://localhost:8000
# Health check: http://localhost:8000/health
```

### Testing Commands
```bash
# Run enhanced system tests
python test_enhanced_system.py

# Test individual components
python -m unittest test_enhanced_system.TestMultiTargetConfig
python -m unittest test_enhanced_system.TestCrossVPCMonitor
python -m unittest test_enhanced_system.TestDynamicDiscovery
python -m unittest test_enhanced_system.TestCloudWatchIntegration

# Test traffic simulator
python test_traffic_simulator.py

# Test web application
python test_webapp.py
```

### Docker Operations
```bash
# Build Docker image
docker build -t ddos-guard:latest .

# Quick local deployment
.\deploy\quick-deploy.sh

# Stop and remove
docker stop ddos-guard && docker rm ddos-guard

# View logs
docker logs -f ddos-guard
```

### AWS Deployment
```bash
# Full AWS ECS deployment
.\deploy\aws-ecs-deploy.sh

# Clean up all managed NACL rules
python -m ddos_guard.main --cleanup
```

## Key Configuration Files

- **`ddos_guard/config.py`**: Core system configuration and thresholds
- **`targets.yaml`**: Multi-target configuration (auto-generated or manual)
- **`.env`**: Environment variables (use deploy/.env.template)
- **`cross_account_config.json`**: Cross-account monitoring setup
- **`service_requirements.txt`**: Additional service API dependencies

## Architecture Components

### Detection Engines
- **`flowlogs_detector.py`**: CloudWatch Logs Insights queries for VPC Flow Logs
- **`realtime_detector.py`**: Raw socket packet capture and connection tracking
- **`hybrid_detector.py`**: Orchestrates all detection methods with threat correlation
- **`streaming_analytics.py`**: Real-time traffic analysis with sliding windows

### NACL Management
- **`aws_nacl.py`**: Standard AWS Network ACL rule management
- **`fast_nacl.py`**: Optimized batch processing for high-performance scenarios

### Multi-Target Support
- **`multi_target_config.py`**: Configuration management for multiple web applications
- **`cross_vpc_monitor.py`**: Cross-VPC and cross-account monitoring
- **`dynamic_discovery.py`**: Automatic discovery of web services
- **`universal_detector.py`**: Centralized monitoring across multiple targets

### Dashboard & API
- **`dashboard.py`**: Flask web interface with real-time monitoring
- **`service_api.py`**: Multi-tenant REST API for DDoS protection as a service

### Supporting Systems
- **`cloudwatch_integration.py`**: Custom metrics, alarms, and dashboards
- **`ml_scorer.py`**: Machine learning anomaly detection

## Environment Configuration

### Required AWS Permissions
The system needs extensive AWS permissions including EC2, VPC Flow Logs, CloudWatch, and cross-account access. See ENHANCED_README.md for the complete IAM policy.

### Key Environment Variables
```bash
# Core Configuration
AWS_REGION=us-east-1
TARGET_VPC_ID=vpc-08678fdd62e6bbc2d
TARGET_INSTANCE_ID=i-02fdd343671fbf558
TARGET_PRIVATE_IP=10.0.0.5

# Detection Thresholds  
PER_IP_CONN_THRESHOLD=300
UNIQUE_SRC_THRESHOLD=1000
MAX_ACTIVE_DENIES=500
BLOCK_EXPIRE_MINUTES=180

# Service Configuration
DRY_RUN=false
DASHBOARD_HOST=0.0.0.0
SERVICE_MODE=standalone
```

## Development Guidelines

### Testing Strategy
- Always test with `--dry-run` flag first to avoid AWS resource modifications
- Use `--once` flag for single-cycle testing during development
- The system includes comprehensive unit tests and integration tests
- Traffic simulator available for load testing scenarios

### Performance Considerations
- Real-time detection requires root/admin privileges for raw sockets
- Fast NACL manager provides better performance for high-traffic scenarios
- Multi-target monitoring scales to ~50ms per target per detection cycle
- Cross-VPC monitoring adds ~100ms per VPC per minute

### Security Notes
- System modifies AWS Network ACLs which can affect network connectivity
- Allowlist IPs are automatically exempt from blocking
- All AWS operations are logged and can be audited via CloudTrail
- Dashboard has basic authentication (admin/ddos123 by default)

### Docker Service Modes
The Docker container supports multiple service modes:
- `standalone`: Full system with API, detection, and dashboard
- `api`: Service API only
- `detector`: Detection engine only
- `dashboard`: Dashboard only
- `worker`: Background task worker

## Troubleshooting

### Common Issues
- **Raw socket access denied**: Run with admin privileges or system falls back to psutil monitoring
- **AWS permissions errors**: Verify IAM policies include all required EC2, CloudWatch, and Logs permissions
- **VPC Flow Logs not found**: Ensure Flow Logs are enabled and delivered to CloudWatch
- **Cross-account access**: Verify IAM roles and external IDs are configured correctly

### Debug Mode
```bash
# Enable verbose logging
$env:LOG_LEVEL="DEBUG"
python -m ddos_guard.main --dry-run --once
```

### Cleanup Commands
```bash
# Remove all managed NACL rules
python -m ddos_guard.main --cleanup

# Stop all services
docker stop ddos-guard
```

This system provides enterprise-grade DDoS protection with sophisticated multi-source threat detection, real-time response, and comprehensive monitoring capabilities across AWS environments.
