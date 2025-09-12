# DDoS Guard Deployment Guide

## 🚀 Quick Start

This guide will help you deploy the Intelligent DDoS Detection and Mitigation System on AWS.

## Prerequisites

### 1. System Requirements
- **Python**: 3.8+ (tested with 3.8.0)
- **AWS Account**: With appropriate permissions
- **AWS CLI**: Configured with credentials
- **OS**: Windows/Linux/macOS supported

### 2. AWS Prerequisites
- VPC with Flow Logs enabled and delivered to CloudWatch Logs
- EC2 instance to host the DDoS Guard system
- Appropriate IAM permissions (see [IAM Permissions](#iam-permissions))

## 📦 Installation

### 1. Clone and Setup Environment

```bash
# Clone the repository
git clone <your-repo-url>
cd major_project

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
pip install -r service_requirements.txt  # Optional: for advanced features
```

### 2. Configuration

```bash
# Copy example environment file
cp .env.example .env

# Edit .env file with your AWS configuration
# Key variables to configure:
# - AWS_REGION
# - TARGET_VPC_ID
# - TARGET_INSTANCE_ID
# - TARGET_PRIVATE_IP
# - AWS_ACCESS_KEY_ID (optional if using IAM roles)
# - AWS_SECRET_ACCESS_KEY (optional if using IAM roles)
```

### 3. Validate Installation

```bash
# Test basic functionality (dry-run mode)
python -m ddos_guard.main --dry-run --once --no-dashboard

# Run comprehensive tests
python -m unittest test_enhanced_system.py -v
```

## 🔧 Configuration Options

### Basic Configuration (.env)

```env
# AWS Configuration
AWS_REGION=us-east-1
TARGET_VPC_ID=vpc-08678fdd62e6bbc2d
TARGET_INSTANCE_ID=i-02fdd343671fbf558
TARGET_PRIVATE_IP=10.0.0.5

# Detection Thresholds
PER_IP_CONN_THRESHOLD=300      # Connections per minute per IP
UNIQUE_SRC_THRESHOLD=1000      # Unique source IPs threshold
MAX_ACTIVE_DENIES=500          # Maximum concurrent blocks
BLOCK_EXPIRE_MINUTES=180       # Auto-expire blocks after 3 hours

# System Settings
DRY_RUN=false                  # Set to false for production
DASHBOARD_HOST=127.0.0.1       # Dashboard bind address
DASHBOARD_PORT=5000            # Dashboard port
DETECTOR_POLL_SECONDS=30       # Detection cycle interval
```

### Multi-Target Configuration (examples/targets.yaml)

Configure multiple web applications across regions and accounts:

```yaml
targets:
  - name: "Production Web App"
    instance_id: "i-02fdd343671fbf558"
    private_ip: "10.0.0.5"
    public_ip: "3.238.134.197"
    vpc_id: "vpc-08678fdd62e6bbc2d"
    region: "us-east-1"
    enabled: true
    ports: [80, 443]
```

## 🔒 IAM Permissions

Create an IAM policy with these permissions:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeInstances",
                "ec2:DescribeNetworkAcls",
                "ec2:DescribeSubnets",
                "ec2:DescribeVpcs",
                "ec2:DescribeFlowLogs",
                "ec2:CreateNetworkAclEntry",
                "ec2:ReplaceNetworkAclEntry",
                "ec2:DeleteNetworkAclEntry"
            ],
            "Resource": "*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "logs:StartQuery",
                "logs:GetQueryResults",
                "logs:StopQuery",
                "logs:DescribeLogGroups"
            ],
            "Resource": "arn:aws:logs:*:*:log-group:*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "cloudwatch:PutMetricData",
                "cloudwatch:GetMetricStatistics"
            ],
            "Resource": "*"
        }
    ]
}
```

## 🚀 Deployment Options

### Option 1: Basic Deployment (Single Target)

```bash
# Start with dry-run to test configuration
python -m ddos_guard.main --dry-run

# Once validated, start production monitoring
python -m ddos_guard.main
```

Access dashboard at: `http://127.0.0.1:5000/`

### Option 2: Advanced Multi-Target Deployment

```bash
# Enable all advanced features
python -m ddos_guard.main \
  --enable-cross-vpc \
  --enable-discovery \
  --enable-cloudwatch \
  --fast-nacl
```

### Option 3: Legacy Mode (Flow Logs Only)

```bash
# Use legacy detection for simpler setups
python -m ddos_guard.main --legacy
```

## 📊 Monitoring and Dashboards

### Built-in Web Dashboard

- **URL**: `http://127.0.0.1:5000/`
- **Features**: 
  - Real-time threat detection metrics
  - Active blocks listing
  - System health monitoring
  - Multi-target status overview

### CloudWatch Integration

Enable CloudWatch metrics publishing:

```bash
python -m ddos_guard.main --enable-cloudwatch
```

**Custom Metrics Published**:
- `DDoSGuard/Threats/Count` - Threat detections per minute
- `DDoSGuard/Blocks/Active` - Currently active blocks
- `DDoSGuard/System/Health` - System health score

## 🔄 Operational Procedures

### Daily Operations

1. **Monitor Dashboard**: Check `http://127.0.0.1:5000/` for threats
2. **Review Logs**: Check application logs for errors
3. **Validate Blocks**: Ensure legitimate traffic isn't blocked

### Weekly Maintenance

1. **Review Allowlist**: Update allowlisted IPs as needed
2. **Adjust Thresholds**: Fine-tune detection based on traffic patterns
3. **Update Configuration**: Add/remove monitored applications

### Monthly Tasks

1. **Cost Review**: Check AWS costs using `cost_analysis.md`
2. **Performance Tuning**: Optimize detection intervals
3. **Backup Configuration**: Save configuration files

## 🚨 Troubleshooting

### Common Issues

#### 1. "Raw socket creation failed" on Windows
- **Cause**: Administrator privileges required for raw sockets
- **Solution**: Run as Administrator or use `--legacy` mode
- **Alternative**: Deploy on Linux EC2 instance

#### 2. "No VPC Flow Logs found"
- **Cause**: VPC Flow Logs not configured
- **Solution**: Enable VPC Flow Logs in AWS Console
- **Delivery**: Ensure logs are delivered to CloudWatch

#### 3. AWS Permission Denied
- **Cause**: Insufficient IAM permissions
- **Solution**: Review and apply IAM policy above
- **Check**: Verify AWS credentials are configured

#### 4. High False Positives
- **Cause**: Thresholds too aggressive
- **Solution**: Increase `PER_IP_CONN_THRESHOLD`
- **Allowlist**: Add known good IPs to allowlist

### Debug Commands

```bash
# Test configuration loading
python -c "from ddos_guard import config; print('Config OK')"

# Validate AWS permissions
python -c "import boto3; print(boto3.Session().get_credentials())"

# Run single detection cycle
python -m ddos_guard.main --dry-run --once --no-dashboard

# Test specific components
python test_enhanced_system.py
```

## 💰 Cost Optimization

### Estimated Monthly Costs

| Traffic Level | VPC Flow Logs | Queries | Metrics | **Total** |
|---------------|---------------|---------|---------|-----------|
| **Small** (10K req/day) | $2 | $0.25 | $10.50 | **~$13** |
| **Medium** (500K req/day) | $25 | $1.50 | $19.50 | **~$46** |
| **High** (2M req/day) | $150 | $4.50 | $25.50 | **~$180** |

### Optimization Tips

1. **Reduce Query Frequency**: Increase `DETECTOR_POLL_SECONDS`
2. **Selective Monitoring**: Monitor only critical applications
3. **Off-Peak Scheduling**: Reduce monitoring during low-traffic hours
4. **Regional Consolidation**: Centralize monitoring where possible

## 🔧 Advanced Features

### Cross-VPC Monitoring

Monitor applications across multiple VPCs and AWS accounts:

```bash
python -m ddos_guard.main --enable-cross-vpc
```

Configure cross-account access in `examples/cross_account_config.json`

### Dynamic Service Discovery

Automatically discover and monitor new web applications:

```bash
python -m ddos_guard.main --enable-discovery --discovery-interval 300
```

### Fast NACL Manager

Use optimized batch processing for high-traffic environments:

```bash
python -m ddos_guard.main --fast-nacl
```

## 📚 Additional Resources

- **Cost Analysis**: See `cost_analysis.md` for detailed cost breakdown
- **SDK Documentation**: See `ddos_guard_sdk/README.md` for API integration
- **Example Configurations**: Check `examples/` directory
- **Traffic Testing**: Use `test_traffic_simulator.py` for load testing

## 🆘 Support

For issues and questions:

1. Check troubleshooting section above
2. Review log files for error messages
3. Run test suite to validate installation
4. Check AWS CloudWatch for system metrics

## 📝 Next Steps

After successful deployment:

1. Monitor system for 24-48 hours in dry-run mode
2. Fine-tune detection thresholds based on traffic patterns
3. Set up CloudWatch alarms for critical metrics
4. Configure backup and disaster recovery procedures
5. Train operations team on dashboard and procedures