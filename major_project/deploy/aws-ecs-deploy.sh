#!/bin/bash
# AWS ECS Deployment Script for DDoS Guard Service

set -e

echo "🛡️ DDoS Guard - AWS ECS Deployment"
echo "====================================="

# Configuration
AWS_REGION=${AWS_REGION:-us-east-1}
CLUSTER_NAME=${CLUSTER_NAME:-ddos-guard-cluster}
SERVICE_NAME=${SERVICE_NAME:-ddos-guard-service}
ECR_REPOSITORY=${ECR_REPOSITORY:-ddos-guard}
TASK_FAMILY=${TASK_FAMILY:-ddos-guard-task}
CPU=${CPU:-1024}
MEMORY=${MEMORY:-2048}
DESIRED_COUNT=${DESIRED_COUNT:-2}

echo "Region: $AWS_REGION"
echo "Cluster: $CLUSTER_NAME"
echo "Service: $SERVICE_NAME"
echo ""

# Step 1: Check AWS CLI configuration
echo "1. Checking AWS configuration..."
if ! aws sts get-caller-identity > /dev/null 2>&1; then
    echo "❌ AWS CLI not configured. Please run 'aws configure'"
    exit 1
fi

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
ECR_URI="$AWS_ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/$ECR_REPOSITORY"
echo "✅ AWS Account: $AWS_ACCOUNT_ID"

# Step 2: Create ECR repository if it doesn't exist
echo ""
echo "2. Setting up ECR repository..."
if ! aws ecr describe-repositories --repository-names $ECR_REPOSITORY --region $AWS_REGION > /dev/null 2>&1; then
    echo "Creating ECR repository: $ECR_REPOSITORY"
    aws ecr create-repository \
        --repository-name $ECR_REPOSITORY \
        --region $AWS_REGION \
        --image-scanning-configuration scanOnPush=true
else
    echo "✅ ECR repository exists: $ECR_REPOSITORY"
fi

# Step 3: Build and push Docker image
echo ""
echo "3. Building and pushing Docker image..."

# Get ECR login token
aws ecr get-login-password --region $AWS_REGION | docker login --username AWS --password-stdin $ECR_URI

# Build image
echo "Building Docker image..."
docker build -t $ECR_REPOSITORY:latest ..

# Tag and push
echo "Tagging and pushing to ECR..."
docker tag $ECR_REPOSITORY:latest $ECR_URI:latest
docker tag $ECR_REPOSITORY:latest $ECR_URI:$(date +%Y%m%d-%H%M%S)
docker push $ECR_URI:latest
docker push $ECR_URI:$(date +%Y%m%d-%H%M%S)

echo "✅ Image pushed to: $ECR_URI:latest"

# Step 4: Create ECS cluster if it doesn't exist
echo ""
echo "4. Setting up ECS cluster..."
if ! aws ecs describe-clusters --clusters $CLUSTER_NAME --region $AWS_REGION --query 'clusters[0].status' --output text | grep -q ACTIVE; then
    echo "Creating ECS cluster: $CLUSTER_NAME"
    aws ecs create-cluster \
        --cluster-name $CLUSTER_NAME \
        --capacity-providers FARGATE \
        --default-capacity-provider-strategy capacityProvider=FARGATE,weight=1 \
        --region $AWS_REGION
else
    echo "✅ ECS cluster exists: $CLUSTER_NAME"
fi

# Step 5: Create task definition
echo ""
echo "5. Creating task definition..."
cat > task-definition.json << EOF
{
  "family": "$TASK_FAMILY",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "$CPU",
  "memory": "$MEMORY",
  "executionRoleArn": "arn:aws:iam::$AWS_ACCOUNT_ID:role/ecsTaskExecutionRole",
  "taskRoleArn": "arn:aws:iam::$AWS_ACCOUNT_ID:role/ecsTaskRole",
  "containerDefinitions": [
    {
      "name": "ddos-guard-api",
      "image": "$ECR_URI:latest",
      "portMappings": [
        {
          "containerPort": 8000,
          "protocol": "tcp"
        }
      ],
      "environment": [
        {"name": "SERVICE_MODE", "value": "api"},
        {"name": "AWS_REGION", "value": "$AWS_REGION"},
        {"name": "DRY_RUN", "value": "false"},
        {"name": "DASHBOARD_HOST", "value": "0.0.0.0"},
        {"name": "API_PORT", "value": "8000"}
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/ddos-guard",
          "awslogs-region": "$AWS_REGION",
          "awslogs-stream-prefix": "ecs"
        }
      },
      "essential": true
    },
    {
      "name": "ddos-guard-detector",
      "image": "$ECR_URI:latest",
      "environment": [
        {"name": "SERVICE_MODE", "value": "detector"},
        {"name": "AWS_REGION", "value": "$AWS_REGION"},
        {"name": "DRY_RUN", "value": "false"}
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/ddos-guard",
          "awslogs-region": "$AWS_REGION",
          "awslogs-stream-prefix": "detector"
        }
      },
      "essential": false
    }
  ]
}
EOF

# Register task definition
aws ecs register-task-definition \
    --cli-input-json file://task-definition.json \
    --region $AWS_REGION

echo "✅ Task definition registered: $TASK_FAMILY"

# Step 6: Create CloudWatch log group
echo ""
echo "6. Creating CloudWatch log group..."
if ! aws logs describe-log-groups --log-group-name-prefix "/ecs/ddos-guard" --region $AWS_REGION | grep -q "/ecs/ddos-guard"; then
    aws logs create-log-group --log-group-name "/ecs/ddos-guard" --region $AWS_REGION
    echo "✅ Log group created: /ecs/ddos-guard"
else
    echo "✅ Log group exists: /ecs/ddos-guard"
fi

# Step 7: Get default VPC and subnets
echo ""
echo "7. Getting VPC configuration..."
VPC_ID=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text --region $AWS_REGION)
SUBNET_IDS=$(aws ec2 describe-subnets --filters Name=vpc-id,Values=$VPC_ID --query 'Subnets[*].SubnetId' --output text --region $AWS_REGION)
SECURITY_GROUP_ID=$(aws ec2 describe-security-groups --filters Name=group-name,Values=default Name=vpc-id,Values=$VPC_ID --query 'SecurityGroups[0].GroupId' --output text --region $AWS_REGION)

echo "VPC: $VPC_ID"
echo "Subnets: $SUBNET_IDS"
echo "Security Group: $SECURITY_GROUP_ID"

# Step 8: Create or update ECS service
echo ""
echo "8. Deploying ECS service..."

# Convert subnet IDs to comma-separated list for JSON
SUBNET_LIST=$(echo $SUBNET_IDS | sed 's/ /","/g' | sed 's/^/"/' | sed 's/$/"/')

# Check if service exists
if aws ecs describe-services --cluster $CLUSTER_NAME --services $SERVICE_NAME --region $AWS_REGION --query 'services[0].status' --output text | grep -q ACTIVE; then
    echo "Updating existing service..."
    aws ecs update-service \
        --cluster $CLUSTER_NAME \
        --service $SERVICE_NAME \
        --task-definition $TASK_FAMILY \
        --desired-count $DESIRED_COUNT \
        --region $AWS_REGION
else
    echo "Creating new service..."
    aws ecs create-service \
        --cluster $CLUSTER_NAME \
        --service-name $SERVICE_NAME \
        --task-definition $TASK_FAMILY \
        --desired-count $DESIRED_COUNT \
        --launch-type FARGATE \
        --network-configuration "awsvpcConfiguration={subnets=[$SUBNET_LIST],securityGroups=[$SECURITY_GROUP_ID],assignPublicIp=ENABLED}" \
        --region $AWS_REGION
fi

echo "✅ ECS service deployed: $SERVICE_NAME"

# Step 9: Wait for service to stabilize
echo ""
echo "9. Waiting for service to stabilize..."
aws ecs wait services-stable \
    --cluster $CLUSTER_NAME \
    --services $SERVICE_NAME \
    --region $AWS_REGION

# Step 10: Get service information
echo ""
echo "10. Getting service information..."
TASK_ARN=$(aws ecs list-tasks --cluster $CLUSTER_NAME --service-name $SERVICE_NAME --query 'taskArns[0]' --output text --region $AWS_REGION)
TASK_DETAILS=$(aws ecs describe-tasks --cluster $CLUSTER_NAME --tasks $TASK_ARN --region $AWS_REGION)

# Get public IP
PUBLIC_IP=$(echo $TASK_DETAILS | jq -r '.tasks[0].attachments[0].details[] | select(.name=="networkInterfaceId").value' | xargs -I {} aws ec2 describe-network-interfaces --network-interface-ids {} --query 'NetworkInterfaces[0].Association.PublicIp' --output text --region $AWS_REGION)

echo ""
echo "🎉 Deployment Complete!"
echo "======================"
echo "Service: $SERVICE_NAME"
echo "Cluster: $CLUSTER_NAME"
echo "Task Definition: $TASK_FAMILY"
echo "Public IP: $PUBLIC_IP"
echo "API Endpoint: http://$PUBLIC_IP:8000"
echo "Health Check: http://$PUBLIC_IP:8000/health"
echo "Dashboard: http://$PUBLIC_IP:8000/api/v1/status"
echo ""
echo "📊 Monitor logs:"
echo "aws logs tail /ecs/ddos-guard --follow --region $AWS_REGION"
echo ""
echo "🔧 Useful commands:"
echo "aws ecs describe-services --cluster $CLUSTER_NAME --services $SERVICE_NAME --region $AWS_REGION"
echo "aws ecs list-tasks --cluster $CLUSTER_NAME --service-name $SERVICE_NAME --region $AWS_REGION"

# Cleanup temporary files
rm -f task-definition.json

echo ""
echo "✅ Deployment script completed successfully!"
