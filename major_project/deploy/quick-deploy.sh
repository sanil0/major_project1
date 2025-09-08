#!/bin/bash
# Quick Deploy Script for DDoS Guard Service
# For development and testing purposes

set -e

echo "🚀 DDoS Guard - Quick Deploy"
echo "============================"

# Check if Docker is running
if ! docker info > /dev/null 2>&1; then
    echo "❌ Docker is not running. Please start Docker first."
    exit 1
fi

# Build the Docker image
echo "1. Building Docker image..."
cd ..
docker build -t ddos-guard:latest .

# Run the service
echo ""
echo "2. Starting DDoS Guard service..."
docker run -d \
    --name ddos-guard \
    -p 8000:8000 \
    -p 5000:5000 \
    -e SERVICE_MODE=standalone \
    -e DRY_RUN=true \
    -e DASHBOARD_HOST=0.0.0.0 \
    -e AWS_REGION=us-east-1 \
    --restart unless-stopped \
    ddos-guard:latest

echo "✅ DDoS Guard service started!"
echo ""

# Wait for service to be ready
echo "3. Waiting for service to be ready..."
sleep 5

# Check service status
if curl -f -s http://localhost:8000/health > /dev/null; then
    echo "✅ Service is healthy!"
else
    echo "⚠️  Service might still be starting..."
fi

echo ""
echo "🎉 Deployment Complete!"
echo "======================"
echo "API Endpoint: http://localhost:8000"
echo "Health Check: http://localhost:8000/health"
echo "Service Status: http://localhost:8000/api/v1/status"
echo "Dashboard: http://localhost:5000 (if available)"
echo ""
echo "📊 Monitor logs:"
echo "docker logs -f ddos-guard"
echo ""
echo "🛑 Stop service:"
echo "docker stop ddos-guard && docker rm ddos-guard"
echo ""
echo "✅ Quick deployment completed!"
