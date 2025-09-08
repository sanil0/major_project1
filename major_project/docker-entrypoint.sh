#!/bin/bash
set -e

# Docker entrypoint script for DDoS Guard Service
# Supports different service modes: api, detector, dashboard, standalone

SERVICE_MODE=${1:-standalone}

echo "🛡️ Starting DDoS Guard Service in mode: $SERVICE_MODE"

case "$SERVICE_MODE" in
    "api")
        echo "🚀 Starting API service on port ${API_PORT:-8000}"
        exec python service_api.py
        ;;
    "detector")
        echo "🔍 Starting detection engine"
        exec python -m ddos_guard.main --no-dashboard --enable-cross-vpc --enable-discovery
        ;;
    "dashboard")
        echo "📊 Starting dashboard on port ${DASHBOARD_PORT:-5000}"
        exec python -m ddos_guard.main --service-mode dashboard
        ;;
    "standalone")
        echo "🌟 Starting standalone service (API + Detection + Dashboard)"
        # Start API in background
        python service_api.py &
        API_PID=$!
        
        # Start main DDoS Guard system
        python -m ddos_guard.main --enable-cross-vpc --enable-discovery &
        GUARD_PID=$!
        
        # Wait for either process to exit
        wait $API_PID $GUARD_PID
        ;;
    "worker")
        echo "⚙️ Starting background worker"
        exec celery -A service_api worker --loglevel=info
        ;;
    *)
        echo "❌ Unknown service mode: $SERVICE_MODE"
        echo "Available modes: api, detector, dashboard, standalone, worker"
        exit 1
        ;;
esac
