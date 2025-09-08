FROM python:3.11-slim

# Install system dependencies for packet capture and monitoring
RUN apt-get update && apt-get install -y \
    gcc \
    libpcap-dev \
    net-tools \
    iproute2 \
    curl \
    wget \
    procps \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Copy requirements and install dependencies
COPY requirements.txt service_requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir -r service_requirements.txt

# Copy application code
COPY ddos_guard ./ddos_guard
COPY service_api.py ./
COPY README.md ./

# Create non-root user for security
RUN useradd -m -s /bin/bash ddosguard

# Default environment variables
ENV DASHBOARD_HOST=0.0.0.0 \
    DASHBOARD_PORT=5000 \
    API_PORT=8000 \
    ENABLE_ML_SCORING=true \
    SERVICE_MODE=standalone

# Expose ports
EXPOSE 5000 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:${API_PORT:-8000}/health || exit 1

# Support different service modes
COPY docker-entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Switch to non-root user for most operations
# Note: For packet capture, container needs to run privileged
USER ddosguard

ENTRYPOINT ["/entrypoint.sh"]
CMD ["standalone"]


