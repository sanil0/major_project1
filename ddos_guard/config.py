from __future__ import annotations

import os
from typing import Dict, List, Optional
from dataclasses import dataclass


@dataclass
class ProxyConfig:
    """Configuration for the DDoS Guard Proxy System"""
    
    # Core proxy settings
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 80
    proxy_ssl_port: int = 443
    ssl_cert_path: Optional[str] = None
    ssl_key_path: Optional[str] = None
    
    # Dashboard settings
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 5000
    dashboard_enabled: bool = True
    
    # Security settings
    secret_key: str = "your-secret-key-here"
    
    # Performance settings
    max_concurrent_connections: int = 10000
    request_timeout: int = 30
    backend_timeout: int = 30
    
    # Logging
    log_level: str = "INFO"
    access_log_enabled: bool = True
    
    def __post_init__(self):
        # Load from environment variables
        self.proxy_host = os.getenv("PROXY_HOST", self.proxy_host)
        self.proxy_port = int(os.getenv("PROXY_PORT", str(self.proxy_port)))
        self.proxy_ssl_port = int(os.getenv("PROXY_SSL_PORT", str(self.proxy_ssl_port)))
        self.ssl_cert_path = os.getenv("SSL_CERT_PATH", self.ssl_cert_path)
        self.ssl_key_path = os.getenv("SSL_KEY_PATH", self.ssl_key_path)
        
        self.dashboard_host = os.getenv("DASHBOARD_HOST", self.dashboard_host)
        self.dashboard_port = int(os.getenv("DASHBOARD_PORT", str(self.dashboard_port)))
        self.dashboard_enabled = os.getenv("DASHBOARD_ENABLED", "true").lower() == "true"
        
        self.secret_key = os.getenv("SECRET_KEY", self.secret_key)
        
        self.max_concurrent_connections = int(os.getenv("MAX_CONCURRENT_CONNECTIONS", str(self.max_concurrent_connections)))
        self.request_timeout = int(os.getenv("REQUEST_TIMEOUT", str(self.request_timeout)))
        self.backend_timeout = int(os.getenv("BACKEND_TIMEOUT", str(self.backend_timeout)))
        
        self.log_level = os.getenv("LOG_LEVEL", self.log_level)
        self.access_log_enabled = os.getenv("ACCESS_LOG_ENABLED", "true").lower() == "true"


# Legacy support - keep some existing configs for compatibility
DASHBOARD_HOST: str = os.getenv("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT: int = int(os.getenv("DASHBOARD_PORT", "5000"))

# Threat detection thresholds
THREAT_THRESHOLDS = {
    'block_score': float(os.getenv('BLOCK_THREAT_SCORE', '0.8')),
    'challenge_score': float(os.getenv('CHALLENGE_THREAT_SCORE', '0.5')),
    'monitor_score': float(os.getenv('MONITOR_THREAT_SCORE', '0.3'))
}

# Rate limiting settings
RATE_LIMITS = {
    'per_ip_requests_per_minute': int(os.getenv('RATE_LIMIT_PER_IP', '100')),
    'per_ip_path_requests_per_minute': int(os.getenv('RATE_LIMIT_PER_IP_PATH', '20')),
    'global_requests_per_minute': int(os.getenv('RATE_LIMIT_GLOBAL', '10000')),
    'subnet_requests_per_minute': int(os.getenv('RATE_LIMIT_SUBNET', '500'))
}

# Block durations (in seconds)
BLOCK_DURATIONS = {
    'rate_limit': int(os.getenv('BLOCK_DURATION_RATE_LIMIT', '3600')),  # 1 hour
    'high_threat': int(os.getenv('BLOCK_DURATION_HIGH_THREAT', '7200')),  # 2 hours
    'failed_challenge': int(os.getenv('BLOCK_DURATION_FAILED_CHALLENGE', '1800')),  # 30 minutes
    'suspicious_pattern': int(os.getenv('BLOCK_DURATION_SUSPICIOUS', '3600')),  # 1 hour
    'bot_detected': int(os.getenv('BLOCK_DURATION_BOT', '1800')),  # 30 minutes
    'geo_blocked': int(os.getenv('BLOCK_DURATION_GEO', '86400'))  # 24 hours
}

# Geographic filtering
BLOCKED_COUNTRIES = set(os.getenv('BLOCKED_COUNTRIES', 'CN,RU,KP,IR').split(',')) if os.getenv('BLOCKED_COUNTRIES') else set()
SUSPICIOUS_COUNTRIES = set(os.getenv('SUSPICIOUS_COUNTRIES', 'CN,RU,KP,IR').split(',')) if os.getenv('SUSPICIOUS_COUNTRIES') else set()

# Allowlist/Whitelist IPs
whitelisted_env = os.getenv("WHITELISTED_IPS", "")
whitelisted_list = whitelisted_env.split(",") if whitelisted_env else []

WHITELISTED_IPS = set(filter(None, [
    os.getenv("MOBILE_IP_PRIMARY", ""),
    os.getenv("MOBILE_IP_SECONDARY", ""),
] + whitelisted_list))

# Default proxy configuration instance
default_config = ProxyConfig()
