#!/usr/bin/env python3
"""
DDoS Guard Proxy - Main entry point
Standalone reverse proxy with advanced DDoS protection
"""

import argparse
import asyncio
import threading
import time
import yaml
import json
from pathlib import Path
from typing import Dict, List, Any

from dotenv import load_dotenv

from .config import ProxyConfig, default_config
from .proxy_engine import ProxyEngine, ProxyRoute, BackendTarget
from .dashboard import create_dashboard_app
from .utils import log_info, log_warn, log_error


def load_routes_from_config(config_path: str) -> List[ProxyRoute]:
    """Load proxy routes from YAML configuration file"""
    routes = []
    
    try:
        with open(config_path, 'r') as f:
            config_data = yaml.safe_load(f)
        
        # Load routes from configuration
        for route_config in config_data.get('routes', []):
            # Create backend targets
            backend_targets = []
            for backend_config in route_config.get('backends', []):
                target = BackendTarget(
                    name=backend_config['name'],
                    host=backend_config['host'],
                    port=backend_config.get('port', 80),
                    protocol=backend_config.get('protocol', 'http'),
                    health_check_path=backend_config.get('health_check_path', '/health'),
                    weight=backend_config.get('weight', 100),
                    max_connections=backend_config.get('max_connections', 1000),
                    timeout=backend_config.get('timeout', 30),
                    ssl_verify=backend_config.get('ssl_verify', True),
                    headers=backend_config.get('headers', {})
                )
                backend_targets.append(target)
            
            # Create proxy route
            route = ProxyRoute(
                domain=route_config['domain'],
                path_prefix=route_config.get('path_prefix', '/'),
                backend_targets=backend_targets,
                load_balance_method=route_config.get('load_balance_method', 'round_robin'),
                ssl_required=route_config.get('ssl_required', False),
                custom_headers=route_config.get('custom_headers', {}),
                rate_limit_rps=route_config.get('rate_limit_rps', 1000),
                enabled=route_config.get('enabled', True)
            )
            routes.append(route)
        
        log_info(f"Loaded {len(routes)} routes from {config_path}")
        
    except FileNotFoundError:
        log_warn(f"Configuration file {config_path} not found, using default configuration")
        # Create a default route for demonstration
        default_backend = BackendTarget(
            name="Default Backend",
            host="127.0.0.1",
            port=8080,
            protocol="http"
        )
        
        default_route = ProxyRoute(
            domain="localhost",
            backend_targets=[default_backend]
        )
        routes.append(default_route)
        
    except Exception as e:
        log_error(f"Error loading configuration from {config_path}: {e}")
        raise
    
    return routes


def create_sample_config(config_path: str):
    """Create a sample configuration file"""
    sample_config = {
        'routes': [
            {
                'domain': 'example.com',
                'path_prefix': '/',
                'backends': [
                    {
                        'name': 'Web Server 1',
                        'host': '10.0.1.100',
                        'port': 80,
                        'protocol': 'http',
                        'health_check_path': '/health',
                        'weight': 100
                    },
                    {
                        'name': 'Web Server 2', 
                        'host': '10.0.2.100',
                        'port': 80,
                        'protocol': 'http',
                        'health_check_path': '/health',
                        'weight': 100
                    }
                ],
                'load_balance_method': 'round_robin',
                'ssl_required': False,
                'rate_limit_rps': 1000,
                'enabled': True
            },
            {
                'domain': 'api.example.com',
                'path_prefix': '/',
                'backends': [
                    {
                        'name': 'API Server',
                        'host': '10.0.3.100', 
                        'port': 8000,
                        'protocol': 'http',
                        'health_check_path': '/health',
                        'weight': 100
                    }
                ],
                'load_balance_method': 'round_robin',
                'custom_headers': {
                    'X-API-Version': '1.0'
                },
                'rate_limit_rps': 500,
                'enabled': True
            }
        ]
    }
    
    with open(config_path, 'w') as f:
        yaml.dump(sample_config, f, default_flow_style=False, indent=2)
    
    log_info(f"Created sample configuration file: {config_path}")


async def run_proxy_server(config: ProxyConfig, routes: List[ProxyRoute]):
    """Run the main proxy server"""
    proxy_engine = ProxyEngine(config)
    
    # Add routes to proxy engine
    for route in routes:
        proxy_engine.add_route(route)
    
    # Start proxy server
    await proxy_engine.start(host=config.proxy_host, port=config.proxy_port)
    
    log_info("DDoS Guard Proxy is running...")
    log_info(f"Proxy: {config.proxy_host}:{config.proxy_port}")
    if config.dashboard_enabled:
        log_info(f"Dashboard: http://{config.dashboard_host}:{config.dashboard_port}")
    
    try:
        # Keep running
        while True:
            await asyncio.sleep(60)
            
            # Periodic cleanup
            proxy_engine.threat_detector.cleanup_expired_blocks()
            proxy_engine.request_analyzer.cleanup_old_data()
            
            # Log statistics
            stats = proxy_engine.get_stats()
            threat_stats = proxy_engine.threat_detector.get_stats()
            
            log_info(f"Proxy stats: {stats['total_requests']} total, "
                    f"{stats['blocked_requests']} blocked, "
                    f"{stats['forwarded_requests']} forwarded, "
                    f"{threat_stats['active_blocks']} active blocks")
            
    except KeyboardInterrupt:
        log_info("Shutdown requested")
    finally:
        await proxy_engine.stop()


def run_dashboard_server(config: ProxyConfig, proxy_engine):
    """Run the dashboard server in a separate thread"""
    if not config.dashboard_enabled:
        return
    
    try:
        app = create_dashboard_app(proxy_engine)
        app.run(
            host=config.dashboard_host,
            port=config.dashboard_port,
            debug=False,
            use_reloader=False
        )
    except Exception as e:
        log_error(f"Dashboard server error: {e}")



def main() -> None:
    load_dotenv()

    parser = argparse.ArgumentParser(
        description="DDoS Guard - Cloudflare-like Reverse Proxy with Advanced DDoS Protection"
    )
    parser.add_argument(
        "--config", 
        default="proxy_config.yaml", 
        help="Path to proxy configuration file"
    )
    parser.add_argument(
        "--host", 
        default="0.0.0.0",
        help="Proxy server bind address"
    )
    parser.add_argument(
        "--port", 
        type=int, 
        default=80,
        help="Proxy server port"
    )
    parser.add_argument(
        "--ssl-port",
        type=int,
        default=443,
        help="Proxy SSL port"
    )
    parser.add_argument(
        "--ssl-cert",
        help="Path to SSL certificate file"
    )
    parser.add_argument(
        "--ssl-key",
        help="Path to SSL private key file"
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Disable management dashboard"
    )
    parser.add_argument(
        "--dashboard-port",
        type=int,
        default=5000,
        help="Dashboard port"
    )
    parser.add_argument(
        "--create-sample-config",
        action="store_true",
        help="Create a sample configuration file and exit"
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level"
    )
    
    args = parser.parse_args()

    # Create sample configuration file if requested
    if args.create_sample_config:
        create_sample_config(args.config)
        return

    # Create proxy configuration
    proxy_config = ProxyConfig(
        proxy_host=args.host,
        proxy_port=args.port,
        proxy_ssl_port=args.ssl_port,
        ssl_cert_path=args.ssl_cert,
        ssl_key_path=args.ssl_key,
        dashboard_enabled=not args.no_dashboard,
        dashboard_port=args.dashboard_port,
        log_level=args.log_level
    )

    # Load routing configuration
    routes = load_routes_from_config(args.config)
    
    if not routes:
        log_error("No routes configured. Create configuration with --create-sample-config")
        return

    # Start the proxy system
    log_info("🛡️  Starting DDoS Guard Proxy...")
    log_info(f"Configuration: {len(routes)} routes loaded")
    log_info(f"Listening on: {proxy_config.proxy_host}:{proxy_config.proxy_port}")
    
    if proxy_config.ssl_cert_path:
        log_info(f"SSL enabled on port: {proxy_config.proxy_ssl_port}")
    
    if proxy_config.dashboard_enabled:
        log_info(f"Dashboard: http://{proxy_config.dashboard_host}:{proxy_config.dashboard_port}")

    try:
        # Run the async proxy server
        asyncio.run(run_proxy_server(proxy_config, routes))
    except KeyboardInterrupt:
        log_info("Shutdown requested by user")
    except Exception as e:
        log_error(f"Proxy system error: {e}")
        raise
    finally:
        log_info("DDoS Guard Proxy stopped")


if __name__ == "__main__":
    main()



if __name__ == "__main__":
    main()
