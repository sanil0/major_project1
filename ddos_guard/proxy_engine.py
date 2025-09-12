#!/usr/bin/env python3
"""
DDoS Guard Reverse Proxy Engine - Core proxy functionality
Acts as a reverse proxy similar to Cloudflare, intercepting all requests
and forwarding legitimate traffic to backend applications.
"""

import asyncio
import time
import json
import ipaddress
import logging
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, field
from collections import defaultdict, deque
import aiohttp
from aiohttp import web, ClientSession, ClientTimeout
import ssl
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .request_analyzer import RequestAnalyzer
from .threat_detector import ThreatDetector
from .config import ProxyConfig
from .utils import log_info, log_warn, log_error


@dataclass
class BackendTarget:
    """Represents a backend application target"""
    name: str
    host: str
    port: int
    protocol: str = "http"
    health_check_path: str = "/health"
    weight: int = 100
    max_connections: int = 1000
    timeout: int = 30
    ssl_verify: bool = True
    headers: Dict[str, str] = field(default_factory=dict)
    
    @property
    def url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}"
    
    @property
    def health_check_url(self) -> str:
        return f"{self.url}{self.health_check_path}"


@dataclass
class ProxyRoute:
    """Defines routing rules for incoming requests"""
    domain: str
    path_prefix: str = "/"
    backend_targets: List[BackendTarget] = field(default_factory=list)
    load_balance_method: str = "round_robin"  # round_robin, weighted, least_connections
    ssl_required: bool = False
    custom_headers: Dict[str, str] = field(default_factory=dict)
    rate_limit_rps: int = 1000
    enabled: bool = True


class HealthChecker:
    """Monitors backend health and manages failover"""
    
    def __init__(self, proxy_engine: 'ProxyEngine'):
        self.proxy_engine = proxy_engine
        self.healthy_targets: Dict[str, bool] = {}
        self.health_check_interval = 30
        self.health_check_timeout = 5
        self.running = False
        self.task: Optional[asyncio.Task] = None
    
    async def start(self):
        """Start health checking"""
        self.running = True
        self.task = asyncio.create_task(self._health_check_loop())
        log_info("Health checker started")
    
    async def stop(self):
        """Stop health checking"""
        self.running = False
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
        log_info("Health checker stopped")
    
    async def _health_check_loop(self):
        """Main health checking loop"""
        while self.running:
            try:
                await self._check_all_targets()
                await asyncio.sleep(self.health_check_interval)
            except Exception as e:
                log_error(f"Health check error: {e}")
                await asyncio.sleep(5)
    
    async def _check_all_targets(self):
        """Check health of all backend targets"""
        tasks = []
        for route in self.proxy_engine.routes:
            for target in route.backend_targets:
                tasks.append(self._check_target_health(target))
        
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _check_target_health(self, target: BackendTarget):
        """Check health of a single target"""
        target_key = f"{target.host}:{target.port}"
        
        try:
            timeout = ClientTimeout(total=self.health_check_timeout)
            async with ClientSession(timeout=timeout) as session:
                async with session.get(
                    target.health_check_url,
                    ssl=False if not target.ssl_verify else None
                ) as response:
                    is_healthy = 200 <= response.status < 400
                    
                    if self.healthy_targets.get(target_key) != is_healthy:
                        status = "healthy" if is_healthy else "unhealthy"
                        log_info(f"Target {target_key} is now {status}")
                    
                    self.healthy_targets[target_key] = is_healthy
                    
        except Exception as e:
            if self.healthy_targets.get(target_key, True):
                log_warn(f"Target {target_key} health check failed: {e}")
            self.healthy_targets[target_key] = False
    
    def is_healthy(self, target: BackendTarget) -> bool:
        """Check if target is healthy"""
        target_key = f"{target.host}:{target.port}"
        return self.healthy_targets.get(target_key, True)


class LoadBalancer:
    """Handles load balancing between backend targets"""
    
    def __init__(self):
        self.round_robin_counters: Dict[str, int] = defaultdict(int)
        self.connection_counts: Dict[str, int] = defaultdict(int)
    
    def select_target(self, route: ProxyRoute, health_checker: HealthChecker) -> Optional[BackendTarget]:
        """Select the best backend target for the request"""
        # Filter healthy targets
        healthy_targets = [
            target for target in route.backend_targets
            if health_checker.is_healthy(target)
        ]
        
        if not healthy_targets:
            log_warn(f"No healthy targets available for route {route.domain}")
            return None
        
        # Apply load balancing strategy
        if route.load_balance_method == "round_robin":
            return self._round_robin_select(route.domain, healthy_targets)
        elif route.load_balance_method == "weighted":
            return self._weighted_select(healthy_targets)
        elif route.load_balance_method == "least_connections":
            return self._least_connections_select(healthy_targets)
        else:
            return healthy_targets[0]  # Default to first
    
    def _round_robin_select(self, route_key: str, targets: List[BackendTarget]) -> BackendTarget:
        """Round-robin load balancing"""
        counter = self.round_robin_counters[route_key]
        selected = targets[counter % len(targets)]
        self.round_robin_counters[route_key] = counter + 1
        return selected
    
    def _weighted_select(self, targets: List[BackendTarget]) -> BackendTarget:
        """Weighted load balancing"""
        total_weight = sum(target.weight for target in targets)
        if total_weight == 0:
            return targets[0]
        
        import random
        rand_weight = random.randint(1, total_weight)
        current_weight = 0
        
        for target in targets:
            current_weight += target.weight
            if rand_weight <= current_weight:
                return target
        
        return targets[-1]
    
    def _least_connections_select(self, targets: List[BackendTarget]) -> BackendTarget:
        """Least connections load balancing"""
        min_connections = float('inf')
        selected_target = targets[0]
        
        for target in targets:
            target_key = f"{target.host}:{target.port}"
            connections = self.connection_counts[target_key]
            if connections < min_connections:
                min_connections = connections
                selected_target = target
        
        return selected_target
    
    def increment_connections(self, target: BackendTarget):
        """Increment connection count for target"""
        target_key = f"{target.host}:{target.port}"
        self.connection_counts[target_key] += 1
    
    def decrement_connections(self, target: BackendTarget):
        """Decrement connection count for target"""
        target_key = f"{target.host}:{target.port}"
        self.connection_counts[target_key] = max(0, self.connection_counts[target_key] - 1)


class ProxyEngine:
    """Main reverse proxy engine"""
    
    def __init__(self, config: ProxyConfig):
        self.config = config
        self.routes: List[ProxyRoute] = []
        self.request_analyzer = RequestAnalyzer()
        self.threat_detector = ThreatDetector()
        self.health_checker = HealthChecker(self)
        self.load_balancer = LoadBalancer()
        
        # Performance metrics
        self.stats = {
            'total_requests': 0,
            'blocked_requests': 0,
            'forwarded_requests': 0,
            'backend_errors': 0,
            'avg_response_time': 0.0
        }
        
        self.app = web.Application(middlewares=[
            self._security_middleware,
            self._analytics_middleware,
            self._proxy_middleware
        ])
        
        # Setup routes
        self.app.router.add_route('*', '/{path:.*}', self._handle_request)
    
    def add_route(self, route: ProxyRoute):
        """Add a new proxy route"""
        self.routes.append(route)
        log_info(f"Added route: {route.domain} -> {len(route.backend_targets)} backends")
    
    def remove_route(self, domain: str):
        """Remove a proxy route"""
        self.routes = [r for r in self.routes if r.domain != domain]
        log_info(f"Removed route: {domain}")
    
    async def start(self, host: str = '0.0.0.0', port: int = 80):
        """Start the proxy server"""
        await self.health_checker.start()
        
        # Setup SSL context if needed
        ssl_context = None
        if self.config.ssl_cert_path and self.config.ssl_key_path:
            ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ssl_context.load_cert_chain(self.config.ssl_cert_path, self.config.ssl_key_path)
        
        runner = web.AppRunner(self.app)
        await runner.setup()
        
        site = web.TCPSite(runner, host, port, ssl_context=ssl_context)
        await site.start()
        
        protocol = "HTTPS" if ssl_context else "HTTP"
        log_info(f"DDoS Guard Proxy started on {protocol}://{host}:{port}")
        log_info(f"Protecting {len(self.routes)} routes")
    
    async def stop(self):
        """Stop the proxy server"""
        await self.health_checker.stop()
        log_info("Proxy engine stopped")
    
    @web.middleware
    async def _security_middleware(self, request, handler):
        """Security middleware for basic protections"""
        # Add security headers
        response = await handler(request)
        
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        response.headers['Server'] = 'DDoS Guard Proxy'
        
        return response
    
    @web.middleware
    async def _analytics_middleware(self, request, handler):
        """Analytics and monitoring middleware"""
        start_time = time.time()
        
        try:
            response = await handler(request)
            self.stats['forwarded_requests'] += 1
        except web.HTTPException as e:
            if e.status == 403:  # Blocked by DDoS protection
                self.stats['blocked_requests'] += 1
            raise
        except Exception as e:
            self.stats['backend_errors'] += 1
            log_error(f"Proxy error: {e}")
            raise
        finally:
            self.stats['total_requests'] += 1
            response_time = time.time() - start_time
            
            # Update average response time (simple moving average)
            if self.stats['avg_response_time'] == 0:
                self.stats['avg_response_time'] = response_time
            else:
                self.stats['avg_response_time'] = (
                    self.stats['avg_response_time'] * 0.9 + response_time * 0.1
                )
        
        return response
    
    @web.middleware
    async def _proxy_middleware(self, request, handler):
        """Main proxy middleware"""
        # Find matching route
        route = self._find_route(request)
        if not route:
            raise web.HTTPNotFound(text="No route configured for this domain")
        
        if not route.enabled:
            raise web.HTTPServiceUnavailable(text="Route temporarily disabled")
        
        # Analyze request for threats
        client_ip = self._get_client_ip(request)
        threat_score = await self.request_analyzer.analyze_request(request, client_ip)
        
        # Check if request should be blocked
        if await self.threat_detector.should_block(client_ip, threat_score, request):
            log_warn(f"Blocked request from {client_ip} (threat score: {threat_score})")
            raise web.HTTPForbidden(text="Request blocked by DDoS protection")
        
        return await handler(request)
    
    async def _handle_request(self, request):
        """Main request handler - proxy the request to backend"""
        route = self._find_route(request)
        if not route:
            raise web.HTTPNotFound()
        
        # Select backend target
        target = self.load_balancer.select_target(route, self.health_checker)
        if not target:
            raise web.HTTPBadGateway(text="No healthy backend servers available")
        
        # Forward request to backend
        return await self._proxy_to_backend(request, target, route)
    
    async def _proxy_to_backend(self, request, target: BackendTarget, route: ProxyRoute):
        """Proxy the request to the selected backend target"""
        self.load_balancer.increment_connections(target)
        
        try:
            # Build target URL
            target_url = urljoin(target.url, request.path_qs)
            
            # Prepare headers
            headers = dict(request.headers)
            headers.update(target.headers)  # Add target-specific headers
            headers.update(route.custom_headers)  # Add route-specific headers
            
            # Remove hop-by-hop headers
            for header in ['Connection', 'Upgrade', 'Proxy-Authenticate', 'Proxy-Authorization', 'TE', 'Trailers', 'Transfer-Encoding']:
                headers.pop(header, None)
            
            # Set real client IP
            headers['X-Real-IP'] = self._get_client_ip(request)
            headers['X-Forwarded-For'] = headers.get('X-Forwarded-For', '') + f", {self._get_client_ip(request)}"
            headers['X-Forwarded-Proto'] = request.scheme
            headers['X-Forwarded-Host'] = request.host
            
            # Make request to backend
            timeout = ClientTimeout(total=target.timeout)
            
            async with ClientSession(timeout=timeout) as session:
                async with session.request(
                    method=request.method,
                    url=target_url,
                    headers=headers,
                    data=await request.read() if request.body_exists else None,
                    ssl=False if not target.ssl_verify else None
                ) as backend_response:
                    
                    # Stream response back to client
                    response_headers = dict(backend_response.headers)
                    
                    # Remove hop-by-hop headers from response
                    for header in ['Connection', 'Transfer-Encoding']:
                        response_headers.pop(header, None)
                    
                    # Create response
                    response = web.StreamResponse(
                        status=backend_response.status,
                        headers=response_headers
                    )
                    
                    await response.prepare(request)
                    
                    # Stream body
                    async for chunk in backend_response.content.iter_chunked(8192):
                        await response.write(chunk)
                    
                    await response.write_eof()
                    return response
        
        except asyncio.TimeoutError:
            log_warn(f"Backend timeout: {target.url}")
            raise web.HTTPGatewayTimeout(text="Backend server timeout")
        
        except Exception as e:
            log_error(f"Backend error {target.url}: {e}")
            raise web.HTTPBadGateway(text="Backend server error")
        
        finally:
            self.load_balancer.decrement_connections(target)
    
    def _find_route(self, request) -> Optional[ProxyRoute]:
        """Find the matching route for the request"""
        host = request.host
        path = request.path
        
        for route in self.routes:
            if route.domain == host or route.domain == f"*.{host.split('.', 1)[-1]}":
                if path.startswith(route.path_prefix):
                    return route
        
        return None
    
    def _get_client_ip(self, request) -> str:
        """Extract the real client IP address"""
        # Check various headers for real IP
        for header in ['X-Real-IP', 'X-Forwarded-For', 'CF-Connecting-IP']:
            if header in request.headers:
                ip = request.headers[header].split(',')[0].strip()
                try:
                    ipaddress.ip_address(ip)
                    return ip
                except ValueError:
                    continue
        
        # Fallback to remote address
        return request.remote or '127.0.0.1'
    
    def get_stats(self) -> Dict[str, Any]:
        """Get proxy statistics"""
        return {
            **self.stats,
            'routes': len(self.routes),
            'healthy_targets': sum(
                1 for route in self.routes
                for target in route.backend_targets
                if self.health_checker.is_healthy(target)
            ),
            'total_targets': sum(len(route.backend_targets) for route in self.routes)
        }