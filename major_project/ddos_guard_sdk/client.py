"""
DDoS Guard SDK Client
Main client for interacting with DDoS Guard API
"""

import requests
import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass
from .exceptions import DDosGuardError, APIError, AuthenticationError, RateLimitError


@dataclass
class DDosGuardConfig:
    """Configuration for DDoS Guard client"""
    api_key: str
    base_url: str = "https://api.ddosguard.com/v1"
    timeout: int = 10
    max_retries: int = 3
    retry_delay: float = 1.0


@dataclass
class DDosGuardResponse:
    """Response from DDoS Guard API"""
    blocked: bool
    reason: Optional[str] = None
    client_ip: Optional[str] = None
    timestamp: Optional[str] = None
    response_time_ms: Optional[float] = None
    rule_matched: Optional[str] = None


class DDosGuard:
    """
    DDoS Guard SDK Client
    
    Example usage:
    
    Basic integration:
    >>> guard = DDosGuard(api_key="dg_your_api_key")
    >>> result = guard.check_request(client_ip="192.168.1.100")
    >>> if result.blocked:
    >>>     return "Access Denied", 403
    
    Flask integration:
    >>> from flask import Flask, request, abort
    >>> guard = DDosGuard(api_key="dg_your_api_key")
    >>> 
    >>> @app.before_request
    >>> def check_ddos():
    >>>     if guard.is_blocked(request.remote_addr):
    >>>         abort(403)
    
    Django integration:
    >>> from django.http import HttpResponseForbidden
    >>> guard = DDosGuard(api_key="dg_your_api_key")
    >>> 
    >>> class DDosMiddleware:
    >>>     def process_request(self, request):
    >>>         if guard.is_blocked(request.META.get('REMOTE_ADDR')):
    >>>             return HttpResponseForbidden("Access Denied")
    """
    
    def __init__(self, api_key: str = None, config: DDosGuardConfig = None):
        """
        Initialize DDoS Guard client
        
        Args:
            api_key: Your DDoS Guard API key
            config: Optional configuration object
        """
        if config:
            self.config = config
        else:
            if not api_key:
                raise DDosGuardError("API key is required")
            self.config = DDosGuardConfig(api_key=api_key)
        
        self.session = requests.Session()
        self.session.headers.update({
            'X-API-Key': self.config.api_key,
            'User-Agent': f'DDoSGuard-SDK/1.0.0',
            'Content-Type': 'application/json'
        })
    
    def check_request(self, 
                     client_ip: str, 
                     domain: str = None,
                     user_agent: str = None,
                     path: str = "/",
                     method: str = "GET") -> DDosGuardResponse:
        """
        Check if a request should be blocked
        
        Args:
            client_ip: Client's IP address
            domain: Target domain (if not provided, uses first configured target)
            user_agent: Client's user agent string
            path: Request path
            method: HTTP method
            
        Returns:
            DDosGuardResponse with blocking decision and details
        """
        start_time = time.time()
        
        payload = {
            "client_ip": client_ip,
            "user_agent": user_agent,
            "path": path,
            "method": method
        }
        
        if domain:
            payload["domain"] = domain
        
        try:
            response = self._make_request("POST", "/check", json=payload)
            
            response_time = (time.time() - start_time) * 1000  # Convert to ms
            
            return DDosGuardResponse(
                blocked=response.get("blocked", False),
                reason=response.get("reason"),
                client_ip=response.get("client_ip"),
                timestamp=response.get("timestamp"),
                response_time_ms=response_time,
                rule_matched=response.get("rule_matched")
            )
            
        except Exception as e:
            # In case of API failure, default to allow (fail open)
            # You can change this behavior based on your security requirements
            return DDosGuardResponse(
                blocked=False,
                reason=f"API Error: {str(e)}",
                response_time_ms=(time.time() - start_time) * 1000
            )
    
    def is_blocked(self, client_ip: str, **kwargs) -> bool:
        """
        Simple check if IP should be blocked
        
        Args:
            client_ip: Client's IP address
            **kwargs: Additional parameters for check_request
            
        Returns:
            True if request should be blocked, False otherwise
        """
        result = self.check_request(client_ip, **kwargs)
        return result.blocked
    
    def add_target(self, name: str, domain: str, aws_config: Dict[str, Any], 
                   protection_rules: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Add a new protection target
        
        Args:
            name: Target name
            domain: Target domain
            aws_config: AWS configuration
            protection_rules: Protection rules configuration
            
        Returns:
            API response with target details
        """
        payload = {
            "name": name,
            "domain": domain,
            "aws_config": aws_config,
            "protection_rules": protection_rules or {}
        }
        
        # Get customer ID from API key (simplified - in production, decode JWT)
        customer_id = self._get_customer_id()
        return self._make_request("POST", f"/customers/{customer_id}/targets", json=payload)
    
    def list_targets(self) -> List[Dict[str, Any]]:
        """
        List all protection targets for this customer
        
        Returns:
            List of target configurations
        """
        customer_id = self._get_customer_id()
        response = self._make_request("GET", f"/customers/{customer_id}/targets")
        return response.get("targets", [])
    
    def get_metrics(self) -> Dict[str, Any]:
        """
        Get customer metrics and statistics
        
        Returns:
            Dictionary with metrics data
        """
        customer_id = self._get_customer_id()
        return self._make_request("GET", f"/customers/{customer_id}/metrics")
    
    def configure_webhook(self, webhook_url: str, events: List[str] = None) -> Dict[str, Any]:
        """
        Configure webhook for attack notifications
        
        Args:
            webhook_url: URL to receive webhook notifications
            events: List of events to notify about
            
        Returns:
            Configuration confirmation
        """
        customer_id = self._get_customer_id()
        payload = {
            "webhook_url": webhook_url,
            "events": events or ["attack_detected", "attack_mitigated"]
        }
        return self._make_request("POST", f"/customers/{customer_id}/webhooks", json=payload)
    
    def _make_request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """
        Make authenticated request to DDoS Guard API
        
        Args:
            method: HTTP method
            endpoint: API endpoint
            **kwargs: Additional request parameters
            
        Returns:
            JSON response data
            
        Raises:
            DDosGuardError: On API errors
        """
        url = f"{self.config.base_url.rstrip('/')}{endpoint}"
        
        for attempt in range(self.config.max_retries + 1):
            try:
                response = self.session.request(
                    method=method,
                    url=url,
                    timeout=self.config.timeout,
                    **kwargs
                )
                
                if response.status_code == 401:
                    raise AuthenticationError("Invalid API key")
                elif response.status_code == 429:
                    raise RateLimitError("Rate limit exceeded")
                elif response.status_code >= 400:
                    raise APIError(f"API error: {response.status_code} - {response.text}")
                
                return response.json()
                
            except requests.RequestException as e:
                if attempt == self.config.max_retries:
                    raise DDosGuardError(f"Request failed after {self.config.max_retries + 1} attempts: {str(e)}")
                
                time.sleep(self.config.retry_delay * (attempt + 1))
    
    def _get_customer_id(self) -> str:
        """
        Extract customer ID from API key or make API call
        This is a simplified implementation
        """
        # In production, you might decode a JWT token or cache this value
        # For now, we'll extract it from the API key format: dg_customerid_hash
        if self.config.api_key.startswith('dg_'):
            parts = self.config.api_key.split('_')
            if len(parts) >= 2:
                # This is a simplified approach - in production use proper JWT decoding
                return f"cust_{int(time.time())}"  # Fallback
        
        # Fallback: make API call to get customer info
        try:
            response = self.session.get(f"{self.config.base_url}/customers/me")
            if response.ok:
                return response.json().get("id")
        except:
            pass
        
        raise DDosGuardError("Could not determine customer ID")


# Flask Integration Helper
class FlaskDDosGuard:
    """
    Flask integration helper for DDoS Guard
    
    Usage:
    >>> from flask import Flask
    >>> from ddos_guard_sdk import FlaskDDosGuard
    >>> 
    >>> app = Flask(__name__)
    >>> ddos_guard = FlaskDDosGuard(app, api_key="dg_your_api_key")
    """
    
    def __init__(self, app=None, api_key: str = None, config: DDosGuardConfig = None):
        self.guard = DDosGuard(api_key=api_key, config=config)
        
        if app:
            self.init_app(app)
    
    def init_app(self, app):
        """Initialize Flask app with DDoS Guard protection"""
        
        @app.before_request
        def check_ddos_protection():
            from flask import request, abort
            
            # Skip protection for health checks and internal routes
            if request.path in ['/health', '/status', '/metrics']:
                return
            
            client_ip = (
                request.environ.get('HTTP_X_FORWARDED_FOR') or
                request.environ.get('HTTP_X_REAL_IP') or
                request.remote_addr
            )
            
            if self.guard.is_blocked(
                client_ip=client_ip,
                user_agent=request.headers.get('User-Agent', ''),
                path=request.path,
                method=request.method
            ):
                abort(403, description="Request blocked by DDoS protection")


# Django Middleware
class DjangoDDosGuardMiddleware:
    """
    Django middleware for DDoS Guard protection
    
    Add to Django settings:
    MIDDLEWARE = [
        'ddos_guard_sdk.DjangoDDosGuardMiddleware',
        # ... other middleware
    ]
    
    Settings:
    DDOS_GUARD_API_KEY = "dg_your_api_key"
    DDOS_GUARD_BASE_URL = "https://api.ddosguard.com/v1"  # optional
    """
    
    def __init__(self, get_response):
        self.get_response = get_response
        
        from django.conf import settings
        
        api_key = getattr(settings, 'DDOS_GUARD_API_KEY', None)
        if not api_key:
            raise DDosGuardError("DDOS_GUARD_API_KEY setting is required")
        
        base_url = getattr(settings, 'DDOS_GUARD_BASE_URL', None)
        config = DDosGuardConfig(api_key=api_key, base_url=base_url) if base_url else None
        
        self.guard = DDosGuard(api_key=api_key, config=config)
    
    def __call__(self, request):
        # Skip protection for admin and API endpoints
        if request.path.startswith(('/admin/', '/api/health')):
            return self.get_response(request)
        
        client_ip = self._get_client_ip(request)
        
        if self.guard.is_blocked(
            client_ip=client_ip,
            user_agent=request.META.get('HTTP_USER_AGENT', ''),
            path=request.path,
            method=request.method
        ):
            from django.http import HttpResponseForbidden
            return HttpResponseForbidden("Request blocked by DDoS protection")
        
        return self.get_response(request)
    
    def _get_client_ip(self, request):
        """Extract client IP from Django request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            return x_forwarded_for.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR')
