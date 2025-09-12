#!/usr/bin/env python3
"""
Request Analyzer - Analyzes incoming HTTP requests for threat patterns
Similar to Cloudflare's request analysis and bot detection
"""

import time
import re
import hashlib
import ipaddress
import json
import asyncio
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict, deque
from urllib.parse import urlparse, parse_qs
import user_agents
from aiohttp.web import Request

from .utils import log_info, log_warn, log_error


@dataclass
class RequestFingerprint:
    """Unique fingerprint for request analysis"""
    user_agent_hash: str
    headers_hash: str
    tls_fingerprint: str = ""
    http2_fingerprint: str = ""
    
    def __hash__(self):
        return hash((self.user_agent_hash, self.headers_hash, self.tls_fingerprint))


@dataclass
class ThreatSignature:
    """Represents a threat signature/pattern"""
    name: str
    pattern: str
    pattern_type: str  # regex, exact, contains
    severity: float  # 0.0 to 1.0
    category: str  # bot, ddos, vulnerability_scanner, etc.
    description: str = ""


@dataclass 
class RateLimitBucket:
    """Rate limiting bucket for tracking request rates"""
    requests: deque = field(default_factory=deque)
    last_request_time: float = 0.0
    blocked_until: float = 0.0
    total_requests: int = 0
    
    def add_request(self, timestamp: float):
        """Add a request to the bucket"""
        self.requests.append(timestamp)
        self.last_request_time = timestamp
        self.total_requests += 1
        
        # Clean old requests (older than window)
        cutoff = timestamp - 60  # 1 minute window
        while self.requests and self.requests[0] < cutoff:
            self.requests.popleft()
    
    def get_rate(self, window: int = 60) -> float:
        """Get requests per second in the given window"""
        if not self.requests:
            return 0.0
        
        current_time = time.time()
        cutoff = current_time - window
        
        # Count requests in window
        count = sum(1 for req_time in self.requests if req_time >= cutoff)
        return count / window if window > 0 else 0.0


class GeoIPAnalyzer:
    """Analyzes geographic location of IP addresses"""
    
    def __init__(self):
        self.suspicious_countries = {
            'CN', 'RU', 'KP', 'IR'  # Add countries as needed
        }
        self.blocked_asns = set()  # Block specific ASNs
        
        # Try to initialize MaxMind GeoIP if available
        try:
            import geoip2.database
            self.geoip_reader = geoip2.database.Reader('/path/to/GeoLite2-City.mmdb')
            self.has_geoip = True
        except:
            self.has_geoip = False
            log_warn("GeoIP database not available - geographic filtering disabled")
    
    def analyze_ip(self, ip_address: str) -> Dict[str, Any]:
        """Analyze IP address for geographic and ASN information"""
        result = {
            'country': 'UNKNOWN',
            'asn': 0,
            'is_tor': False,
            'is_vpn': False,
            'is_suspicious': False,
            'risk_score': 0.0
        }
        
        if not self.has_geoip:
            return result
        
        try:
            # Get country and ASN info
            response = self.geoip_reader.city(ip_address)
            result['country'] = response.country.iso_code or 'UNKNOWN'
            
            # Check if country is suspicious
            if result['country'] in self.suspicious_countries:
                result['is_suspicious'] = True
                result['risk_score'] += 0.3
            
            # Additional checks could be added here for VPN/Tor detection
            
        except Exception as e:
            log_warn(f"GeoIP lookup failed for {ip_address}: {e}")
        
        return result


class BotDetector:
    """Detects bots and automated traffic"""
    
    def __init__(self):
        # Known bot user agents (legitimate)
        self.legitimate_bots = {
            'googlebot', 'bingbot', 'slurp', 'duckduckbot',
            'baiduspider', 'yandexbot', 'facebookexternalhit'
        }
        
        # Suspicious bot patterns
        self.suspicious_patterns = [
            r'python-requests',
            r'curl/',
            r'wget/',
            r'libwww-perl',
            r'scrapy',
            r'bot.*bot',
            r'crawler',
            r'spider'
        ]
        
        self.compiled_patterns = [re.compile(pattern, re.IGNORECASE) 
                                for pattern in self.suspicious_patterns]
    
    def analyze_user_agent(self, user_agent: str) -> Dict[str, Any]:
        """Analyze user agent for bot characteristics"""
        result = {
            'is_bot': False,
            'bot_type': 'unknown',
            'is_legitimate': False,
            'confidence': 0.0,
            'parsed': None
        }
        
        if not user_agent:
            result['confidence'] = 0.8  # No UA is suspicious
            return result
        
        try:
            # Parse user agent
            parsed = user_agents.parse(user_agent)
            result['parsed'] = {
                'browser': parsed.browser.family,
                'os': parsed.os.family,
                'device': parsed.device.family,
                'is_mobile': parsed.is_mobile,
                'is_bot': parsed.is_bot
            }
            
            # Check for legitimate bots
            ua_lower = user_agent.lower()
            for bot_name in self.legitimate_bots:
                if bot_name in ua_lower:
                    result['is_bot'] = True
                    result['bot_type'] = bot_name
                    result['is_legitimate'] = True
                    result['confidence'] = 0.9
                    return result
            
            # Check for suspicious patterns
            for pattern in self.compiled_patterns:
                if pattern.search(user_agent):
                    result['is_bot'] = True
                    result['bot_type'] = 'suspicious'
                    result['confidence'] = 0.7
                    break
            
            # Additional heuristics
            if len(user_agent) < 20:
                result['confidence'] += 0.2
            
            if not any(browser in ua_lower for browser in ['chrome', 'firefox', 'safari', 'edge']):
                result['confidence'] += 0.1
                
        except Exception as e:
            log_warn(f"User agent analysis failed: {e}")
            result['confidence'] = 0.5
        
        return result


class RequestPatternAnalyzer:
    """Analyzes request patterns for attack signatures"""
    
    def __init__(self):
        self.threat_signatures = [
            # SQL Injection patterns
            ThreatSignature(
                name="SQL Injection",
                pattern=r"(union\s+select|drop\s+table|insert\s+into|delete\s+from)",
                pattern_type="regex",
                severity=0.9,
                category="sql_injection"
            ),
            
            # XSS patterns  
            ThreatSignature(
                name="Cross-Site Scripting",
                pattern=r"(<script|javascript:|on\w+\s*=)",
                pattern_type="regex", 
                severity=0.8,
                category="xss"
            ),
            
            # Path traversal
            ThreatSignature(
                name="Path Traversal",
                pattern=r"(\.\./|\.\.\\|/etc/passwd|/windows/system32)",
                pattern_type="regex",
                severity=0.8,
                category="path_traversal"
            ),
            
            # Command injection
            ThreatSignature(
                name="Command Injection", 
                pattern=r"(;|\||\&)\s*(cat|ls|ps|id|whoami|wget|curl)",
                pattern_type="regex",
                severity=0.9,
                category="command_injection"
            )
        ]
        
        self.compiled_patterns = {}
        for sig in self.threat_signatures:
            if sig.pattern_type == "regex":
                self.compiled_patterns[sig.name] = re.compile(sig.pattern, re.IGNORECASE)
    
    def analyze_request_content(self, request: Request) -> Dict[str, Any]:
        """Analyze request content for threat patterns"""
        threats_found = []
        max_severity = 0.0
        
        # Analyze URL path and query parameters
        url_content = request.path_qs
        query_params = parse_qs(request.query_string) if request.query_string else {}
        
        # Check all content against signatures
        for signature in self.threat_signatures:
            pattern = self.compiled_patterns.get(signature.name)
            if not pattern:
                continue
            
            # Check URL path
            if pattern.search(url_content):
                threats_found.append({
                    'signature': signature.name,
                    'severity': signature.severity,
                    'category': signature.category,
                    'location': 'url_path'
                })
                max_severity = max(max_severity, signature.severity)
            
            # Check query parameters
            for param_name, param_values in query_params.items():
                for value in param_values:
                    if pattern.search(value):
                        threats_found.append({
                            'signature': signature.name,
                            'severity': signature.severity,
                            'category': signature.category,
                            'location': f'query_param:{param_name}'
                        })
                        max_severity = max(max_severity, signature.severity)
        
        return {
            'threats_found': threats_found,
            'max_severity': max_severity,
            'is_malicious': max_severity > 0.7
        }


class RequestAnalyzer:
    """Main request analyzer that coordinates all analysis components"""
    
    def __init__(self):
        self.geoip_analyzer = GeoIPAnalyzer()
        self.bot_detector = BotDetector()
        self.pattern_analyzer = RequestPatternAnalyzer()
        
        # Rate limiting buckets per IP
        self.rate_limit_buckets: Dict[str, RateLimitBucket] = defaultdict(RateLimitBucket)
        
        # Request fingerprinting for bot detection
        self.fingerprint_cache: Dict[RequestFingerprint, float] = {}  # fingerprint -> last_seen
        self.suspicious_fingerprints: Set[RequestFingerprint] = set()
        
        # Behavioral analysis
        self.ip_behavior: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
            'first_seen': time.time(),
            'total_requests': 0,
            'unique_paths': set(),
            'user_agents': set(),
            'referrers': set(),
            'response_codes': defaultdict(int),
            'avg_request_interval': 0.0,
            'last_request_time': 0.0
        })
    
    async def analyze_request(self, request: Request, client_ip: str) -> float:
        """
        Analyze incoming request and return threat score (0.0 - 1.0)
        Higher score indicates higher threat level
        """
        current_time = time.time()
        threat_score = 0.0
        
        # Update rate limiting
        bucket = self.rate_limit_buckets[client_ip]
        bucket.add_request(current_time)
        
        # 1. Rate limiting analysis
        request_rate = bucket.get_rate(60)  # requests per second in last minute
        if request_rate > 10:  # More than 10 RPS is suspicious
            threat_score += min(0.5, (request_rate - 10) / 100)
        
        # 2. Geographic analysis
        geo_info = self.geoip_analyzer.analyze_ip(client_ip)
        threat_score += geo_info['risk_score']
        
        # 3. User agent analysis
        user_agent = request.headers.get('User-Agent', '')
        bot_analysis = self.bot_detector.analyze_user_agent(user_agent)
        
        if bot_analysis['is_bot'] and not bot_analysis['is_legitimate']:
            threat_score += 0.3
        
        if bot_analysis['confidence'] > 0.7:
            threat_score += 0.2
        
        # 4. Request pattern analysis
        pattern_analysis = self.pattern_analyzer.analyze_request_content(request)
        threat_score += pattern_analysis['max_severity'] * 0.5
        
        # 5. Behavioral analysis
        behavior = self.ip_behavior[client_ip]
        behavior['total_requests'] += 1
        behavior['unique_paths'].add(request.path)
        behavior['user_agents'].add(user_agent)
        
        if request.headers.get('Referer'):
            behavior['referrers'].add(request.headers.get('Referer'))
        
        # Calculate request interval
        if behavior['last_request_time'] > 0:
            interval = current_time - behavior['last_request_time']
            if behavior['avg_request_interval'] == 0:
                behavior['avg_request_interval'] = interval
            else:
                behavior['avg_request_interval'] = (
                    behavior['avg_request_interval'] * 0.9 + interval * 0.1
                )
            
            # Very fast requests (< 0.1 seconds apart) are suspicious
            if interval < 0.1:
                threat_score += 0.2
        
        behavior['last_request_time'] = current_time
        
        # 6. Request fingerprinting
        fingerprint = self._generate_fingerprint(request)
        if fingerprint in self.suspicious_fingerprints:
            threat_score += 0.4
        
        self.fingerprint_cache[fingerprint] = current_time
        
        # 7. Additional heuristics
        
        # Missing common headers
        common_headers = ['Accept', 'Accept-Language', 'Accept-Encoding']
        missing_headers = sum(1 for h in common_headers if h not in request.headers)
        threat_score += missing_headers * 0.05
        
        # Suspicious request methods for static content
        if request.method in ['POST', 'PUT', 'DELETE'] and self._looks_like_static_path(request.path):
            threat_score += 0.2
        
        # Very long URLs can be attack attempts
        if len(request.path_qs) > 1000:
            threat_score += 0.3
        
        # Clamp threat score to [0.0, 1.0]
        threat_score = min(1.0, max(0.0, threat_score))
        
        # Log high-threat requests for analysis
        if threat_score > 0.7:
            log_warn(f"High threat score {threat_score:.3f} for {client_ip}: "
                    f"{request.method} {request.path_qs[:100]}")
        
        return threat_score
    
    def _generate_fingerprint(self, request: Request) -> RequestFingerprint:
        """Generate a fingerprint for the request"""
        # Hash user agent
        user_agent = request.headers.get('User-Agent', '')
        ua_hash = hashlib.md5(user_agent.encode()).hexdigest()[:16]
        
        # Hash common headers (in sorted order for consistency)
        header_keys = ['Accept', 'Accept-Language', 'Accept-Encoding', 'Connection']
        header_values = []
        for key in sorted(header_keys):
            if key in request.headers:
                header_values.append(f"{key}:{request.headers[key]}")
        
        headers_str = "|".join(header_values)
        headers_hash = hashlib.md5(headers_str.encode()).hexdigest()[:16]
        
        return RequestFingerprint(
            user_agent_hash=ua_hash,
            headers_hash=headers_hash
        )
    
    def _looks_like_static_path(self, path: str) -> bool:
        """Check if path looks like static content"""
        static_extensions = {'.css', '.js', '.png', '.jpg', '.jpeg', '.gif', 
                           '.ico', '.svg', '.woff', '.woff2', '.ttf'}
        return any(path.lower().endswith(ext) for ext in static_extensions)
    
    def get_ip_stats(self, ip_address: str) -> Dict[str, Any]:
        """Get statistics for a specific IP address"""
        bucket = self.rate_limit_buckets.get(ip_address, RateLimitBucket())
        behavior = self.ip_behavior.get(ip_address, {})
        
        return {
            'total_requests': bucket.total_requests,
            'current_rate': bucket.get_rate(60),
            'last_request': bucket.last_request_time,
            'blocked_until': bucket.blocked_until,
            'unique_paths': len(behavior.get('unique_paths', set())),
            'unique_user_agents': len(behavior.get('user_agents', set())),
            'unique_referrers': len(behavior.get('referrers', set())),
            'avg_request_interval': behavior.get('avg_request_interval', 0.0),
            'first_seen': behavior.get('first_seen', 0.0)
        }
    
    def cleanup_old_data(self, max_age_hours: int = 24):
        """Clean up old tracking data to prevent memory leaks"""
        cutoff_time = time.time() - (max_age_hours * 3600)
        
        # Clean rate limiting buckets
        to_remove = []
        for ip, bucket in self.rate_limit_buckets.items():
            if bucket.last_request_time < cutoff_time:
                to_remove.append(ip)
        
        for ip in to_remove:
            del self.rate_limit_buckets[ip]
        
        # Clean fingerprint cache
        to_remove = []
        for fingerprint, last_seen in self.fingerprint_cache.items():
            if last_seen < cutoff_time:
                to_remove.append(fingerprint)
        
        for fingerprint in to_remove:
            del self.fingerprint_cache[fingerprint]
        
        # Clean behavioral data
        to_remove = []
        for ip, behavior in self.ip_behavior.items():
            if behavior.get('first_seen', 0) < cutoff_time:
                to_remove.append(ip)
        
        for ip in to_remove:
            del self.ip_behavior[ip]
        
        log_info(f"Cleaned up old data for {len(to_remove)} IPs")
    
    def get_global_stats(self) -> Dict[str, Any]:
        """Get global analyzer statistics"""
        return {
            'tracked_ips': len(self.rate_limit_buckets),
            'fingerprints_cached': len(self.fingerprint_cache),
            'suspicious_fingerprints': len(self.suspicious_fingerprints),
            'behavioral_profiles': len(self.ip_behavior)
        }