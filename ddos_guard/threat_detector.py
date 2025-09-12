#!/usr/bin/env python3
"""
Threat Detector - Makes blocking decisions based on request analysis
Implements challenge pages, rate limiting, and intelligent blocking
"""

import time
import asyncio
import hashlib
import secrets
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict, deque
from enum import Enum
from aiohttp.web import Request, Response
import json

from .utils import log_info, log_warn, log_error


class BlockReason(Enum):
    """Reasons why a request was blocked"""
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    HIGH_THREAT_SCORE = "high_threat_score" 
    FAILED_CHALLENGE = "failed_challenge"
    BLACKLISTED_IP = "blacklisted_ip"
    SUSPICIOUS_PATTERN = "suspicious_pattern"
    GEO_BLOCKED = "geo_blocked"
    BOT_DETECTED = "bot_detected"
    MANUAL_BLOCK = "manual_block"


@dataclass
class BlockEntry:
    """Represents a blocked IP entry"""
    ip_address: str
    reason: BlockReason
    blocked_at: float
    expires_at: float
    request_count: int = 0
    challenge_attempts: int = 0
    last_challenge_time: float = 0.0
    user_agent: str = ""
    country: str = ""
    
    @property
    def is_expired(self) -> bool:
        return time.time() > self.expires_at
    
    @property
    def time_remaining(self) -> float:
        return max(0, self.expires_at - time.time())


@dataclass
class ChallengeSession:
    """Represents an active challenge session"""
    session_id: str
    ip_address: str
    challenge_type: str  # javascript, captcha, rate_limit
    challenge_data: Dict[str, Any]
    created_at: float
    expires_at: float
    attempts: int = 0
    max_attempts: int = 3
    
    @property 
    def is_expired(self) -> bool:
        return time.time() > self.expires_at


class RateLimiter:
    """Advanced rate limiting with multiple strategies"""
    
    def __init__(self):
        # Different rate limit buckets for different scenarios
        self.buckets = {
            'per_ip': defaultdict(deque),           # Per IP requests
            'per_ip_path': defaultdict(deque),      # Per IP+Path requests  
            'global': deque(),                       # Global requests
            'per_subnet': defaultdict(deque)         # Per subnet (/24) requests
        }
        
        # Rate limit configurations
        self.limits = {
            'per_ip': {'requests': 100, 'window': 60},      # 100 req/min per IP
            'per_ip_path': {'requests': 20, 'window': 60},  # 20 req/min per IP+path
            'global': {'requests': 10000, 'window': 60},    # 10k req/min globally
            'per_subnet': {'requests': 500, 'window': 60}   # 500 req/min per /24
        }
    
    def check_rate_limit(self, ip_address: str, path: str) -> Tuple[bool, str, float]:
        """
        Check if request should be rate limited
        Returns: (is_allowed, limit_type, retry_after_seconds)
        """
        current_time = time.time()
        
        # Check per-IP rate limit
        if not self._check_bucket('per_ip', ip_address, current_time):
            return False, 'per_ip', self._get_retry_after('per_ip')
        
        # Check per-IP+path rate limit
        ip_path_key = f"{ip_address}:{path}"
        if not self._check_bucket('per_ip_path', ip_path_key, current_time):
            return False, 'per_ip_path', self._get_retry_after('per_ip_path')
        
        # Check per-subnet rate limit (/24)
        subnet_key = '.'.join(ip_address.split('.')[:3]) + '.0/24'
        if not self._check_bucket('per_subnet', subnet_key, current_time):
            return False, 'per_subnet', self._get_retry_after('per_subnet')
        
        # Check global rate limit
        if not self._check_bucket('global', 'global', current_time):
            return False, 'global', self._get_retry_after('global')
        
        # Add request to all buckets
        self._add_request('per_ip', ip_address, current_time)
        self._add_request('per_ip_path', ip_path_key, current_time)
        self._add_request('per_subnet', subnet_key, current_time)
        self._add_request('global', 'global', current_time)
        
        return True, '', 0.0
    
    def _check_bucket(self, bucket_type: str, key: str, current_time: float) -> bool:
        """Check if request fits within rate limit bucket"""
        bucket = self.buckets[bucket_type][key]
        limits = self.limits[bucket_type]
        
        # Clean old requests
        cutoff = current_time - limits['window']
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        
        # Check if under limit
        return len(bucket) < limits['requests']
    
    def _add_request(self, bucket_type: str, key: str, current_time: float):
        """Add request to rate limit bucket"""
        self.buckets[bucket_type][key].append(current_time)
    
    def _get_retry_after(self, bucket_type: str) -> float:
        """Get retry-after time for bucket type"""
        return self.limits[bucket_type]['window']


class ChallengeManager:
    """Manages challenge pages and verification"""
    
    def __init__(self):
        self.active_challenges: Dict[str, ChallengeSession] = {}
        self.challenge_templates = {
            'javascript': self._get_js_challenge_html(),
            'rate_limit': self._get_rate_limit_html()
        }
    
    def create_challenge(self, ip_address: str, challenge_type: str = 'javascript') -> ChallengeSession:
        """Create a new challenge for IP address"""
        session_id = secrets.token_urlsafe(32)
        
        challenge_data = {}
        if challenge_type == 'javascript':
            # Generate JavaScript challenge
            a, b = secrets.randbelow(100), secrets.randbelow(100)
            expected_result = a + b
            challenge_data = {
                'a': a,
                'b': b, 
                'expected': expected_result,
                'nonce': secrets.token_hex(16)
            }
        
        session = ChallengeSession(
            session_id=session_id,
            ip_address=ip_address,
            challenge_type=challenge_type,
            challenge_data=challenge_data,
            created_at=time.time(),
            expires_at=time.time() + 300  # 5 minutes
        )
        
        self.active_challenges[session_id] = session
        return session
    
    def verify_challenge(self, session_id: str, response_data: Dict[str, Any]) -> bool:
        """Verify challenge response"""
        session = self.active_challenges.get(session_id)
        if not session or session.is_expired:
            return False
        
        session.attempts += 1
        
        if session.challenge_type == 'javascript':
            expected = session.challenge_data['expected']
            provided = response_data.get('result')
            nonce = response_data.get('nonce')
            
            return (provided == expected and 
                   nonce == session.challenge_data['nonce'])
        
        return False
    
    def get_challenge_html(self, session: ChallengeSession, request_url: str = '/') -> str:
        """Get HTML for challenge page"""
        template = self.challenge_templates.get(session.challenge_type, '')
        
        if session.challenge_type == 'javascript':
            return template.format(
                session_id=session.session_id,
                a=session.challenge_data['a'],
                b=session.challenge_data['b'],
                nonce=session.challenge_data['nonce'],
                redirect_url=request_url
            )
        elif session.challenge_type == 'rate_limit':
            return template.format(
                retry_after=int(session.time_remaining),
                redirect_url=request_url
            )
        
        return template
    
    def cleanup_expired_challenges(self):
        """Remove expired challenge sessions"""
        current_time = time.time()
        expired = [sid for sid, session in self.active_challenges.items() 
                  if session.is_expired]
        
        for session_id in expired:
            del self.active_challenges[session_id]
    
    def _get_js_challenge_html(self) -> str:
        """Get JavaScript challenge HTML template"""
        return '''
<!DOCTYPE html>
<html>
<head>
    <title>DDoS Protection - Verifying</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {{ font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; padding: 20px; }}
        .container {{ max-width: 600px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .logo {{ text-align: center; margin-bottom: 30px; }}
        .spinner {{ border: 4px solid #f3f3f3; border-top: 4px solid #3498db; border-radius: 50%; width: 40px; height: 40px; animation: spin 2s linear infinite; margin: 20px auto; }}
        @keyframes spin {{ 0% {{ transform: rotate(0deg); }} 100% {{ transform: rotate(360deg); }} }}
        .message {{ text-align: center; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <h1>🛡️ DDoS Guard</h1>
        </div>
        <div class="spinner"></div>
        <div class="message">
            <h2>Checking your browser...</h2>
            <p>This process is automatic. Please wait while we verify your browser.</p>
        </div>
    </div>
    
    <script>
        // Simple JavaScript challenge
        setTimeout(function() {{
            var result = {a} + {b};
            var formData = new FormData();
            formData.append('session_id', '{session_id}');
            formData.append('result', result);
            formData.append('nonce', '{nonce}');
            
            fetch('/__ddos_guard_verify', {{
                method: 'POST',
                body: formData
            }})
            .then(function(response) {{
                if (response.ok) {{
                    window.location.href = '{redirect_url}';
                }} else {{
                    document.querySelector('.message').innerHTML = 
                        '<h2>Verification failed</h2><p>Please try again or contact support.</p>';
                }}
            }})
            .catch(function(error) {{
                console.error('Verification error:', error);
            }});
        }}, 2000);
    </script>
</body>
</html>
        '''
    
    def _get_rate_limit_html(self) -> str:
        """Get rate limit challenge HTML template"""
        return '''
<!DOCTYPE html>
<html>
<head>
    <title>Rate Limited</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta http-equiv="refresh" content="{retry_after};url={redirect_url}">
    <style>
        body {{ font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; padding: 20px; }}
        .container {{ max-width: 600px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .icon {{ text-align: center; font-size: 60px; margin-bottom: 20px; }}
        .message {{ text-align: center; color: #666; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">⏳</div>
        <div class="message">
            <h2>Rate Limited</h2>
            <p>Too many requests. Please wait {retry_after} seconds before trying again.</p>
            <p>This page will automatically redirect.</p>
        </div>
    </div>
</body>
</html>
        '''


class ThreatDetector:
    """Main threat detection and blocking engine"""
    
    def __init__(self):
        self.rate_limiter = RateLimiter()
        self.challenge_manager = ChallengeManager()
        
        # IP blocking lists
        self.blocked_ips: Dict[str, BlockEntry] = {}
        self.whitelisted_ips: Set[str] = set()
        self.blacklisted_ips: Set[str] = set()
        
        # Threat thresholds
        self.thresholds = {
            'block_score': 0.8,      # Block immediately if score > 0.8
            'challenge_score': 0.5,  # Show challenge if score > 0.5
            'monitor_score': 0.3     # Log for monitoring if score > 0.3
        }
        
        # Auto-block settings
        self.auto_block_duration = {
            BlockReason.RATE_LIMIT_EXCEEDED: 3600,      # 1 hour
            BlockReason.HIGH_THREAT_SCORE: 7200,       # 2 hours  
            BlockReason.FAILED_CHALLENGE: 1800,        # 30 minutes
            BlockReason.SUSPICIOUS_PATTERN: 3600,      # 1 hour
            BlockReason.BOT_DETECTED: 1800,            # 30 minutes
            BlockReason.GEO_BLOCKED: 86400,            # 24 hours
        }
    
    async def should_block(self, client_ip: str, threat_score: float, request: Request) -> bool:
        """
        Determine if request should be blocked
        Returns True if request should be blocked
        """
        current_time = time.time()
        
        # 1. Check whitelist
        if client_ip in self.whitelisted_ips:
            return False
        
        # 2. Check blacklist  
        if client_ip in self.blacklisted_ips:
            self._add_block(client_ip, BlockReason.BLACKLISTED_IP, duration=86400)
            return True
        
        # 3. Check existing blocks
        if client_ip in self.blocked_ips:
            block_entry = self.blocked_ips[client_ip]
            if not block_entry.is_expired:
                block_entry.request_count += 1
                return True
            else:
                # Block expired, remove it
                del self.blocked_ips[client_ip]
        
        # 4. Check rate limits
        is_allowed, limit_type, retry_after = self.rate_limiter.check_rate_limit(
            client_ip, request.path
        )
        
        if not is_allowed:
            self._add_block(client_ip, BlockReason.RATE_LIMIT_EXCEEDED, 
                          duration=retry_after)
            log_warn(f"Rate limit exceeded for {client_ip}: {limit_type}")
            return True
        
        # 5. Check threat score thresholds
        if threat_score >= self.thresholds['block_score']:
            self._add_block(client_ip, BlockReason.HIGH_THREAT_SCORE,
                          duration=self.auto_block_duration[BlockReason.HIGH_THREAT_SCORE])
            log_warn(f"High threat score block: {client_ip} (score: {threat_score:.3f})")
            return True
        
        # 6. Check if challenge is needed (implemented in proxy middleware)
        if threat_score >= self.thresholds['challenge_score']:
            # This would trigger challenge in proxy middleware
            pass
        
        # 7. Monitor threshold logging
        if threat_score >= self.thresholds['monitor_score']:
            log_info(f"Monitoring threat: {client_ip} score={threat_score:.3f} "
                    f"{request.method} {request.path_qs[:100]}")
        
        return False
    
    def needs_challenge(self, client_ip: str, threat_score: float) -> bool:
        """Check if request needs to show challenge page"""
        return (threat_score >= self.thresholds['challenge_score'] and
                threat_score < self.thresholds['block_score'] and
                client_ip not in self.whitelisted_ips)
    
    def _add_block(self, ip_address: str, reason: BlockReason, duration: float):
        """Add IP to block list"""
        current_time = time.time()
        
        block_entry = BlockEntry(
            ip_address=ip_address,
            reason=reason,
            blocked_at=current_time,
            expires_at=current_time + duration,
            request_count=1
        )
        
        self.blocked_ips[ip_address] = block_entry
        log_info(f"Blocked {ip_address} for {duration}s: {reason.value}")
    
    def add_whitelist_ip(self, ip_address: str):
        """Add IP to whitelist"""
        self.whitelisted_ips.add(ip_address)
        # Remove from blacklist and blocks if present
        self.blacklisted_ips.discard(ip_address)
        self.blocked_ips.pop(ip_address, None)
        log_info(f"Added {ip_address} to whitelist")
    
    def add_blacklist_ip(self, ip_address: str):
        """Add IP to blacklist"""
        self.blacklisted_ips.add(ip_address)
        self._add_block(ip_address, BlockReason.BLACKLISTED_IP, duration=86400)
        log_info(f"Added {ip_address} to blacklist")
    
    def unblock_ip(self, ip_address: str):
        """Remove IP from block list"""
        if ip_address in self.blocked_ips:
            del self.blocked_ips[ip_address]
            log_info(f"Unblocked {ip_address}")
    
    def cleanup_expired_blocks(self):
        """Remove expired blocks and challenges"""
        current_time = time.time()
        
        # Clean expired blocks
        expired_blocks = [ip for ip, block in self.blocked_ips.items() 
                         if block.is_expired]
        
        for ip in expired_blocks:
            del self.blocked_ips[ip]
        
        if expired_blocks:
            log_info(f"Cleaned up {len(expired_blocks)} expired blocks")
        
        # Clean expired challenges
        self.challenge_manager.cleanup_expired_challenges()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get threat detection statistics"""
        current_time = time.time()
        
        # Count blocks by reason
        blocks_by_reason = defaultdict(int)
        active_blocks = 0
        
        for block in self.blocked_ips.values():
            blocks_by_reason[block.reason.value] += 1
            if not block.is_expired:
                active_blocks += 1
        
        return {
            'total_blocked_ips': len(self.blocked_ips),
            'active_blocks': active_blocks,
            'whitelisted_ips': len(self.whitelisted_ips),
            'blacklisted_ips': len(self.blacklisted_ips),
            'active_challenges': len(self.challenge_manager.active_challenges),
            'blocks_by_reason': dict(blocks_by_reason),
            'thresholds': self.thresholds
        }
    
    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """Get list of currently blocked IPs"""
        current_time = time.time()
        
        result = []
        for ip, block in self.blocked_ips.items():
            result.append({
                'ip_address': ip,
                'reason': block.reason.value,
                'blocked_at': block.blocked_at,
                'expires_at': block.expires_at,
                'time_remaining': block.time_remaining,
                'request_count': block.request_count,
                'is_expired': block.is_expired
            })
        
        return sorted(result, key=lambda x: x['blocked_at'], reverse=True)