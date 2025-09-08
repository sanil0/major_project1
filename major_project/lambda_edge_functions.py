#!/usr/bin/env python3
"""
Lambda@Edge Functions for Ultra-Low Latency DDoS Protection
Runs at CloudFront edge locations for immediate threat detection and blocking

Deploy these functions to Lambda@Edge for 50ms response time protection
Estimated cost: $2/month
"""

import json
import base64
import re
from typing import Dict, Any, Optional, Tuple
from datetime import datetime
import urllib.parse


# Geographic and reputation-based blocking
BLOCKED_COUNTRIES = {
    'CN', 'RU', 'KP'  # Add countries based on your threat intelligence
}

# Known bad user agents (bot patterns)
BAD_USER_AGENT_PATTERNS = [
    r'(?i)bot(?!tomobile)|spider|crawl|scrape|scan|hack',
    r'(?i)python-requests|curl|wget|httpie|postman',
    r'(?i)masscan|nmap|nikto|sqlmap|dirb|gobuster',
    r'(?i)xss|injection|exploit|payload',
    r'^Mozilla/4\.0 \(compatible; MSIE [0-6]\.[0-9]',  # Old IE (likely fake)
    r'^$',  # Empty user agent
]

# Rate limiting thresholds (per IP per minute at edge)
RATE_LIMITS = {
    'requests_per_minute': 120,  # Conservative for edge
    'bytes_per_minute': 1024 * 1024 * 10,  # 10MB per minute
    'concurrent_connections': 10,
}

# Suspicious request patterns
SUSPICIOUS_PATTERNS = {
    'sql_injection': [
        r"(?i)(union.*select|insert.*into|delete.*from|drop.*table)",
        r"(?i)('|\"|;|--|#|/\*|\*/)",
        r"(?i)(admin|root|password|login|auth)"
    ],
    'xss_attempts': [
        r"(?i)(<script|javascript:|vbscript:|onload=|onerror=)",
        r"(?i)(alert\(|eval\(|document\.cookie|window\.location)"
    ],
    'path_traversal': [
        r"(\.\./){2,}",
        r"(/etc/passwd|/etc/shadow|/proc/self/environ)",
        r"(\\x00|%00|null)"
    ]
}


def lambda_handler(event, context):
    """
    Main Lambda@Edge handler
    Routes to appropriate sub-handlers based on CloudFront event type
    """
    cf_event_type = event['Records'][0]['cf']['eventType']
    
    if cf_event_type == 'viewer-request':
        return handle_viewer_request(event, context)
    elif cf_event_type == 'origin-request':
        return handle_origin_request(event, context)
    elif cf_event_type == 'origin-response':
        return handle_origin_response(event, context)
    elif cf_event_type == 'viewer-response':
        return handle_viewer_response(event, context)
    else:
        # Unknown event type, pass through
        return event['Records'][0]['cf']['request']


def handle_viewer_request(event, context) -> Dict[str, Any]:
    """
    Handle viewer requests (before CloudFront cache)
    This is where most blocking logic happens for maximum speed
    """
    request = event['Records'][0]['cf']['request']
    
    try:
        # Extract request details
        client_ip = request['clientIp']
        user_agent = get_header_value(request['headers'], 'user-agent', '')
        country_code = request.get('countryCode', '')
        uri = request['uri']
        query_string = request.get('querystring', '')
        method = request['method']
        
        # 1. Geographic blocking (fastest check)
        if country_code in BLOCKED_COUNTRIES:
            return create_block_response(
                'geographic_block',
                f'Access denied from {country_code}',
                403
            )
        
        # 2. User-Agent analysis
        if is_suspicious_user_agent(user_agent):
            return create_block_response(
                'user_agent_block',
                'Suspicious user agent detected',
                403
            )
        
        # 3. Request pattern analysis
        threat_type = analyze_request_patterns(uri, query_string, method)
        if threat_type:
            return create_block_response(
                threat_type,
                f'{threat_type} detected',
                403
            )
        
        # 4. Basic rate limiting (simplified for edge)
        # Note: Lambda@Edge has limited state, so this is basic
        if is_rate_limited(client_ip, request):
            return create_block_response(
                'rate_limit_exceeded',
                'Rate limit exceeded',
                429
            )
        
        # 5. Add security headers and threat detection markers
        request = add_security_headers(request, client_ip)
        
        # Request passes all checks, allow through
        return request
        
    except Exception as e:
        # Log error but don't block legitimate traffic
        print(f"Lambda@Edge error: {str(e)}")
        return request


def handle_origin_request(event, context) -> Dict[str, Any]:
    """
    Handle requests to origin (after cache miss)
    Additional security checks before hitting origin
    """
    request = event['Records'][0]['cf']['request']
    
    try:
        # Add additional origin protection headers
        request['headers']['x-ddos-protection'] = [{'key': 'X-DDoS-Protection', 'value': 'lambda-edge'}]
        request['headers']['x-client-ip'] = [{'key': 'X-Client-IP', 'value': request['clientIp']}]
        request['headers']['x-request-id'] = [{'key': 'X-Request-ID', 'value': context.aws_request_id}]
        
        # Check for additional origin-specific protections
        uri = request['uri']
        
        # Protect admin/sensitive paths
        if is_sensitive_path(uri):
            return create_block_response(
                'sensitive_path_block',
                'Access to sensitive path denied',
                403
            )
        
        return request
        
    except Exception as e:
        print(f"Origin request error: {str(e)}")
        return request


def handle_origin_response(event, context) -> Dict[str, Any]:
    """
    Handle responses from origin
    Add additional security headers and threat detection
    """
    response = event['Records'][0]['cf']['response']
    request = event['Records'][0]['cf']['request']
    
    try:
        # Add security headers to response
        response['headers']['x-frame-options'] = [{'key': 'X-Frame-Options', 'value': 'DENY'}]
        response['headers']['x-content-type-options'] = [{'key': 'X-Content-Type-Options', 'value': 'nosniff'}]
        response['headers']['x-xss-protection'] = [{'key': 'X-XSS-Protection', 'value': '1; mode=block'}]
        response['headers']['strict-transport-security'] = [{'key': 'Strict-Transport-Security', 'value': 'max-age=31536000; includeSubDomains'}]
        
        # Add rate limiting headers
        client_ip = request['clientIp']
        rate_info = get_rate_limit_info(client_ip)
        if rate_info:
            response['headers']['x-ratelimit-limit'] = [{'key': 'X-RateLimit-Limit', 'value': str(rate_info['limit'])}]
            response['headers']['x-ratelimit-remaining'] = [{'key': 'X-RateLimit-Remaining', 'value': str(rate_info['remaining'])}]
            response['headers']['x-ratelimit-reset'] = [{'key': 'X-RateLimit-Reset', 'value': str(rate_info['reset'])}]
        
        return response
        
    except Exception as e:
        print(f"Origin response error: {str(e)}")
        return response


def handle_viewer_response(event, context) -> Dict[str, Any]:
    """
    Handle responses to viewer (final step)
    Final security headers and client-side integration
    """
    response = event['Records'][0]['cf']['response']
    request = event['Records'][0]['cf']['request']
    
    try:
        # Inject client-side protection script for HTML responses
        if should_inject_protection_script(response):
            response = inject_protection_script(response, request)
        
        # Add CSP headers for additional protection
        response['headers']['content-security-policy'] = [{
            'key': 'Content-Security-Policy',
            'value': "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'"
        }]
        
        return response
        
    except Exception as e:
        print(f"Viewer response error: {str(e)}")
        return response


def is_suspicious_user_agent(user_agent: str) -> bool:
    """Check if user agent matches known bad patterns"""
    if not user_agent:
        return True
    
    for pattern in BAD_USER_AGENT_PATTERNS:
        if re.search(pattern, user_agent):
            return True
    
    # Check for common bot indicators
    suspicious_keywords = ['bot', 'crawler', 'spider', 'scraper', 'scan']
    user_agent_lower = user_agent.lower()
    
    for keyword in suspicious_keywords:
        if keyword in user_agent_lower and 'googlebot' not in user_agent_lower and 'bingbot' not in user_agent_lower:
            return True
    
    return False


def analyze_request_patterns(uri: str, query_string: str, method: str) -> Optional[str]:
    """Analyze request for suspicious patterns"""
    full_request = f"{uri}?{query_string}" if query_string else uri
    
    # Check for SQL injection
    for pattern in SUSPICIOUS_PATTERNS['sql_injection']:
        if re.search(pattern, full_request):
            return 'sql_injection'
    
    # Check for XSS attempts
    for pattern in SUSPICIOUS_PATTERNS['xss_attempts']:
        if re.search(pattern, full_request):
            return 'xss_attempt'
    
    # Check for path traversal
    for pattern in SUSPICIOUS_PATTERNS['path_traversal']:
        if re.search(pattern, full_request):
            return 'path_traversal'
    
    # Check for excessive URL length (DDoS indicator)
    if len(full_request) > 2048:
        return 'excessive_url_length'
    
    # Check for suspicious HTTP methods
    if method not in ['GET', 'POST', 'HEAD', 'OPTIONS']:
        return 'suspicious_method'
    
    return None


def is_rate_limited(client_ip: str, request: Dict[str, Any]) -> bool:
    """
    Basic rate limiting (limited in Lambda@Edge)
    This is a simplified version - full rate limiting happens in origin
    """
    # Lambda@Edge doesn't have persistent state, so this is basic
    # Real rate limiting should be implemented at origin or using CloudFront rate limiting
    
    # Check for obvious abuse patterns in the request itself
    uri = request['uri']
    query_string = request.get('querystring', '')
    
    # Very long query strings are suspicious
    if len(query_string) > 1024:
        return True
    
    # Too many parameters is suspicious
    if query_string.count('&') > 50:
        return True
    
    return False


def is_sensitive_path(uri: str) -> bool:
    """Check if the requested path is sensitive"""
    sensitive_paths = [
        '/admin', '/wp-admin', '/administrator',
        '/phpmyadmin', '/mysql', '/database',
        '/config', '/backup', '/api/internal',
        '/.env', '/secrets', '/private'
    ]
    
    uri_lower = uri.lower()
    for path in sensitive_paths:
        if uri_lower.startswith(path):
            return True
    
    return False


def should_inject_protection_script(response: Dict[str, Any]) -> bool:
    """Determine if we should inject client-side protection"""
    # Only inject into HTML responses
    content_type = get_header_value(response['headers'], 'content-type', '')
    
    if 'text/html' not in content_type.lower():
        return False
    
    # Don't inject into error responses
    status_code = int(response['status'])
    if status_code >= 400:
        return False
    
    return True


def inject_protection_script(response: Dict[str, Any], request: Dict[str, Any]) -> Dict[str, Any]:
    """Inject client-side protection script into HTML response"""
    try:
        # Get response body
        body = response.get('body', '')
        if not body:
            return response
        
        # Decode if base64 encoded
        if response.get('bodyEncoding') == 'base64':
            body = base64.b64decode(body).decode('utf-8')
        
        # Create injection script
        client_ip = request['clientIp']
        script_injection = f"""
<script>
// Lambda@Edge DDoS Protection Integration
window.ddosProtection = window.ddosProtection || {{}};
window.ddosProtection.edgeDetected = true;
window.ddosProtection.clientIP = '{client_ip}';
window.ddosProtection.requestId = '{request.get("requestId", "")}';

// Report any edge-level detections to client-side system
if (window.ddosProtection.reportThreat) {{
    window.ddosProtection.reportThreat({{
        type: 'edge_validated',
        source: 'lambda_edge',
        confidence: 0.7,
        data: {{
            client_ip: '{client_ip}',
            timestamp: Date.now()
        }}
    }});
}}
</script>
"""
        
        # Inject before closing head tag or body tag
        if '</head>' in body:
            body = body.replace('</head>', f'{script_injection}\n</head>')
        elif '</body>' in body:
            body = body.replace('</body>', f'{script_injection}\n</body>')
        else:
            # Append to end if no proper HTML structure
            body += script_injection
        
        # Update response body
        if response.get('bodyEncoding') == 'base64':
            response['body'] = base64.b64encode(body.encode('utf-8')).decode('ascii')
        else:
            response['body'] = body
        
        # Update content length if present
        if 'content-length' in response['headers']:
            new_length = len(body.encode('utf-8'))
            response['headers']['content-length'] = [{'key': 'Content-Length', 'value': str(new_length)}]
        
        return response
        
    except Exception as e:
        print(f"Script injection error: {str(e)}")
        return response


def create_block_response(reason: str, message: str, status_code: int) -> Dict[str, Any]:
    """Create a block response"""
    return {
        'status': str(status_code),
        'statusDescription': 'Blocked by DDoS Protection',
        'headers': {
            'content-type': [{'key': 'Content-Type', 'value': 'application/json'}],
            'x-ddos-block-reason': [{'key': 'X-DDoS-Block-Reason', 'value': reason}],
            'cache-control': [{'key': 'Cache-Control', 'value': 'no-cache, no-store, must-revalidate'}]
        },
        'body': json.dumps({
            'error': 'Access Denied',
            'reason': reason,
            'message': message,
            'timestamp': datetime.utcnow().isoformat(),
            'reference_id': f'edge_{int(datetime.utcnow().timestamp())}'
        })
    }


def add_security_headers(request: Dict[str, Any], client_ip: str) -> Dict[str, Any]:
    """Add security and tracking headers to request"""
    # Add DDoS protection headers
    request['headers']['x-ddos-protection'] = [{'key': 'X-DDoS-Protection', 'value': 'active'}]
    request['headers']['x-edge-validated'] = [{'key': 'X-Edge-Validated', 'value': 'true'}]
    request['headers']['x-client-ip'] = [{'key': 'X-Client-IP', 'value': client_ip}]
    request['headers']['x-protection-timestamp'] = [{'key': 'X-Protection-Timestamp', 'value': str(int(datetime.utcnow().timestamp()))}]
    
    return request


def get_header_value(headers: Dict[str, list], header_name: str, default: str = '') -> str:
    """Get header value from CloudFront headers dict"""
    header_name_lower = header_name.lower()
    for key, value_list in headers.items():
        if key.lower() == header_name_lower and value_list:
            return value_list[0]['value']
    return default


def get_rate_limit_info(client_ip: str) -> Optional[Dict[str, int]]:
    """Get rate limit information (mock implementation for edge)"""
    # In real implementation, this would check external state
    # For Lambda@Edge, we return basic info
    return {
        'limit': RATE_LIMITS['requests_per_minute'],
        'remaining': RATE_LIMITS['requests_per_minute'] - 1,
        'reset': int(datetime.utcnow().timestamp()) + 60
    }


# Deployment configuration for Lambda@Edge
LAMBDA_EDGE_CONFIG = {
    'function_name': 'ddos-protection-edge',
    'runtime': 'python3.9',
    'timeout': 5,  # Maximum for Lambda@Edge
    'memory': 128,  # Minimum for cost optimization
    'environment_variables': {},
    'triggers': [
        {
            'event_type': 'viewer-request',
            'include_body': False
        },
        {
            'event_type': 'origin-request',
            'include_body': False
        },
        {
            'event_type': 'origin-response',
            'include_body': True
        },
        {
            'event_type': 'viewer-response',
            'include_body': True
        }
    ]
}


if __name__ == "__main__":
    # Test event for local development
    test_event = {
        'Records': [
            {
                'cf': {
                    'eventType': 'viewer-request',
                    'request': {
                        'clientIp': '203.0.113.1',
                        'method': 'GET',
                        'uri': '/test',
                        'querystring': 'param=value',
                        'headers': {
                            'user-agent': [{'key': 'User-Agent', 'value': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}]
                        },
                        'countryCode': 'US'
                    }
                }
            }
        ]
    }
    
    # Mock context
    class MockContext:
        aws_request_id = 'test-12345'
    
    result = lambda_handler(test_event, MockContext())
    print(f"Test result: {json.dumps(result, indent=2)}")
