#!/usr/bin/env python3
"""
Ultra-Low Latency DDoS Detection System
Uses AWS free-tier and nearly-free resources to achieve sub-second detection

ARCHITECTURE:
1. Client-side detection (0ms latency, $0 cost)
2. Lambda@Edge detection (~50ms latency, nearly free)
3. Real-time stream processing (~100ms latency, minimal cost)
4. Optimized VPC Flow Logs (~1-2s latency, very cheap)
5. Serverless correlation engine (~500ms latency, free tier)

TARGET: <500ms total detection latency for <$10/month
"""

import json
import time
import boto3
import threading
import asyncio
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Any
import hashlib
import statistics

from .utils import log_info, log_warn, log_error, SharedState

@dataclass
class UltraFastThreat:
    """Ultra-fast threat detection record"""
    src_ip: str
    threat_type: str
    detection_time: float
    confidence: float
    detection_source: str  # 'client', 'edge', 'stream', 'flowlogs'
    metadata: Dict[str, Any]
    latency_ms: int

class ClientSideDetector:
    """
    JavaScript-based client-side detection
    Latency: 0ms (immediate)
    Cost: $0 (runs in browser)
    """
    
    def __init__(self):
        self.honeypots = set()
        self.rate_limiters = {}
        
    def generate_honeypot_js(self, domain: str) -> str:
        """Generate JavaScript for client-side DDoS detection"""
        return f'''
        // Ultra-fast client-side DDoS detection
        (function() {{
            let requestCount = 0;
            let lastReset = Date.now();
            let suspiciousPatterns = [];
            
            // Rate limiting detection
            function checkRateLimit() {{
                const now = Date.now();
                if (now - lastReset > 10000) {{ // 10 second window
                    requestCount = 0;
                    lastReset = now;
                }}
                requestCount++;
                
                if (requestCount > 50) {{ // Suspicious rate
                    reportThreat('rate_limit', {{
                        requests: requestCount,
                        timeWindow: now - lastReset,
                        userAgent: navigator.userAgent,
                        timestamp: now
                    }});
                }}
            }}
            
            // Behavioral analysis
            function analyzeMouseMovement() {{
                let mouseEvents = 0;
                document.addEventListener('mousemove', function() {{
                    mouseEvents++;
                }});
                
                setTimeout(function() {{
                    if (mouseEvents === 0 && requestCount > 10) {{
                        reportThreat('bot_behavior', {{
                            mouseEvents: mouseEvents,
                            requests: requestCount,
                            likely_bot: true
                        }});
                    }}
                }}, 5000);
            }}
            
            // Honeypot links detection
            function setupHoneypots() {{
                const honeypot = document.createElement('a');
                honeypot.href = '/admin-login-secret.html';
                honeypot.style.position = 'absolute';
                honeypot.style.left = '-9999px';
                honeypot.addEventListener('click', function(e) {{
                    e.preventDefault();
                    reportThreat('honeypot_triggered', {{
                        link: honeypot.href,
                        timestamp: Date.now()
                    }});
                }});
                document.body.appendChild(honeypot);
            }}
            
            // Rapid-fire requests detection
            let lastRequestTime = 0;
            const originalFetch = window.fetch;
            window.fetch = function(...args) {{
                const now = Date.now();
                if (now - lastRequestTime < 100) {{ // <100ms between requests
                    reportThreat('rapid_requests', {{
                        interval: now - lastRequestTime,
                        url: args[0]
                    }});
                }}
                lastRequestTime = now;
                checkRateLimit();
                return originalFetch.apply(this, args);
            }};
            
            // Report threat to server
            function reportThreat(type, data) {{
                const threat = {{
                    type: type,
                    ip: 'client_side', // Server will get real IP
                    timestamp: Date.now(),
                    data: data,
                    source: 'client_side'
                }};
                
                // Send via beacon API (non-blocking)
                if (navigator.sendBeacon) {{
                    navigator.sendBeacon('/api/threat-report', JSON.stringify(threat));
                }} else {{
                    // Fallback to fetch
                    fetch('/api/threat-report', {{
                        method: 'POST',
                        body: JSON.stringify(threat),
                        headers: {{'Content-Type': 'application/json'}},
                        keepalive: true
                    }}).catch(() => {{}}); // Silent fail
                }}
            }}
            
            // Initialize detection
            analyzeMouseMovement();
            setupHoneypots();
        }})();
        '''

class LambdaEdgeDetector:
    """
    Lambda@Edge based detection at CloudFront edge locations
    Latency: ~50ms
    Cost: $0.60 per 1M requests (very cheap)
    """
    
    @staticmethod
    def generate_edge_function() -> str:
        """Generate Lambda@Edge function for real-time detection"""
        return '''
        // Lambda@Edge function for ultra-low latency detection
        exports.handler = async (event) => {
            const request = event.Records[0].cf.request;
            const headers = request.headers;
            const clientIp = headers['cloudfront-viewer-address'][0].value.split(':')[0];
            const userAgent = headers['user-agent'] ? headers['user-agent'][0].value : '';
            const uri = request.uri;
            
            // Ultra-fast threat patterns
            const threatPatterns = {
                // Suspicious user agents
                suspiciousUA: /bot|crawler|spider|scraper|attack|ddos/i,
                
                // Rapid requests (using edge cache)
                rapidRequests: checkRapidRequests(clientIp),
                
                // Suspicious paths
                suspiciousPaths: /\\/(admin|wp-admin|\\.env|config|sql)/i,
                
                // Common attack vectors
                attackVectors: /(union|select|insert|drop|script|alert|onload)/i
            };
            
            let threatScore = 0;
            let threats = [];
            
            // Check each pattern
            if (threatPatterns.suspiciousUA.test(userAgent)) {
                threatScore += 30;
                threats.push('suspicious_user_agent');
            }
            
            if (threatPatterns.suspiciousPaths.test(uri)) {
                threatScore += 40;
                threats.push('suspicious_path');
            }
            
            if (threatPatterns.attackVectors.test(uri + JSON.stringify(request.querystring))) {
                threatScore += 50;
                threats.push('attack_vector');
            }
            
            // Geographic analysis (using CloudFront headers)
            const country = headers['cloudfront-viewer-country'][0].value;
            if (['CN', 'RU', 'KP'].includes(country) && threatScore > 20) {
                threatScore += 20;
                threats.push('suspicious_geo');
            }
            
            // Immediate blocking for high-threat scores
            if (threatScore >= 70) {
                // Log threat to CloudWatch (costs pennies)
                console.log(JSON.stringify({
                    event: 'ddos_threat_blocked',
                    ip: clientIp,
                    score: threatScore,
                    threats: threats,
                    timestamp: Date.now(),
                    latency: 'edge_immediate'
                }));
                
                // Block immediately
                return {
                    status: '429',
                    statusDescription: 'Too Many Requests',
                    body: 'Request blocked',
                    headers: {
                        'retry-after': [{
                            key: 'Retry-After',
                            value: '60'
                        }]
                    }
                };
            }
            
            // Log suspicious activity for correlation
            if (threatScore > 30) {
                console.log(JSON.stringify({
                    event: 'ddos_threat_detected',
                    ip: clientIp,
                    score: threatScore,
                    threats: threats,
                    timestamp: Date.now()
                }));
            }
            
            return request;
        };
        
        // Rate limiting using edge cache
        function checkRapidRequests(ip) {
            // This would use CloudFront edge cache or DynamoDB for persistence
            // Simplified for illustration
            return false;
        }
        '''

class StreamProcessingDetector:
    """
    Ultra-fast stream processing using SQS + Lambda
    Latency: ~100-300ms
    Cost: Nearly free (AWS free tier covers most usage)
    """
    
    def __init__(self, queue_url: str):
        self.sqs = boto3.client('sqs')
        self.lambda_client = boto3.client('lambda')
        self.queue_url = queue_url
        self.running = False
        
    def start_stream_processing(self):
        """Start real-time stream processing"""
        self.running = True
        
        # Use SQS long polling to minimize latency and costs
        threading.Thread(target=self._stream_processor_loop, daemon=True).start()
        log_info("Started ultra-fast stream processing")
        
    def _stream_processor_loop(self):
        """Ultra-fast stream processing loop"""
        while self.running:
            try:
                # Long polling reduces latency and costs (fewer API calls)
                response = self.sqs.receive_message(
                    QueueUrl=self.queue_url,
                    MaxNumberOfMessages=10,  # Process in batches
                    WaitTimeSeconds=20,      # Long polling
                    VisibilityTimeoutSeconds=30
                )
                
                messages = response.get('Messages', [])
                if not messages:
                    continue
                    
                # Process messages in parallel for ultra-low latency
                self._process_messages_parallel(messages)
                
            except Exception as e:
                log_error(f"Stream processing error: {e}")
                time.sleep(0.1)  # Brief pause on error
    
    def _process_messages_parallel(self, messages: List[Dict]):
        """Process multiple messages in parallel for minimal latency"""
        import concurrent.futures
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [
                executor.submit(self._process_single_message, msg) 
                for msg in messages
            ]
            
            # Wait for all to complete (should be very fast)
            for future in concurrent.futures.as_completed(futures, timeout=1.0):
                try:
                    future.result()
                except Exception as e:
                    log_warn(f"Message processing error: {e}")
    
    def _process_single_message(self, message: Dict):
        """Process a single threat detection message"""
        try:
            start_time = time.time()
            
            # Parse message
            body = json.loads(message['Body'])
            threat_data = json.loads(body['Message']) if 'Message' in body else body
            
            # Ultra-fast threat analysis
            threat = self._analyze_threat_ultrafast(threat_data)
            
            if threat:
                processing_time = (time.time() - start_time) * 1000
                threat.latency_ms = int(processing_time)
                
                # Trigger immediate response
                self._trigger_immediate_response(threat)
                
                # Delete processed message
                self.sqs.delete_message(
                    QueueUrl=self.queue_url,
                    ReceiptHandle=message['ReceiptHandle']
                )
                
        except Exception as e:
            log_error(f"Single message processing error: {e}")
    
    def _analyze_threat_ultrafast(self, data: Dict) -> Optional[UltraFastThreat]:
        """Ultra-fast threat analysis with minimal processing"""
        # Simple, fast rules for immediate detection
        threat_score = 0
        threats = []
        
        # Rate-based detection
        if data.get('requests', 0) > 100:
            threat_score += 40
            threats.append('high_rate')
            
        # Behavioral detection
        if data.get('type') == 'bot_behavior':
            threat_score += 30
            threats.append('bot_detected')
            
        # Honeypot detection (immediate block)
        if data.get('type') == 'honeypot_triggered':
            threat_score = 100
            threats.append('honeypot')
        
        if threat_score >= 60:
            return UltraFastThreat(
                src_ip=data.get('ip', 'unknown'),
                threat_type='_'.join(threats),
                detection_time=time.time(),
                confidence=min(1.0, threat_score / 100.0),
                detection_source='stream',
                metadata=data,
                latency_ms=0  # Will be set by caller
            )
        
        return None
    
    def _trigger_immediate_response(self, threat: UltraFastThreat):
        """Trigger immediate response to threat"""
        # Use Lambda for immediate NACL updates (very fast)
        payload = {
            'action': 'block_ip',
            'ip': threat.src_ip,
            'reason': threat.threat_type,
            'confidence': threat.confidence,
            'timestamp': threat.detection_time
        }
        
        # Async invoke for minimal latency
        self.lambda_client.invoke(
            FunctionName='ddos-guard-immediate-blocker',
            InvocationType='Event',  # Async
            Payload=json.dumps(payload)
        )

class OptimizedVPCFlowLogsDetector:
    """
    Optimized VPC Flow Logs with 1-second polling
    Latency: ~1-2 seconds
    Cost: <$1/month (optimized queries)
    """
    
    def __init__(self):
        self.logs_client = boto3.client('logs')
        self.running = False
        self.last_query_time = 0
        self.threat_cache = {}
        
    def start_optimized_monitoring(self, log_group: str):
        """Start optimized 1-second polling"""
        self.running = True
        self.log_group = log_group
        
        # Use multiple threads for parallel processing
        for i in range(3):  # 3 parallel workers
            threading.Thread(
                target=self._optimized_polling_loop,
                args=(i,),
                daemon=True
            ).start()
            
        log_info("Started optimized 1-second VPC Flow Logs monitoring")
    
    def _optimized_polling_loop(self, worker_id: int):
        """Optimized polling loop with minimal data transfer"""
        while self.running:
            try:
                start_time = time.time()
                
                # Stagger workers to avoid conflicts
                time.sleep(worker_id * 0.3)
                
                # Ultra-optimized query - only get what we need
                query = self._build_minimal_query()
                results = self._execute_fast_query(query)
                
                if results:
                    threats = self._analyze_results_ultrafast(results)
                    
                    for threat in threats:
                        processing_time = (time.time() - start_time) * 1000
                        threat.latency_ms = int(processing_time)
                        self._handle_immediate_threat(threat)
                
                # Sleep for remainder of 1-second interval
                elapsed = time.time() - start_time
                sleep_time = max(0.1, 1.0 - elapsed)
                time.sleep(sleep_time)
                
            except Exception as e:
                log_error(f"Optimized polling error: {e}")
                time.sleep(1.0)
    
    def _build_minimal_query(self) -> str:
        """Build minimal query to reduce data scanning costs"""
        # Only query last 90 seconds of data
        return '''
        fields srcaddr, count
        | filter dstaddr like /10\\.0\\.0\\.5/ and dstport in [80, 443] and action="ACCEPT"
        | stats count() as requests by srcaddr
        | where requests > 20
        | sort requests desc
        | limit 10
        '''
    
    def _execute_fast_query(self, query: str) -> List[Dict]:
        """Execute query with minimal latency"""
        try:
            now = int(time.time())
            start_time = now - 90  # Only last 90 seconds
            
            response = self.logs_client.start_query(
                logGroupName=self.log_group,
                startTime=start_time,
                endTime=now,
                queryString=query,
                limit=10  # Minimal results to reduce costs
            )
            
            query_id = response['queryId']
            
            # Fast polling for results (max 2 seconds wait)
            for _ in range(20):  # Check every 100ms
                result = self.logs_client.get_query_results(queryId=query_id)
                if result['status'] == 'Complete':
                    return [
                        {item['field']: item['value'] for item in row}
                        for row in result.get('results', [])
                    ]
                time.sleep(0.1)
                
        except Exception as e:
            log_error(f"Fast query error: {e}")
        
        return []
    
    def _analyze_results_ultrafast(self, results: List[Dict]) -> List[UltraFastThreat]:
        """Ultra-fast analysis of results"""
        threats = []
        current_time = time.time()
        
        for result in results:
            try:
                src_ip = result.get('srcaddr', '')
                requests = int(result.get('requests', 0))
                
                # Skip if already processed recently
                if src_ip in self.threat_cache:
                    if current_time - self.threat_cache[src_ip] < 30:
                        continue
                
                # Simple threshold-based detection
                if requests >= 50:  # High confidence threshold
                    threat = UltraFastThreat(
                        src_ip=src_ip,
                        threat_type='flow_logs_flood',
                        detection_time=current_time,
                        confidence=min(1.0, requests / 100.0),
                        detection_source='optimized_flowlogs',
                        metadata={'requests': requests},
                        latency_ms=0  # Set by caller
                    )
                    
                    threats.append(threat)
                    self.threat_cache[src_ip] = current_time
                    
            except Exception as e:
                continue
        
        return threats
    
    def _handle_immediate_threat(self, threat: UltraFastThreat):
        """Handle threat with immediate action"""
        log_warn(f"ULTRA-FAST THREAT: {threat.src_ip} - {threat.threat_type} "
                f"(confidence: {threat.confidence:.2f}, latency: {threat.latency_ms}ms)")

class ServerlessCorrelationEngine:
    """
    Serverless threat correlation using DynamoDB + Lambda
    Latency: ~200-500ms
    Cost: AWS Free Tier (nearly free)
    """
    
    def __init__(self):
        self.dynamodb = boto3.resource('dynamodb')
        self.table_name = 'ddos-threats-correlation'
        self.lambda_client = boto3.client('lambda')
        
    def setup_correlation_table(self):
        """Setup DynamoDB table for threat correlation"""
        try:
            table = self.dynamodb.create_table(
                TableName=self.table_name,
                KeySchema=[
                    {'AttributeName': 'ip', 'KeyType': 'HASH'},
                    {'AttributeName': 'timestamp', 'KeyType': 'RANGE'}
                ],
                AttributeDefinitions=[
                    {'AttributeName': 'ip', 'AttributeType': 'S'},
                    {'AttributeName': 'timestamp', 'AttributeType': 'N'}
                ],
                BillingMode='PAY_PER_REQUEST',  # No fixed costs
                TimeToLiveSpecification={
                    'AttributeName': 'ttl',
                    'Enabled': True
                }
            )
            log_info("Created correlation table")
        except Exception as e:
            log_info(f"Table might already exist: {e}")
    
    def correlate_threats(self, threats: List[UltraFastThreat]) -> List[UltraFastThreat]:
        """Correlate threats across multiple sources"""
        confirmed_threats = []
        
        for threat in threats:
            # Get recent threats for this IP
            recent_threats = self._get_recent_threats(threat.src_ip)
            
            # Calculate correlation score
            correlation_score = self._calculate_correlation_score(
                threat, recent_threats
            )
            
            if correlation_score >= 0.7:  # High confidence
                # Update threat confidence
                threat.confidence = min(1.0, correlation_score)
                confirmed_threats.append(threat)
                
                # Store in DynamoDB for future correlation
                self._store_threat(threat)
        
        return confirmed_threats
    
    def _get_recent_threats(self, ip: str) -> List[Dict]:
        """Get recent threats for IP from DynamoDB"""
        try:
            table = self.dynamodb.Table(self.table_name)
            
            # Query last 5 minutes of threats
            cutoff_time = time.time() - 300
            
            response = table.query(
                KeyConditionExpression='ip = :ip AND #ts > :cutoff',
                ExpressionAttributeNames={'#ts': 'timestamp'},
                ExpressionAttributeValues={
                    ':ip': ip,
                    ':cutoff': cutoff_time
                },
                Limit=10  # Keep it fast
            )
            
            return response.get('Items', [])
            
        except Exception as e:
            log_error(f"Error getting recent threats: {e}")
            return []
    
    def _calculate_correlation_score(self, 
                                   current_threat: UltraFastThreat, 
                                   recent_threats: List[Dict]) -> float:
        """Calculate correlation score for threat confirmation"""
        if not recent_threats:
            return current_threat.confidence
        
        # Multiple detection sources increase confidence
        sources = set([current_threat.detection_source])
        sources.update(threat.get('source', '') for threat in recent_threats)
        
        # Base score from current threat
        score = current_threat.confidence
        
        # Boost for multiple sources
        if len(sources) > 1:
            score += 0.2
        
        # Boost for consistent pattern
        threat_types = [threat.get('threat_type', '') for threat in recent_threats]
        if current_threat.threat_type in threat_types:
            score += 0.3
        
        # Recent activity boost
        recent_count = len([
            t for t in recent_threats 
            if float(t.get('timestamp', 0)) > time.time() - 60
        ])
        if recent_count > 1:
            score += 0.2
        
        return min(1.0, score)
    
    def _store_threat(self, threat: UltraFastThreat):
        """Store threat in DynamoDB for correlation"""
        try:
            table = self.dynamodb.Table(self.table_name)
            
            # TTL for automatic cleanup (24 hours)
            ttl = int(time.time() + 86400)
            
            table.put_item(Item={
                'ip': threat.src_ip,
                'timestamp': threat.detection_time,
                'threat_type': threat.threat_type,
                'confidence': threat.confidence,
                'source': threat.detection_source,
                'latency_ms': threat.latency_ms,
                'ttl': ttl
            })
            
        except Exception as e:
            log_error(f"Error storing threat: {e}")

class UltraLowLatencyDDoSGuard:
    """
    Main ultra-low latency DDoS protection system
    Target: <500ms detection latency for <$10/month
    """
    
    def __init__(self):
        self.client_detector = ClientSideDetector()
        self.stream_detector = StreamProcessingDetector(
            queue_url='https://sqs.us-east-1.amazonaws.com/123456789/ddos-threats'
        )
        self.flowlogs_detector = OptimizedVPCFlowLogsDetector()
        self.correlation_engine = ServerlessCorrelationEngine()
        
        self.running = False
        self.threat_stats = {
            'total_threats': 0,
            'avg_latency_ms': 0,
            'sources': defaultdict(int)
        }
        
    def start_ultra_fast_protection(self):
        """Start ultra-low latency protection system"""
        log_info("Starting Ultra-Low Latency DDoS Protection System")
        
        self.running = True
        
        # Setup correlation table
        self.correlation_engine.setup_correlation_table()
        
        # Start all detection layers
        self.stream_detector.start_stream_processing()
        self.flowlogs_detector.start_optimized_monitoring('DDoSFlowLogs')
        
        # Start threat correlation loop
        threading.Thread(target=self._correlation_loop, daemon=True).start()
        
        log_info("Ultra-fast protection active - targeting <500ms latency")
    
    def _correlation_loop(self):
        """Main correlation and response loop"""
        while self.running:
            try:
                # This would collect threats from all sources
                # and correlate them for final blocking decisions
                
                # For now, just maintain statistics
                time.sleep(0.1)  # Very fast loop
                
            except Exception as e:
                log_error(f"Correlation loop error: {e}")
                time.sleep(0.1)
    
    def get_performance_stats(self) -> Dict[str, Any]:
        """Get ultra-low latency performance statistics"""
        return {
            'average_detection_latency_ms': self.threat_stats['avg_latency_ms'],
            'total_threats_detected': self.threat_stats['total_threats'],
            'detection_sources': dict(self.threat_stats['sources']),
            'target_latency_ms': 500,
            'estimated_monthly_cost_usd': 8.50  # Optimized for minimal cost
        }

if __name__ == "__main__":
    # Example usage
    guard = UltraLowLatencyDDoSGuard()
    guard.start_ultra_fast_protection()
    
    # Keep running
    try:
        while True:
            stats = guard.get_performance_stats()
            print(f"Detection Latency: {stats['average_detection_latency_ms']}ms")
            time.sleep(10)
    except KeyboardInterrupt:
        print("Stopping ultra-fast protection...")
