#!/usr/bin/env python3
"""
Serverless Stream Processing Pipeline for Ultra-Low Latency DDoS Protection
SQS + Lambda system for real-time threat correlation and immediate response

Target: 100ms processing latency, $1.50/month cost
Features: Real-time event correlation, automatic scaling, cost optimization
"""

import json
import time
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass, asdict
import boto3
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from collections import defaultdict, deque
import hashlib
import base64

from .utils import log_info, log_warn, log_error, SharedState, BlockRecord
from .aws_nacl import NetworkAclManager


@dataclass
class ThreatEvent:
    """Real-time threat event for stream processing"""
    event_id: str
    source_ip: str
    event_type: str  # 'client_side', 'edge_detected', 'vpc_flow', 'correlation'
    timestamp: datetime
    confidence: float
    data: Dict[str, Any]
    source_system: str
    session_id: Optional[str] = None
    geolocation: Optional[str] = None
    user_agent: Optional[str] = None


@dataclass
class CorrelatedThreat:
    """Correlated threat from multiple sources"""
    source_ip: str
    threat_score: float
    correlation_confidence: float
    event_count: int
    sources: List[str]
    first_seen: datetime
    last_seen: datetime
    patterns: List[str]
    recommended_action: str
    severity: str  # 'low', 'medium', 'high', 'critical'


class ThreatEventProcessor:
    """
    Processes real-time threat events with ultra-low latency
    Designed to run as AWS Lambda functions triggered by SQS
    """
    
    def __init__(self):
        """Initialize threat event processor"""
        # AWS clients
        self.sqs = boto3.client('sqs')
        self.lambda_client = boto3.client('lambda')
        
        # Event correlation state (in-memory for Lambda)
        self.event_buffer = deque(maxlen=10000)  # Recent events
        self.ip_correlation = defaultdict(list)  # Events by IP
        self.correlation_window = 300  # 5-minute correlation window
        
        # Processing thresholds
        self.correlation_thresholds = {
            'min_events_for_correlation': 2,
            'min_confidence_sum': 1.5,
            'max_time_between_events': 300,  # 5 minutes
            'high_confidence_threshold': 0.8,
            'critical_threshold': 0.95
        }
        
        # Performance optimization
        self.batch_processing = True
        self.max_batch_size = 100
        self.processing_timeout = 30  # seconds
    
    def lambda_handler(self, event, context):
        """
        AWS Lambda handler for SQS-triggered threat processing
        This function is optimized for ultra-fast processing
        """
        start_time = time.time()
        
        try:
            # Parse SQS records
            threat_events = self._parse_sqs_records(event.get('Records', []))
            
            if not threat_events:
                return {'statusCode': 200, 'processedEvents': 0}
            
            log_info(f"📨 Processing {len(threat_events)} threat events")
            
            # Process events for correlation
            correlated_threats = self._process_threat_events(threat_events)
            
            # Handle correlated threats
            actions_taken = []
            for threat in correlated_threats:
                action = self._handle_correlated_threat(threat, context)
                actions_taken.append(action)
            
            processing_time = (time.time() - start_time) * 1000  # ms
            
            # Return processing results
            return {
                'statusCode': 200,
                'processedEvents': len(threat_events),
                'correlatedThreats': len(correlated_threats),
                'actionsTaken': len([a for a in actions_taken if a['success']]),
                'processingTimeMs': processing_time,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            log_error(f"Lambda processing error: {e}")
            return {
                'statusCode': 500,
                'error': str(e),
                'processingTimeMs': (time.time() - start_time) * 1000
            }
    
    def _parse_sqs_records(self, records: List[Dict]) -> List[ThreatEvent]:
        """Parse SQS records into ThreatEvent objects"""
        threat_events = []
        
        for record in records:
            try:
                # Parse message body
                message_body = json.loads(record['body'])
                
                # Handle S3 event notifications (for VPC Flow Logs)
                if 'Records' in message_body:
                    for s3_record in message_body['Records']:
                        if s3_record['eventName'].startswith('s3:ObjectCreated'):
                            event = self._create_s3_threat_event(s3_record)
                            if event:
                                threat_events.append(event)
                else:
                    # Direct threat event
                    event = self._create_threat_event_from_message(message_body)
                    if event:
                        threat_events.append(event)
                        
            except (json.JSONDecodeError, KeyError) as e:
                log_error(f"Failed to parse SQS record: {e}")
                continue
        
        return threat_events
    
    def _create_threat_event_from_message(self, message: Dict) -> Optional[ThreatEvent]:
        """Create ThreatEvent from SQS message"""
        try:
            return ThreatEvent(
                event_id=message.get('event_id', self._generate_event_id()),
                source_ip=message['source_ip'],
                event_type=message['event_type'],
                timestamp=datetime.fromisoformat(message['timestamp'].replace('Z', '+00:00')),
                confidence=float(message['confidence']),
                data=message.get('data', {}),
                source_system=message.get('source_system', 'unknown'),
                session_id=message.get('session_id'),
                geolocation=message.get('geolocation'),
                user_agent=message.get('user_agent')
            )
        except (KeyError, ValueError, TypeError) as e:
            log_error(f"Invalid threat event message: {e}")
            return None
    
    def _create_s3_threat_event(self, s3_record: Dict) -> Optional[ThreatEvent]:
        """Create ThreatEvent from S3 event (VPC Flow Logs)"""
        try:
            bucket = s3_record['s3']['bucket']['name']
            key = s3_record['s3']['object']['key']
            
            # Only process VPC Flow Log files
            if 'vpc-flow-logs' not in key:
                return None
            
            return ThreatEvent(
                event_id=self._generate_event_id(),
                source_ip='unknown',  # Will be determined during processing
                event_type='vpc_flow_new_data',
                timestamp=datetime.now(timezone.utc),
                confidence=0.5,  # Initial confidence
                data={
                    'bucket': bucket,
                    'key': key,
                    'event_name': s3_record['eventName']
                },
                source_system='vpc_flow_logs'
            )
        except KeyError as e:
            log_error(f"Invalid S3 event record: {e}")
            return None
    
    def _process_threat_events(self, events: List[ThreatEvent]) -> List[CorrelatedThreat]:
        """Process threat events and perform correlation"""
        correlated_threats = []
        
        # Add events to buffer
        current_time = datetime.now(timezone.utc)
        cutoff_time = current_time - timedelta(seconds=self.correlation_window)
        
        for event in events:
            self.event_buffer.append(event)
            self.ip_correlation[event.source_ip].append(event)
        
        # Clean old events
        self._cleanup_old_events(cutoff_time)
        
        # Find IPs with multiple recent events
        ips_to_correlate = set()
        for event in events:
            ip_events = self.ip_correlation[event.source_ip]
            recent_events = [e for e in ip_events if e.timestamp >= cutoff_time]
            
            if len(recent_events) >= self.correlation_thresholds['min_events_for_correlation']:
                ips_to_correlate.add(event.source_ip)
        
        # Perform correlation for candidate IPs
        for ip in ips_to_correlate:
            threat = self._correlate_ip_events(ip, cutoff_time)
            if threat:
                correlated_threats.append(threat)
        
        return correlated_threats
    
    def _correlate_ip_events(self, ip: str, cutoff_time: datetime) -> Optional[CorrelatedThreat]:
        """Correlate events for a specific IP"""
        ip_events = [e for e in self.ip_correlation[ip] if e.timestamp >= cutoff_time]
        
        if len(ip_events) < self.correlation_thresholds['min_events_for_correlation']:
            return None
        
        # Calculate correlation metrics
        total_confidence = sum(e.confidence for e in ip_events)
        unique_sources = set(e.source_system for e in ip_events)
        event_types = set(e.event_type for e in ip_events)
        
        # Multi-source bonus
        source_bonus = min(0.3, len(unique_sources) * 0.1)
        
        # Event type diversity bonus
        type_bonus = min(0.2, len(event_types) * 0.05)
        
        # Time clustering analysis
        time_clustering_bonus = self._analyze_time_clustering(ip_events)
        
        # Calculate final correlation confidence
        base_confidence = total_confidence / len(ip_events)
        correlation_confidence = min(1.0, base_confidence + source_bonus + type_bonus + time_clustering_bonus)
        
        # Skip if confidence is too low
        if correlation_confidence < self.correlation_thresholds['min_confidence_sum'] / len(ip_events):
            return None
        
        # Extract patterns
        patterns = self._extract_threat_patterns(ip_events)
        
        # Determine severity and recommended action
        severity, action = self._determine_severity_and_action(correlation_confidence, patterns)
        
        # Calculate threat score
        threat_score = self._calculate_threat_score(ip_events, correlation_confidence)
        
        return CorrelatedThreat(
            source_ip=ip,
            threat_score=threat_score,
            correlation_confidence=correlation_confidence,
            event_count=len(ip_events),
            sources=list(unique_sources),
            first_seen=min(e.timestamp for e in ip_events),
            last_seen=max(e.timestamp for e in ip_events),
            patterns=patterns,
            recommended_action=action,
            severity=severity
        )
    
    def _analyze_time_clustering(self, events: List[ThreatEvent]) -> float:
        """Analyze time clustering patterns for additional confidence"""
        if len(events) < 3:
            return 0.0
        
        timestamps = sorted([e.timestamp.timestamp() for e in events])
        time_diffs = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        
        # Check for rapid burst pattern (high frequency in short time)
        rapid_bursts = sum(1 for diff in time_diffs if diff < 10)  # Less than 10 seconds apart
        if rapid_bursts > len(time_diffs) * 0.7:  # 70% of events are rapid
            return 0.15
        
        # Check for regular pattern (potential automated attack)
        if len(set(int(diff) for diff in time_diffs)) <= 3:  # Regular intervals
            return 0.10
        
        return 0.0
    
    def _extract_threat_patterns(self, events: List[ThreatEvent]) -> List[str]:
        """Extract threat patterns from correlated events"""
        patterns = []
        
        # Check for multi-source attacks
        sources = set(e.source_system for e in events)
        if len(sources) > 1:
            patterns.append('multi_source_attack')
        
        # Check for escalating confidence
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        confidences = [e.confidence for e in sorted_events]
        if len(confidences) >= 3 and confidences[-1] > confidences[0]:
            patterns.append('escalating_threat')
        
        # Check for honeypot triggers
        if any('honeypot' in e.event_type for e in events):
            patterns.append('honeypot_triggered')
        
        # Check for geographic anomalies
        geolocations = set(e.geolocation for e in events if e.geolocation)
        if len(geolocations) > 2:
            patterns.append('geographic_dispersion')
        
        # Check for user agent anomalies
        user_agents = [e.user_agent for e in events if e.user_agent]
        if len(set(user_agents)) > len(user_agents) * 0.8:  # Too many different UAs
            patterns.append('user_agent_spoofing')
        
        # Check for high-frequency events
        time_span = (max(e.timestamp for e in events) - min(e.timestamp for e in events)).total_seconds()
        if time_span > 0:
            event_frequency = len(events) / time_span
            if event_frequency > 0.5:  # More than 0.5 events per second
                patterns.append('high_frequency_attack')
        
        return patterns
    
    def _determine_severity_and_action(self, confidence: float, patterns: List[str]) -> tuple[str, str]:
        """Determine threat severity and recommended action"""
        # Critical severity conditions
        if (confidence >= self.correlation_thresholds['critical_threshold'] or
            'honeypot_triggered' in patterns or
            'high_frequency_attack' in patterns):
            return 'critical', 'immediate_block'
        
        # High severity conditions
        if (confidence >= self.correlation_thresholds['high_confidence_threshold'] or
            'multi_source_attack' in patterns or
            'escalating_threat' in patterns):
            return 'high', 'rate_limit_and_monitor'
        
        # Medium severity
        if confidence >= 0.6 or len(patterns) >= 2:
            return 'medium', 'enhanced_monitoring'
        
        # Low severity
        return 'low', 'log_and_monitor'
    
    def _calculate_threat_score(self, events: List[ThreatEvent], correlation_confidence: float) -> float:
        """Calculate overall threat score"""
        base_score = correlation_confidence * 100
        
        # Event count bonus
        count_bonus = min(20, len(events) * 2)
        
        # High confidence events bonus
        high_conf_events = sum(1 for e in events if e.confidence > 0.8)
        confidence_bonus = min(15, high_conf_events * 5)
        
        # Time factor (recent events are more threatening)
        current_time = datetime.now(timezone.utc)
        latest_event = max(e.timestamp for e in events)
        time_factor = max(0.5, 1.0 - (current_time - latest_event).total_seconds() / 3600)
        
        final_score = (base_score + count_bonus + confidence_bonus) * time_factor
        return min(100.0, final_score)
    
    def _handle_correlated_threat(self, threat: CorrelatedThreat, context) -> Dict[str, Any]:
        """Handle a correlated threat with appropriate action"""
        log_warn(f"🚨 CORRELATED THREAT: {threat.source_ip}")
        log_warn(f"   📊 Score: {threat.threat_score:.1f}")
        log_warn(f"   🔗 Correlation: {threat.correlation_confidence:.2f}")
        log_warn(f"   🎯 Sources: {', '.join(threat.sources)}")
        log_warn(f"   ⚡ Severity: {threat.severity}")
        log_warn(f"   🔧 Action: {threat.recommended_action}")
        
        action_result = {
            'ip': threat.source_ip,
            'action': threat.recommended_action,
            'severity': threat.severity,
            'success': False,
            'error': None
        }
        
        try:
            if threat.recommended_action == 'immediate_block':
                # Trigger immediate blocking through SNS/SQS
                self._trigger_immediate_block(threat)
                action_result['success'] = True
                
            elif threat.recommended_action == 'rate_limit_and_monitor':
                # Apply rate limiting
                self._apply_rate_limiting(threat)
                action_result['success'] = True
                
            elif threat.recommended_action == 'enhanced_monitoring':
                # Enable enhanced monitoring
                self._enable_enhanced_monitoring(threat)
                action_result['success'] = True
                
            else:  # log_and_monitor
                # Just log for analysis
                self._log_threat_for_analysis(threat)
                action_result['success'] = True
            
        except Exception as e:
            log_error(f"Failed to handle threat {threat.source_ip}: {e}")
            action_result['error'] = str(e)
        
        return action_result
    
    def _trigger_immediate_block(self, threat: CorrelatedThreat):
        """Trigger immediate IP blocking"""
        # Send message to blocking queue
        message = {
            'action': 'immediate_block',
            'source_ip': threat.source_ip,
            'reason': f'correlated_threat_score_{threat.threat_score:.1f}',
            'confidence': threat.correlation_confidence,
            'threat_data': asdict(threat),
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        # Send to high-priority blocking queue
        self._send_to_queue('ddos-protection-immediate-block', message)
        
        log_info(f"🚫 Triggered immediate block for {threat.source_ip}")
    
    def _apply_rate_limiting(self, threat: CorrelatedThreat):
        """Apply rate limiting for threat"""
        message = {
            'action': 'rate_limit',
            'source_ip': threat.source_ip,
            'severity': threat.severity,
            'threat_score': threat.threat_score,
            'patterns': threat.patterns,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        self._send_to_queue('ddos-protection-rate-limit', message)
        log_info(f"🐌 Applied rate limiting for {threat.source_ip}")
    
    def _enable_enhanced_monitoring(self, threat: CorrelatedThreat):
        """Enable enhanced monitoring for threat"""
        message = {
            'action': 'enhanced_monitoring',
            'source_ip': threat.source_ip,
            'watch_duration': 3600,  # 1 hour
            'patterns': threat.patterns,
            'threat_score': threat.threat_score,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }
        
        self._send_to_queue('ddos-protection-monitoring', message)
        log_info(f"👁️ Enabled enhanced monitoring for {threat.source_ip}")
    
    def _log_threat_for_analysis(self, threat: CorrelatedThreat):
        """Log threat for further analysis"""
        log_info(f"📝 Logged threat for analysis: {threat.source_ip} (score: {threat.threat_score:.1f})")
    
    def _send_to_queue(self, queue_name: str, message: Dict):
        """Send message to SQS queue"""
        try:
            # Get queue URL (in real implementation, cache this)
            queue_url = f"https://sqs.{boto3.Session().region_name}.amazonaws.com/{boto3.client('sts').get_caller_identity()['Account']}/{queue_name}"
            
            self.sqs.send_message(
                QueueUrl=queue_url,
                MessageBody=json.dumps(message),
                MessageAttributes={
                    'Priority': {
                        'StringValue': 'high' if message['action'] == 'immediate_block' else 'normal',
                        'DataType': 'String'
                    }
                }
            )
        except Exception as e:
            log_error(f"Failed to send message to queue {queue_name}: {e}")
    
    def _cleanup_old_events(self, cutoff_time: datetime):
        """Clean up old events from correlation state"""
        # Clean event buffer
        self.event_buffer = deque(
            [e for e in self.event_buffer if e.timestamp >= cutoff_time],
            maxlen=self.event_buffer.maxlen
        )
        
        # Clean IP correlation data
        for ip in list(self.ip_correlation.keys()):
            recent_events = [e for e in self.ip_correlation[ip] if e.timestamp >= cutoff_time]
            if recent_events:
                self.ip_correlation[ip] = recent_events
            else:
                del self.ip_correlation[ip]
    
    def _generate_event_id(self) -> str:
        """Generate unique event ID"""
        timestamp = str(int(time.time() * 1000))
        random_data = str(time.time()).encode('utf-8')
        hash_obj = hashlib.md5(random_data)
        return f"{timestamp}_{hash_obj.hexdigest()[:8]}"


class StreamProcessingOrchestrator:
    """
    Orchestrates the stream processing pipeline
    Manages SQS queues, Lambda functions, and event routing
    """
    
    def __init__(self):
        self.sqs = boto3.client('sqs')
        self.lambda_client = boto3.client('lambda')
        self.sns = boto3.client('sns')
        
        self.queue_names = {
            'threat_events': 'ddos-protection-threat-events',
            'immediate_block': 'ddos-protection-immediate-block',
            'rate_limit': 'ddos-protection-rate-limit',
            'monitoring': 'ddos-protection-monitoring'
        }
    
    def setup_infrastructure(self) -> Dict[str, str]:
        """Set up SQS queues and Lambda functions"""
        log_info("🏗️ Setting up stream processing infrastructure...")
        
        infrastructure = {}
        
        # Create SQS queues
        for queue_type, queue_name in self.queue_names.items():
            queue_url = self._create_sqs_queue(queue_name, queue_type)
            infrastructure[f'{queue_type}_queue'] = queue_url
        
        # Create Lambda function
        function_arn = self._create_lambda_function()
        infrastructure['lambda_function'] = function_arn
        
        log_info("✅ Stream processing infrastructure ready")
        return infrastructure
    
    def _create_sqs_queue(self, queue_name: str, queue_type: str) -> str:
        """Create SQS queue with appropriate configuration"""
        attributes = {
            'VisibilityTimeoutSeconds': '60',  # 1 minute
            'MessageRetentionPeriod': '1209600',  # 14 days
            'ReceiveMessageWaitTimeSeconds': '0',  # No long polling for low latency
        }
        
        # High-priority queues get special treatment
        if queue_type == 'immediate_block':
            attributes['VisibilityTimeoutSeconds'] = '30'  # Faster processing
        
        try:
            response = self.sqs.create_queue(
                QueueName=queue_name,
                Attributes=attributes
            )
            
            queue_url = response['QueueUrl']
            log_info(f"✅ Created SQS queue: {queue_name}")
            return queue_url
            
        except self.sqs.exceptions.QueueAlreadyExists:
            # Get existing queue URL
            response = self.sqs.get_queue_url(QueueName=queue_name)
            return response['QueueUrl']
    
    def _create_lambda_function(self) -> str:
        """Create Lambda function for threat processing"""
        function_name = 'ddos-protection-stream-processor'
        
        # Lambda code (would be deployed as a package in real implementation)
        lambda_code = """
import json
from stream_processor import ThreatEventProcessor

processor = ThreatEventProcessor()

def lambda_handler(event, context):
    return processor.lambda_handler(event, context)
"""
        
        try:
            response = self.lambda_client.create_function(
                FunctionName=function_name,
                Runtime='python3.9',
                Role='arn:aws:iam::123456789012:role/lambda-execution-role',  # Replace with actual role
                Handler='index.lambda_handler',
                Code={'ZipFile': lambda_code.encode('utf-8')},
                Description='DDoS Protection Stream Processor',
                Timeout=30,
                MemorySize=256,  # Optimized for cost and performance
                Environment={
                    'Variables': {
                        'CORRELATION_WINDOW': '300',
                        'MAX_BATCH_SIZE': '100'
                    }
                }
            )
            
            function_arn = response['FunctionArn']
            log_info(f"✅ Created Lambda function: {function_name}")
            return function_arn
            
        except self.lambda_client.exceptions.ResourceConflictException:
            # Function already exists
            response = self.lambda_client.get_function(FunctionName=function_name)
            return response['Configuration']['FunctionArn']
    
    def send_threat_event(self, event: ThreatEvent):
        """Send threat event to processing pipeline"""
        message = asdict(event)
        message['timestamp'] = event.timestamp.isoformat()
        
        queue_url = f"https://sqs.{boto3.Session().region_name}.amazonaws.com/{boto3.client('sts').get_caller_identity()['Account']}/{self.queue_names['threat_events']}"
        
        self.sqs.send_message(
            QueueUrl=queue_url,
            MessageBody=json.dumps(message)
        )


# AWS Lambda function handler (deployed separately)
def lambda_handler(event, context):
    """AWS Lambda handler for stream processing"""
    processor = ThreatEventProcessor()
    return processor.lambda_handler(event, context)


if __name__ == "__main__":
    # Example usage and testing
    orchestrator = StreamProcessingOrchestrator()
    
    # Set up infrastructure
    infrastructure = orchestrator.setup_infrastructure()
    print(f"Infrastructure: {infrastructure}")
    
    # Create test threat event
    test_event = ThreatEvent(
        event_id="test-123",
        source_ip="203.0.113.1",
        event_type="client_side",
        timestamp=datetime.now(timezone.utc),
        confidence=0.8,
        data={"test": True},
        source_system="test",
        session_id="test-session"
    )
    
    # Send to processing pipeline
    orchestrator.send_threat_event(test_event)
    print("✅ Test event sent to processing pipeline")
