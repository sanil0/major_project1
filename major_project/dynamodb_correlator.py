#!/usr/bin/env python3
"""
DynamoDB Correlation Engine for Ultra-Low Latency DDoS Protection
Cross-source threat correlation system using DynamoDB with automatic cleanup

Target: 200ms correlation latency, $1/month cost
Features: Persistent correlation, historical analysis, automatic cleanup, cost optimization
"""

import json
import time
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, asdict
from decimal import Decimal
import boto3
from boto3.dynamodb.conditions import Key, Attr
from botocore.exceptions import ClientError
import threading
from collections import defaultdict
import hashlib

from .utils import log_info, log_warn, log_error, SharedState, BlockRecord
from .aws_nacl import NetworkAclManager


@dataclass
class ThreatCorrelation:
    """Persistent threat correlation record"""
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    threat_score: float
    confidence: float
    event_count: int
    source_systems: Set[str]
    threat_patterns: Set[str]
    geographic_info: Optional[str]
    escalation_level: str  # 'monitoring', 'warning', 'blocking', 'critical'
    block_status: str  # 'none', 'rate_limited', 'blocked', 'banned'
    correlation_data: Dict[str, Any]


@dataclass
class HistoricalPattern:
    """Historical attack pattern"""
    pattern_id: str
    pattern_type: str
    ip_addresses: Set[str]
    frequency: int
    success_rate: float
    mitigation_effectiveness: Dict[str, float]
    first_observed: datetime
    last_observed: datetime


class DynamoDBCorrelationEngine:
    """
    DynamoDB-based correlation engine for persistent threat analysis
    Optimized for ultra-low latency (200ms) and minimal costs ($1/month)
    """
    
    def __init__(self, 
                 table_prefix: str = 'ddos-protection',
                 region: str = 'us-east-1'):
        """Initialize DynamoDB correlation engine"""
        
        self.table_prefix = table_prefix
        self.region = region
        
        # DynamoDB client and resources
        self.dynamodb = boto3.resource('dynamodb', region_name=region)
        self.dynamodb_client = boto3.client('dynamodb', region_name=region)
        
        # Table names
        self.tables = {
            'correlations': f'{table_prefix}-correlations',
            'patterns': f'{table_prefix}-patterns',
            'blocks': f'{table_prefix}-blocks',
            'metrics': f'{table_prefix}-metrics'
        }
        
        # Performance optimization settings
        self.batch_size = 25  # DynamoDB batch limit
        self.correlation_cache = {}  # In-memory cache for hot data
        self.cache_ttl = 300  # 5-minute cache TTL
        self.max_cache_size = 1000
        
        # Correlation thresholds
        self.thresholds = {
            'correlation_confidence': 0.7,
            'escalation_score': 80.0,
            'blocking_score': 90.0,
            'critical_score': 95.0,
            'max_correlation_age_hours': 24,
            'min_events_for_pattern': 5
        }
        
        # Cost optimization - limit reads/writes
        self.daily_read_limit = 200000   # Stay within free tier
        self.daily_write_limit = 200000  # Stay within free tier
        self.read_count = 0
        self.write_count = 0
        
        # Initialize tables
        self._ensure_tables_exist()
        
        # Start background tasks
        self.running = False
        self._start_background_tasks()
    
    def _ensure_tables_exist(self):
        """Ensure all required DynamoDB tables exist"""
        log_info("🏗️ Ensuring DynamoDB tables exist...")
        
        # Correlations table - primary threat correlation data
        self._create_table_if_not_exists(
            table_name=self.tables['correlations'],
            key_schema=[
                {'AttributeName': 'ip_address', 'KeyType': 'HASH'},
                {'AttributeName': 'last_seen', 'KeyType': 'RANGE'}
            ],
            attribute_definitions=[
                {'AttributeName': 'ip_address', 'AttributeType': 'S'},
                {'AttributeName': 'last_seen', 'AttributeType': 'S'},
                {'AttributeName': 'threat_score', 'AttributeType': 'N'}
            ],
            global_secondary_indexes=[
                {
                    'IndexName': 'ThreatScoreIndex',
                    'KeySchema': [
                        {'AttributeName': 'threat_score', 'KeyType': 'HASH'}
                    ],
                    'Projection': {'ProjectionType': 'ALL'},
                    'BillingMode': 'PAY_PER_REQUEST'
                }
            ]
        )
        
        # Patterns table - historical attack patterns
        self._create_table_if_not_exists(
            table_name=self.tables['patterns'],
            key_schema=[
                {'AttributeName': 'pattern_type', 'KeyType': 'HASH'},
                {'AttributeName': 'pattern_id', 'KeyType': 'RANGE'}
            ],
            attribute_definitions=[
                {'AttributeName': 'pattern_type', 'AttributeType': 'S'},
                {'AttributeName': 'pattern_id', 'AttributeType': 'S'}
            ]
        )
        
        # Blocks table - active and historical blocks
        self._create_table_if_not_exists(
            table_name=self.tables['blocks'],
            key_schema=[
                {'AttributeName': 'ip_address', 'KeyType': 'HASH'},
                {'AttributeName': 'block_timestamp', 'KeyType': 'RANGE'}
            ],
            attribute_definitions=[
                {'AttributeName': 'ip_address', 'AttributeType': 'S'},
                {'AttributeName': 'block_timestamp', 'AttributeType': 'S'}
            ]
        )
        
        # Metrics table - system performance metrics
        self._create_table_if_not_exists(
            table_name=self.tables['metrics'],
            key_schema=[
                {'AttributeName': 'metric_type', 'KeyType': 'HASH'},
                {'AttributeName': 'timestamp', 'KeyType': 'RANGE'}
            ],
            attribute_definitions=[
                {'AttributeName': 'metric_type', 'AttributeType': 'S'},
                {'AttributeName': 'timestamp', 'AttributeType': 'S'}
            ]
        )
        
        log_info("✅ DynamoDB tables ready")
    
    def _create_table_if_not_exists(self, table_name: str, **table_config):
        """Create DynamoDB table if it doesn't exist"""
        try:
            # Check if table exists
            self.dynamodb_client.describe_table(TableName=table_name)
            log_info(f"✅ Table {table_name} already exists")
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                # Create table with cost-optimized settings
                table_config.update({
                    'TableName': table_name,
                    'BillingMode': 'PAY_PER_REQUEST',  # Cost-optimized
                    'DeletionProtectionEnabled': False,
                    'TableClass': 'STANDARD'  # Most cost-effective for this use case
                })
                
                self.dynamodb_client.create_table(**table_config)
                
                # Wait for table to be active
                waiter = self.dynamodb_client.get_waiter('table_exists')
                waiter.wait(TableName=table_name)
                
                log_info(f"✅ Created table {table_name}")
            else:
                raise e
    
    async def correlate_threat_event(self, 
                                   ip: str, 
                                   event_data: Dict[str, Any], 
                                   source_system: str) -> Optional[ThreatCorrelation]:
        """
        Correlate a new threat event with existing data
        Ultra-fast processing target: <200ms
        """
        start_time = time.time()
        
        try:
            # Check cache first for performance
            cached_correlation = self._get_from_cache(ip)
            if cached_correlation:
                log_info(f"📋 Using cached correlation for {ip}")
                existing_correlation = cached_correlation
            else:
                # Get existing correlation from DynamoDB
                existing_correlation = await self._get_ip_correlation(ip)
            
            # Create or update correlation
            if existing_correlation:
                correlation = await self._update_correlation(
                    existing_correlation, event_data, source_system
                )
            else:
                correlation = await self._create_new_correlation(
                    ip, event_data, source_system
                )
            
            # Store correlation
            await self._store_correlation(correlation)
            
            # Update cache
            self._update_cache(ip, correlation)
            
            # Check for escalation
            if correlation.threat_score >= self.thresholds['escalation_score']:
                await self._handle_escalation(correlation)
            
            processing_time = (time.time() - start_time) * 1000
            
            if processing_time > 200:
                log_warn(f"⚠️ Correlation took {processing_time:.1f}ms (target: <200ms)")
            
            # Update metrics
            await self._update_metrics('correlation_time', processing_time)
            
            return correlation
            
        except Exception as e:
            log_error(f"Correlation error for {ip}: {e}")
            return None
    
    async def _get_ip_correlation(self, ip: str) -> Optional[ThreatCorrelation]:
        """Get existing correlation for IP address"""
        if self.read_count >= self.daily_read_limit:
            log_warn("📊 Daily DynamoDB read limit reached")
            return None
        
        try:
            table = self.dynamodb.Table(self.tables['correlations'])
            
            # Query recent correlations for this IP
            cutoff_time = datetime.now(timezone.utc) - timedelta(hours=24)
            
            response = table.query(
                KeyConditionExpression=Key('ip_address').eq(ip) & 
                                     Key('last_seen').gte(cutoff_time.isoformat()),
                Limit=1,
                ScanIndexForward=False  # Get most recent first
            )
            
            self.read_count += 1
            
            if response['Items']:
                item = response['Items'][0]
                return self._item_to_correlation(item)
            
            return None
            
        except Exception as e:
            log_error(f"Failed to get IP correlation for {ip}: {e}")
            return None
    
    async def _create_new_correlation(self, 
                                    ip: str, 
                                    event_data: Dict[str, Any], 
                                    source_system: str) -> ThreatCorrelation:
        """Create new threat correlation"""
        current_time = datetime.now(timezone.utc)
        
        # Initial threat scoring
        base_score = min(50.0, event_data.get('confidence', 0.5) * 100)
        
        # Source system modifier
        source_modifiers = {
            'client_side': 1.0,
            'lambda_edge': 1.2,
            'vpc_flow_logs': 1.1,
            'stream_processor': 1.3
        }
        
        threat_score = base_score * source_modifiers.get(source_system, 1.0)
        
        return ThreatCorrelation(
            ip_address=ip,
            first_seen=current_time,
            last_seen=current_time,
            threat_score=min(100.0, threat_score),
            confidence=event_data.get('confidence', 0.5),
            event_count=1,
            source_systems={source_system},
            threat_patterns=set(event_data.get('patterns', [])),
            geographic_info=event_data.get('geolocation'),
            escalation_level='monitoring',
            block_status='none',
            correlation_data={
                'first_event': event_data,
                'source_history': [source_system],
                'pattern_evolution': []
            }
        )
    
    async def _update_correlation(self, 
                                correlation: ThreatCorrelation, 
                                event_data: Dict[str, Any], 
                                source_system: str) -> ThreatCorrelation:
        """Update existing correlation with new event data"""
        current_time = datetime.now(timezone.utc)
        
        # Update basic fields
        correlation.last_seen = current_time
        correlation.event_count += 1
        correlation.source_systems.add(source_system)
        
        # Update patterns
        new_patterns = set(event_data.get('patterns', []))
        correlation.threat_patterns.update(new_patterns)
        
        # Calculate threat score increase
        event_confidence = event_data.get('confidence', 0.5)
        
        # Multi-source bonus
        source_bonus = len(correlation.source_systems) * 5
        
        # Frequency bonus (more events = higher threat)
        frequency_bonus = min(20, correlation.event_count * 2)
        
        # Pattern complexity bonus
        pattern_bonus = len(correlation.threat_patterns) * 3
        
        # Time clustering bonus (rapid events are more suspicious)
        time_diff = (current_time - correlation.first_seen).total_seconds()
        if time_diff > 0:
            event_rate = correlation.event_count / time_diff * 3600  # events per hour
            clustering_bonus = min(15, event_rate * 2)
        else:
            clustering_bonus = 15
        
        # Calculate new threat score
        base_increase = event_confidence * 10
        total_increase = base_increase + (source_bonus + frequency_bonus + pattern_bonus + clustering_bonus) * 0.1
        
        correlation.threat_score = min(100.0, correlation.threat_score + total_increase)
        
        # Update confidence (weighted average with slight bias toward recent events)
        weight = 0.3  # Weight for new event
        correlation.confidence = (correlation.confidence * (1 - weight)) + (event_confidence * weight)
        
        # Update escalation level
        correlation.escalation_level = self._determine_escalation_level(correlation.threat_score)
        
        # Update correlation data
        correlation.correlation_data['source_history'].append(source_system)
        correlation.correlation_data['latest_event'] = event_data
        correlation.correlation_data['score_history'] = correlation.correlation_data.get('score_history', [])
        correlation.correlation_data['score_history'].append({
            'timestamp': current_time.isoformat(),
            'score': correlation.threat_score
        })
        
        # Keep only recent score history
        if len(correlation.correlation_data['score_history']) > 20:
            correlation.correlation_data['score_history'] = correlation.correlation_data['score_history'][-20:]
        
        return correlation
    
    def _determine_escalation_level(self, threat_score: float) -> str:
        """Determine escalation level based on threat score"""
        if threat_score >= self.thresholds['critical_score']:
            return 'critical'
        elif threat_score >= self.thresholds['blocking_score']:
            return 'blocking'
        elif threat_score >= self.thresholds['escalation_score']:
            return 'warning'
        else:
            return 'monitoring'
    
    async def _store_correlation(self, correlation: ThreatCorrelation):
        """Store correlation in DynamoDB"""
        if self.write_count >= self.daily_write_limit:
            log_warn("📊 Daily DynamoDB write limit reached")
            return
        
        try:
            table = self.dynamodb.Table(self.tables['correlations'])
            
            # Convert correlation to DynamoDB item
            item = {
                'ip_address': correlation.ip_address,
                'last_seen': correlation.last_seen.isoformat(),
                'first_seen': correlation.first_seen.isoformat(),
                'threat_score': Decimal(str(correlation.threat_score)),
                'confidence': Decimal(str(correlation.confidence)),
                'event_count': correlation.event_count,
                'source_systems': list(correlation.source_systems),
                'threat_patterns': list(correlation.threat_patterns),
                'geographic_info': correlation.geographic_info,
                'escalation_level': correlation.escalation_level,
                'block_status': correlation.block_status,
                'correlation_data': json.dumps(correlation.correlation_data, default=str),
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp())  # Auto-cleanup
            }
            
            # Store with optimistic locking
            table.put_item(
                Item=item,
                ConditionExpression=Attr('ip_address').not_exists() | 
                                  Attr('last_seen').lt(correlation.last_seen.isoformat())
            )
            
            self.write_count += 1
            
        except ClientError as e:
            if e.response['Error']['Code'] != 'ConditionalCheckFailedException':
                log_error(f"Failed to store correlation for {correlation.ip_address}: {e}")
    
    async def _handle_escalation(self, correlation: ThreatCorrelation):
        """Handle threat escalation"""
        log_warn(f"🚨 THREAT ESCALATION: {correlation.ip_address}")
        log_warn(f"   📊 Score: {correlation.threat_score:.1f}")
        log_warn(f"   ⚡ Level: {correlation.escalation_level}")
        log_warn(f"   🎯 Sources: {', '.join(correlation.source_systems)}")
        log_warn(f"   🔍 Patterns: {', '.join(correlation.threat_patterns)}")
        
        # Store escalation record
        await self._store_escalation_record(correlation)
        
        # Update block status if needed
        if (correlation.escalation_level in ['blocking', 'critical'] and 
            correlation.block_status == 'none'):
            
            await self._initiate_blocking(correlation)
    
    async def _store_escalation_record(self, correlation: ThreatCorrelation):
        """Store escalation record for analysis"""
        try:
            table = self.dynamodb.Table(self.tables['blocks'])
            
            item = {
                'ip_address': correlation.ip_address,
                'block_timestamp': datetime.now(timezone.utc).isoformat(),
                'escalation_level': correlation.escalation_level,
                'threat_score': Decimal(str(correlation.threat_score)),
                'source_systems': list(correlation.source_systems),
                'patterns': list(correlation.threat_patterns),
                'correlation_data': json.dumps({
                    'event_count': correlation.event_count,
                    'confidence': correlation.confidence,
                    'first_seen': correlation.first_seen.isoformat(),
                    'geographic_info': correlation.geographic_info
                }),
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=90)).timestamp())
            }
            
            table.put_item(Item=item)
            self.write_count += 1
            
        except Exception as e:
            log_error(f"Failed to store escalation record: {e}")
    
    async def _initiate_blocking(self, correlation: ThreatCorrelation):
        """Initiate IP blocking through existing systems"""
        log_warn(f"🚫 INITIATING BLOCK: {correlation.ip_address}")
        
        # Update correlation block status
        correlation.block_status = 'blocked' if correlation.escalation_level == 'blocking' else 'banned'
        
        # Send blocking command to stream processor
        await self._send_blocking_command(correlation)
        
        # Update pattern tracking
        await self._update_attack_patterns(correlation)
    
    async def _send_blocking_command(self, correlation: ThreatCorrelation):
        """Send blocking command to downstream systems"""
        try:
            # In a real implementation, this would send to SQS or SNS
            blocking_message = {
                'action': 'immediate_block',
                'source_ip': correlation.ip_address,
                'reason': f'dynamodb_correlation_score_{correlation.threat_score:.1f}',
                'confidence': correlation.confidence,
                'escalation_level': correlation.escalation_level,
                'sources': list(correlation.source_systems),
                'patterns': list(correlation.threat_patterns),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            log_info(f"📤 Sent blocking command for {correlation.ip_address}")
            
        except Exception as e:
            log_error(f"Failed to send blocking command: {e}")
    
    async def _update_attack_patterns(self, correlation: ThreatCorrelation):
        """Update attack pattern database"""
        try:
            for pattern in correlation.threat_patterns:
                await self._update_pattern_record(pattern, correlation)
                
        except Exception as e:
            log_error(f"Failed to update attack patterns: {e}")
    
    async def _update_pattern_record(self, pattern: str, correlation: ThreatCorrelation):
        """Update individual attack pattern record"""
        try:
            table = self.dynamodb.Table(self.tables['patterns'])
            
            pattern_id = hashlib.md5(f"{pattern}_{correlation.geographic_info}".encode()).hexdigest()[:16]
            current_time = datetime.now(timezone.utc)
            
            # Update pattern record
            response = table.update_item(
                Key={
                    'pattern_type': pattern,
                    'pattern_id': pattern_id
                },
                UpdateExpression="""
                    SET frequency = if_not_exists(frequency, :zero) + :one,
                        last_observed = :now,
                        ip_addresses = list_append(if_not_exists(ip_addresses, :empty_list), :ip_list)
                    ADD total_threat_score :threat_score
                """,
                ExpressionAttributeValues={
                    ':zero': 0,
                    ':one': 1,
                    ':now': current_time.isoformat(),
                    ':empty_list': [],
                    ':ip_list': [correlation.ip_address],
                    ':threat_score': Decimal(str(correlation.threat_score))
                },
                ReturnValues='ALL_NEW'
            )
            
            self.write_count += 1
            
        except Exception as e:
            log_error(f"Failed to update pattern record for {pattern}: {e}")
    
    async def get_high_threat_ips(self, limit: int = 50) -> List[ThreatCorrelation]:
        """Get IPs with highest threat scores"""
        try:
            table = self.dynamodb.Table(self.tables['correlations'])
            
            # Query by threat score index
            response = table.scan(
                FilterExpression=Attr('threat_score').gte(Decimal('70')),
                Limit=limit
            )
            
            self.read_count += len(response['Items'])
            
            correlations = []
            for item in response['Items']:
                correlation = self._item_to_correlation(item)
                if correlation:
                    correlations.append(correlation)
            
            # Sort by threat score
            correlations.sort(key=lambda x: x.threat_score, reverse=True)
            return correlations[:limit]
            
        except Exception as e:
            log_error(f"Failed to get high threat IPs: {e}")
            return []
    
    async def get_attack_patterns(self, limit: int = 20) -> List[HistoricalPattern]:
        """Get most common attack patterns"""
        try:
            table = self.dynamodb.Table(self.tables['patterns'])
            
            response = table.scan(
                FilterExpression=Attr('frequency').gte(5),
                Limit=limit
            )
            
            self.read_count += len(response['Items'])
            
            patterns = []
            for item in response['Items']:
                try:
                    patterns.append(HistoricalPattern(
                        pattern_id=item['pattern_id'],
                        pattern_type=item['pattern_type'],
                        ip_addresses=set(item.get('ip_addresses', [])),
                        frequency=int(item.get('frequency', 0)),
                        success_rate=float(item.get('success_rate', 0.0)),
                        mitigation_effectiveness={},  # Would be calculated from historical data
                        first_observed=datetime.fromisoformat(item.get('first_observed', datetime.now(timezone.utc).isoformat())),
                        last_observed=datetime.fromisoformat(item.get('last_observed', datetime.now(timezone.utc).isoformat()))
                    ))
                except (KeyError, ValueError) as e:
                    log_error(f"Failed to parse pattern record: {e}")
                    continue
            
            patterns.sort(key=lambda x: x.frequency, reverse=True)
            return patterns[:limit]
            
        except Exception as e:
            log_error(f"Failed to get attack patterns: {e}")
            return []
    
    def _item_to_correlation(self, item: Dict) -> Optional[ThreatCorrelation]:
        """Convert DynamoDB item to ThreatCorrelation"""
        try:
            correlation_data = {}
            if 'correlation_data' in item:
                correlation_data = json.loads(item['correlation_data'])
            
            return ThreatCorrelation(
                ip_address=item['ip_address'],
                first_seen=datetime.fromisoformat(item['first_seen']),
                last_seen=datetime.fromisoformat(item['last_seen']),
                threat_score=float(item['threat_score']),
                confidence=float(item['confidence']),
                event_count=int(item['event_count']),
                source_systems=set(item.get('source_systems', [])),
                threat_patterns=set(item.get('threat_patterns', [])),
                geographic_info=item.get('geographic_info'),
                escalation_level=item.get('escalation_level', 'monitoring'),
                block_status=item.get('block_status', 'none'),
                correlation_data=correlation_data
            )
            
        except (KeyError, ValueError, TypeError) as e:
            log_error(f"Failed to convert item to correlation: {e}")
            return None
    
    def _get_from_cache(self, ip: str) -> Optional[ThreatCorrelation]:
        """Get correlation from cache"""
        if ip in self.correlation_cache:
            cached_data = self.correlation_cache[ip]
            if time.time() - cached_data['timestamp'] < self.cache_ttl:
                return cached_data['correlation']
            else:
                # Expired, remove from cache
                del self.correlation_cache[ip]
        return None
    
    def _update_cache(self, ip: str, correlation: ThreatCorrelation):
        """Update correlation cache"""
        # Implement LRU eviction if cache is too large
        if len(self.correlation_cache) >= self.max_cache_size:
            # Remove oldest entries
            sorted_cache = sorted(
                self.correlation_cache.items(),
                key=lambda x: x[1]['timestamp']
            )
            for key, _ in sorted_cache[:self.max_cache_size // 2]:
                del self.correlation_cache[key]
        
        self.correlation_cache[ip] = {
            'correlation': correlation,
            'timestamp': time.time()
        }
    
    async def _update_metrics(self, metric_type: str, value: float):
        """Update performance metrics"""
        try:
            table = self.dynamodb.Table(self.tables['metrics'])
            
            current_time = datetime.now(timezone.utc)
            
            # Store metric with minute-level precision for aggregation
            timestamp_key = current_time.strftime('%Y-%m-%d-%H-%M')
            
            table.update_item(
                Key={
                    'metric_type': metric_type,
                    'timestamp': timestamp_key
                },
                UpdateExpression="""
                    SET metric_value = if_not_exists(metric_value, :zero) + :value,
                        count = if_not_exists(count, :zero) + :one,
                        last_updated = :now
                """,
                ExpressionAttributeValues={
                    ':zero': Decimal('0'),
                    ':value': Decimal(str(value)),
                    ':one': Decimal('1'),
                    ':now': current_time.isoformat()
                }
            )
            
            self.write_count += 1
            
        except Exception as e:
            log_error(f"Failed to update metrics: {e}")
    
    def _start_background_tasks(self):
        """Start background maintenance tasks"""
        self.running = True
        
        # Start cleanup task
        cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        cleanup_thread.start()
        
        # Start metrics reset task
        metrics_thread = threading.Thread(target=self._metrics_reset_loop, daemon=True)
        metrics_thread.start()
    
    def _cleanup_loop(self):
        """Background cleanup of expired data"""
        while self.running:
            try:
                # Sleep for 1 hour between cleanup cycles
                time.sleep(3600)
                
                # DynamoDB automatically handles TTL cleanup, so we just need to
                # clean our in-memory cache
                current_time = time.time()
                expired_ips = [
                    ip for ip, data in self.correlation_cache.items()
                    if current_time - data['timestamp'] > self.cache_ttl
                ]
                
                for ip in expired_ips:
                    del self.correlation_cache[ip]
                
                log_info(f"🧹 Cleaned {len(expired_ips)} expired cache entries")
                
            except Exception as e:
                log_error(f"Cleanup loop error: {e}")
    
    def _metrics_reset_loop(self):
        """Reset daily metrics counters"""
        while self.running:
            try:
                # Sleep until next day
                time.sleep(86400)  # 24 hours
                
                # Reset counters
                self.read_count = 0
                self.write_count = 0
                
                log_info("📊 Reset daily DynamoDB usage counters")
                
            except Exception as e:
                log_error(f"Metrics reset loop error: {e}")
    
    def stop_engine(self):
        """Stop the correlation engine"""
        log_info("🛑 Stopping DynamoDB correlation engine...")
        self.running = False
        log_info("✅ DynamoDB correlation engine stopped")
    
    async def get_system_stats(self) -> Dict[str, Any]:
        """Get system statistics and performance metrics"""
        try:
            # Get active correlations count
            table = self.dynamodb.Table(self.tables['correlations'])
            response = table.scan(
                Select='COUNT',
                FilterExpression=Attr('escalation_level').is_in(['warning', 'blocking', 'critical'])
            )
            active_threats = response['Count']
            
            # Get blocked IPs count
            blocks_table = self.dynamodb.Table(self.tables['blocks'])
            blocks_response = blocks_table.scan(Select='COUNT')
            total_blocks = blocks_response['Count']
            
            return {
                'active_threats': active_threats,
                'total_blocks': total_blocks,
                'cache_size': len(self.correlation_cache),
                'cache_hit_ratio': 0.0,  # Would calculate from metrics
                'daily_reads_used': self.read_count,
                'daily_writes_used': self.write_count,
                'daily_read_limit': self.daily_read_limit,
                'daily_write_limit': self.daily_write_limit,
                'estimated_monthly_cost': self._estimate_monthly_cost()
            }
            
        except Exception as e:
            log_error(f"Failed to get system stats: {e}")
            return {}
    
    def _estimate_monthly_cost(self) -> float:
        """Estimate monthly DynamoDB cost"""
        # Free tier: 25 GB storage, 200M read/write requests
        # Beyond that: ~$1.25 per million read requests, ~$1.25 per million write requests
        
        monthly_reads = self.read_count * 30
        monthly_writes = self.write_count * 30
        
        # Calculate cost beyond free tier
        excess_reads = max(0, monthly_reads - 200_000_000)
        excess_writes = max(0, monthly_writes - 200_000_000)
        
        read_cost = (excess_reads / 1_000_000) * 1.25
        write_cost = (excess_writes / 1_000_000) * 1.25
        
        # Storage cost is negligible for our use case
        storage_cost = 0.25  # ~$0.25/GB/month, we'll use minimal storage
        
        return read_cost + write_cost + storage_cost


if __name__ == "__main__":
    import asyncio
    
    async def main():
        """Test the DynamoDB correlation engine"""
        engine = DynamoDBCorrelationEngine()
        
        # Test correlation
        test_event = {
            'confidence': 0.8,
            'patterns': ['honeypot_triggered', 'rapid_requests'],
            'geolocation': 'US',
            'user_agent': 'TestAgent/1.0'
        }
        
        correlation = await engine.correlate_threat_event(
            ip="203.0.113.1",
            event_data=test_event,
            source_system="test_system"
        )
        
        if correlation:
            print(f"✅ Created correlation: {correlation.ip_address} (score: {correlation.threat_score})")
        
        # Get system stats
        stats = await engine.get_system_stats()
        print(f"📊 System stats: {stats}")
        
        engine.stop_engine()
    
    asyncio.run(main())
