#!/usr/bin/env python3
"""
Optimized VPC Flow Logs DDoS Detector
Ultra-fast 1-second polling with minimal data queries and parallel processing

Target: 1-2 second detection latency, $2/month cost
Features: Real-time anomaly detection, parallel processing, cost optimization
"""

import asyncio
import json
import time
import threading
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque
from typing import Dict, List, Optional, Any, Set, Tuple
from dataclasses import dataclass, asdict
import ipaddress
import statistics
import boto3
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import io

from .utils import log_info, log_warn, log_error, SharedState, BlockRecord
from .aws_nacl import NetworkAclManager


@dataclass
class FlowRecord:
    """VPC Flow Log record"""
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: int
    packets: int
    bytes: int
    start_time: int
    end_time: int
    action: str  # ACCEPT or REJECT
    flow_log_status: str  # OK, NODATA, SKIPDATA


@dataclass 
class ThreatMetrics:
    """Threat detection metrics"""
    packets_per_second: float
    bytes_per_second: float
    unique_dest_ports: int
    connection_count: int
    reject_ratio: float
    suspicious_patterns: List[str]
    confidence_score: float
    first_seen: datetime
    last_seen: datetime


class FlowLogAnalyzer:
    """
    Analyzes VPC Flow Logs for DDoS patterns
    Optimized for ultra-fast processing with minimal AWS costs
    """
    
    def __init__(self, 
                 s3_bucket: str, 
                 s3_prefix: str = 'vpc-flow-logs/',
                 max_workers: int = 10):
        """Initialize flow log analyzer"""
        self.s3_bucket = s3_bucket
        self.s3_prefix = s3_prefix
        self.max_workers = max_workers
        
        # AWS clients
        self.s3_client = boto3.client('s3')
        self.logs_client = boto3.client('logs')
        
        # Processing state
        self.processed_files = set()
        self.ip_metrics = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'connections': 0,
            'dest_ports': set(), 'rejects': 0, 'accepts': 0,
            'first_seen': None, 'last_seen': None,
            'suspicious_patterns': []
        })
        
        # Performance optimization
        self.batch_size = 1000  # Process records in batches
        self.analysis_window = 300  # 5-minute sliding window
        self.cleanup_interval = 600  # Clean old data every 10 minutes
        
        # DDoS detection thresholds
        self.thresholds = {
            'packets_per_second': 100,     # Conservative threshold
            'bytes_per_second': 100_000,   # 100KB/s
            'connections_per_minute': 50,
            'unique_ports_threshold': 20,
            'reject_ratio_threshold': 0.3,
            'confidence_threshold': 0.7
        }
        
        # Cost optimization - limit file scanning
        self.max_files_per_scan = 10
        self.scan_lookback_minutes = 5  # Only scan recent files
        
        # Threading
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.running = False
        self.lock = threading.RLock()
    
    def start_monitoring(self, shared_state: SharedState, nacl_manager: NetworkAclManager):
        """Start continuous VPC Flow Log monitoring"""
        log_info("🔍 Starting VPC Flow Log monitoring...")
        self.running = True
        
        # Start monitoring thread
        monitoring_thread = threading.Thread(
            target=self._monitoring_loop,
            args=(shared_state, nacl_manager),
            daemon=True
        )
        monitoring_thread.start()
        
        # Start cleanup thread
        cleanup_thread = threading.Thread(
            target=self._cleanup_loop,
            daemon=True
        )
        cleanup_thread.start()
        
        log_info(f"✅ VPC Flow Log monitoring started (1-second polling)")
        return monitoring_thread
    
    def _monitoring_loop(self, shared_state: SharedState, nacl_manager: NetworkAclManager):
        """Main monitoring loop with 1-second polling"""
        consecutive_errors = 0
        max_errors = 5
        
        while self.running:
            try:
                start_time = time.time()
                
                # Get latest flow log files (cost-optimized)
                new_files = self._get_new_flow_log_files()
                
                if new_files:
                    log_info(f"📊 Processing {len(new_files)} new flow log files")
                    
                    # Process files in parallel for speed
                    threats = self._process_flow_log_files_parallel(new_files)
                    
                    # Analyze for DDoS threats
                    for ip, metrics in threats.items():
                        if self._is_ddos_threat(metrics):
                            self._handle_threat_detected(ip, metrics, shared_state, nacl_manager)
                
                # Reset error counter on success
                consecutive_errors = 0
                
                # Calculate processing time and adjust sleep
                processing_time = time.time() - start_time
                sleep_time = max(0.1, 1.0 - processing_time)  # Target 1-second polling
                
                if processing_time > 0.5:
                    log_warn(f"⚠️ VPC Flow processing took {processing_time:.2f}s (target: <0.5s)")
                
                time.sleep(sleep_time)
                
            except Exception as e:
                consecutive_errors += 1
                log_error(f"VPC Flow monitoring error: {e}")
                
                if consecutive_errors >= max_errors:
                    log_error(f"❌ Too many consecutive errors ({max_errors}), stopping monitoring")
                    break
                
                # Exponential backoff on errors
                time.sleep(min(30, 2 ** consecutive_errors))
    
    def _get_new_flow_log_files(self) -> List[str]:
        """Get new flow log files from S3 (cost-optimized)"""
        try:
            # Only scan recent files to minimize S3 API costs
            cutoff_time = datetime.now(timezone.utc) - timedelta(minutes=self.scan_lookback_minutes)
            
            paginator = self.s3_client.get_paginator('list_objects_v2')
            page_iterator = paginator.paginate(
                Bucket=self.s3_bucket,
                Prefix=self.s3_prefix,
                MaxKeys=self.max_files_per_scan  # Limit to reduce costs
            )
            
            new_files = []
            for page in page_iterator:
                for obj in page.get('Contents', []):
                    key = obj['Key']
                    last_modified = obj['LastModified']
                    
                    # Only process recent files we haven't seen
                    if (last_modified >= cutoff_time and 
                        key not in self.processed_files and
                        key.endswith('.gz')):
                        new_files.append(key)
                        self.processed_files.add(key)
                
                # Stop after first page for cost optimization
                break
            
            return new_files
            
        except Exception as e:
            log_error(f"Failed to list S3 objects: {e}")
            return []
    
    def _process_flow_log_files_parallel(self, file_keys: List[str]) -> Dict[str, ThreatMetrics]:
        """Process multiple flow log files in parallel"""
        all_threats = {}
        
        # Submit all files for parallel processing
        future_to_file = {
            self.executor.submit(self._process_single_flow_log_file, file_key): file_key 
            for file_key in file_keys
        }
        
        # Collect results as they complete
        for future in as_completed(future_to_file, timeout=30):
            file_key = future_to_file[future]
            try:
                file_threats = future.result()
                
                # Merge threats from this file
                for ip, metrics in file_threats.items():
                    if ip in all_threats:
                        all_threats[ip] = self._merge_threat_metrics(all_threats[ip], metrics)
                    else:
                        all_threats[ip] = metrics
                        
            except Exception as e:
                log_error(f"Failed to process {file_key}: {e}")
        
        return all_threats
    
    def _process_single_flow_log_file(self, file_key: str) -> Dict[str, ThreatMetrics]:
        """Process a single VPC Flow Log file"""
        try:
            # Download and decompress file
            response = self.s3_client.get_object(Bucket=self.s3_bucket, Key=file_key)
            compressed_data = response['Body'].read()
            
            # Decompress gzipped flow logs
            with gzip.GzipFile(fileobj=io.BytesIO(compressed_data)) as f:
                log_data = f.read().decode('utf-8')
            
            # Parse flow log records
            flow_records = self._parse_flow_log_data(log_data)
            
            # Analyze for threats
            return self._analyze_flow_records(flow_records)
            
        except Exception as e:
            log_error(f"Failed to process flow log file {file_key}: {e}")
            return {}
    
    def _parse_flow_log_data(self, log_data: str) -> List[FlowRecord]:
        """Parse VPC Flow Log data into structured records"""
        records = []
        lines = log_data.strip().split('\n')
        
        for line in lines:
            if line.startswith('#') or not line.strip():
                continue  # Skip comments and empty lines
            
            try:
                fields = line.split()
                if len(fields) >= 14:  # Standard VPC Flow Log format
                    record = FlowRecord(
                        source_ip=fields[3],
                        dest_ip=fields[4],
                        source_port=int(fields[5]) if fields[5] != '-' else 0,
                        dest_port=int(fields[6]) if fields[6] != '-' else 0,
                        protocol=int(fields[7]) if fields[7] != '-' else 0,
                        packets=int(fields[9]) if fields[9] != '-' else 0,
                        bytes=int(fields[10]) if fields[10] != '-' else 0,
                        start_time=int(fields[1]),
                        end_time=int(fields[2]),
                        action=fields[12],
                        flow_log_status=fields[13]
                    )
                    records.append(record)
            except (ValueError, IndexError) as e:
                # Skip malformed records
                continue
        
        return records
    
    def _analyze_flow_records(self, records: List[FlowRecord]) -> Dict[str, ThreatMetrics]:
        """Analyze flow records for DDoS patterns"""
        ip_stats = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'connections': 0,
            'dest_ports': set(), 'rejects': 0, 'accepts': 0,
            'start_times': [], 'end_times': [],
            'suspicious_patterns': []
        })
        
        current_time = datetime.now(timezone.utc)
        
        # Aggregate statistics per source IP
        for record in records:
            src_ip = record.source_ip
            stats = ip_stats[src_ip]
            
            stats['packets'] += record.packets
            stats['bytes'] += record.bytes
            stats['connections'] += 1
            stats['dest_ports'].add(record.dest_port)
            stats['start_times'].append(record.start_time)
            stats['end_times'].append(record.end_time)
            
            if record.action == 'REJECT':
                stats['rejects'] += 1
            else:
                stats['accepts'] += 1
            
            # Check for suspicious patterns
            if record.dest_port in [22, 23, 3389, 1433, 3306]:  # Common attack ports
                stats['suspicious_patterns'].append(f'targeting_port_{record.dest_port}')
            
            if record.packets > 100:  # Large packet bursts
                stats['suspicious_patterns'].append('large_packet_burst')
        
        # Convert to ThreatMetrics
        threats = {}
        for ip, stats in ip_stats.items():
            if stats['connections'] == 0:
                continue
            
            # Calculate time-based metrics
            if stats['start_times'] and stats['end_times']:
                time_window = max(stats['end_times']) - min(stats['start_times'])
                time_window = max(1, time_window)  # Avoid division by zero
                
                packets_per_second = stats['packets'] / time_window
                bytes_per_second = stats['bytes'] / time_window
            else:
                packets_per_second = 0
                bytes_per_second = 0
            
            # Calculate reject ratio
            total_flows = stats['rejects'] + stats['accepts']
            reject_ratio = stats['rejects'] / total_flows if total_flows > 0 else 0
            
            # Calculate confidence score
            confidence = self._calculate_confidence_score(
                packets_per_second, bytes_per_second, 
                len(stats['dest_ports']), stats['connections'],
                reject_ratio, stats['suspicious_patterns']
            )
            
            threats[ip] = ThreatMetrics(
                packets_per_second=packets_per_second,
                bytes_per_second=bytes_per_second,
                unique_dest_ports=len(stats['dest_ports']),
                connection_count=stats['connections'],
                reject_ratio=reject_ratio,
                suspicious_patterns=list(set(stats['suspicious_patterns'])),
                confidence_score=confidence,
                first_seen=datetime.fromtimestamp(min(stats['start_times']), timezone.utc),
                last_seen=datetime.fromtimestamp(max(stats['end_times']), timezone.utc)
            )
        
        return threats
    
    def _calculate_confidence_score(self, 
                                  pps: float, bps: float, ports: int, 
                                  connections: int, reject_ratio: float, 
                                  patterns: List[str]) -> float:
        """Calculate threat confidence score (0.0 to 1.0)"""
        score = 0.0
        
        # High packet rate
        if pps > self.thresholds['packets_per_second']:
            score += 0.3 * min(1.0, pps / (self.thresholds['packets_per_second'] * 2))
        
        # High byte rate  
        if bps > self.thresholds['bytes_per_second']:
            score += 0.2 * min(1.0, bps / (self.thresholds['bytes_per_second'] * 2))
        
        # Port scanning behavior
        if ports > self.thresholds['unique_ports_threshold']:
            score += 0.2 * min(1.0, ports / (self.thresholds['unique_ports_threshold'] * 2))
        
        # High connection count
        if connections > self.thresholds['connections_per_minute']:
            score += 0.1 * min(1.0, connections / (self.thresholds['connections_per_minute'] * 2))
        
        # High reject ratio (blocked attempts)
        if reject_ratio > self.thresholds['reject_ratio_threshold']:
            score += 0.1 * reject_ratio
        
        # Suspicious patterns bonus
        if patterns:
            score += 0.1 * min(1.0, len(patterns) / 5.0)
        
        return min(1.0, score)
    
    def _is_ddos_threat(self, metrics: ThreatMetrics) -> bool:
        """Determine if metrics indicate a DDoS threat"""
        return (
            metrics.confidence_score >= self.thresholds['confidence_threshold'] and
            (metrics.packets_per_second >= self.thresholds['packets_per_second'] or
             metrics.bytes_per_second >= self.thresholds['bytes_per_second'] or
             metrics.unique_dest_ports >= self.thresholds['unique_ports_threshold'])
        )
    
    def _merge_threat_metrics(self, metrics1: ThreatMetrics, metrics2: ThreatMetrics) -> ThreatMetrics:
        """Merge two threat metrics objects"""
        return ThreatMetrics(
            packets_per_second=max(metrics1.packets_per_second, metrics2.packets_per_second),
            bytes_per_second=max(metrics1.bytes_per_second, metrics2.bytes_per_second),
            unique_dest_ports=max(metrics1.unique_dest_ports, metrics2.unique_dest_ports),
            connection_count=metrics1.connection_count + metrics2.connection_count,
            reject_ratio=max(metrics1.reject_ratio, metrics2.reject_ratio),
            suspicious_patterns=list(set(metrics1.suspicious_patterns + metrics2.suspicious_patterns)),
            confidence_score=max(metrics1.confidence_score, metrics2.confidence_score),
            first_seen=min(metrics1.first_seen, metrics2.first_seen),
            last_seen=max(metrics1.last_seen, metrics2.last_seen)
        )
    
    def _handle_threat_detected(self, 
                              ip: str, 
                              metrics: ThreatMetrics,
                              shared_state: SharedState, 
                              nacl_manager: NetworkAclManager):
        """Handle detected DDoS threat"""
        log_warn(f"🚨 DDoS THREAT DETECTED: {ip}")
        log_warn(f"   📊 Packets/sec: {metrics.packets_per_second:.1f}")
        log_warn(f"   📊 Bytes/sec: {metrics.bytes_per_second:.0f}")
        log_warn(f"   🎯 Unique ports: {metrics.unique_dest_ports}")
        log_warn(f"   🔒 Reject ratio: {metrics.reject_ratio:.2f}")
        log_warn(f"   🎯 Confidence: {metrics.confidence_score:.2f}")
        
        # Create block record
        block_record = BlockRecord(
            source_ip=ip,
            first_blocked_at=datetime.now(timezone.utc),
            last_seen_at=metrics.last_seen,
            packet_rate_per_min=int(metrics.packets_per_second * 60),
            bytes_per_min=int(metrics.bytes_per_second * 60),
            reason=f"vpc_flow_ddos_confidence_{metrics.confidence_score:.2f}",
            confidence=metrics.confidence_score,
            source='vpc_flow_logs'
        )
        
        # Add to shared state
        shared_state.add_block(block_record)
        
        # Apply immediate blocking
        try:
            from .config import MONITORED_PORTS
            nacl_manager.add_deny(ip, MONITORED_PORTS)
            log_info(f"✅ Applied NACL block for {ip}")
        except Exception as e:
            log_error(f"Failed to apply NACL block for {ip}: {e}")
    
    def _cleanup_loop(self):
        """Clean up old processed files and metrics"""
        while self.running:
            try:
                time.sleep(self.cleanup_interval)
                
                with self.lock:
                    # Clean up old processed files (keep only recent ones)
                    if len(self.processed_files) > 1000:
                        # Keep only the most recent 500 files
                        self.processed_files = set(list(self.processed_files)[-500:])
                    
                    # Clean up old IP metrics
                    current_time = time.time()
                    cutoff_time = current_time - self.analysis_window
                    
                    ips_to_remove = []
                    for ip, metrics in self.ip_metrics.items():
                        if metrics.get('last_seen', 0) < cutoff_time:
                            ips_to_remove.append(ip)
                    
                    for ip in ips_to_remove:
                        del self.ip_metrics[ip]
                
                log_info(f"🧹 Cleaned up VPC Flow data. Active IPs: {len(self.ip_metrics)}")
                
            except Exception as e:
                log_error(f"VPC Flow cleanup error: {e}")
    
    def stop_monitoring(self):
        """Stop VPC Flow Log monitoring"""
        log_info("🛑 Stopping VPC Flow Log monitoring...")
        self.running = False
        self.executor.shutdown(wait=True)
        log_info("✅ VPC Flow Log monitoring stopped")
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get current monitoring metrics"""
        with self.lock:
            return {
                'processed_files': len(self.processed_files),
                'active_ips': len(self.ip_metrics),
                'thresholds': self.thresholds,
                'analysis_window_seconds': self.analysis_window,
                'max_workers': self.max_workers,
                'batch_size': self.batch_size
            }


class VPCFlowLogsSetup:
    """Helper class to set up VPC Flow Logs collection"""
    
    def __init__(self, vpc_id: str, s3_bucket: str):
        self.vpc_id = vpc_id
        self.s3_bucket = s3_bucket
        self.ec2_client = boto3.client('ec2')
        self.s3_client = boto3.client('s3')
        self.iam = boto3.client('iam')
    
    def setup_flow_logs(self) -> str:
        """Set up VPC Flow Logs to S3"""
        log_info(f"🔧 Setting up VPC Flow Logs for {self.vpc_id}")
        
        # Create IAM role for Flow Logs
        role_arn = self._create_flow_logs_role()
        
        # Create S3 bucket if it doesn't exist
        self._ensure_s3_bucket_exists()
        
        # Create VPC Flow Logs
        response = self.ec2_client.create_flow_logs(
            ResourceIds=[self.vpc_id],
            ResourceType='VPC',
            TrafficType='ALL',
            LogDestinationType='s3',
            LogDestination=f'arn:aws:s3:::{self.s3_bucket}/vpc-flow-logs/',
            LogFormat='${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${packets} ${bytes} ${windowstart} ${windowend} ${action}',
            MaxAggregationInterval=60  # 1-minute aggregation for faster detection
        )
        
        flow_log_id = response['FlowLogIds'][0]
        log_info(f"✅ Created VPC Flow Log: {flow_log_id}")
        return flow_log_id
    
    def _create_flow_logs_role(self) -> str:
        """Create IAM role for VPC Flow Logs"""
        role_name = 'VPCFlowLogsRole'
        
        trust_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
                    "Action": "sts:AssumeRole"
                }
            ]
        }
        
        try:
            response = self.iam.get_role(RoleName=role_name)
            return response['Role']['Arn']
        except self.iam.exceptions.NoSuchEntityException:
            response = self.iam.create_role(
                RoleName=role_name,
                AssumeRolePolicyDocument=json.dumps(trust_policy)
            )
            
            # Create policy for S3 access
            policy_document = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "s3:PutObject",
                            "s3:GetBucketAcl",
                            "s3:ListBucket"
                        ],
                        "Resource": [
                            f"arn:aws:s3:::{self.s3_bucket}",
                            f"arn:aws:s3:::{self.s3_bucket}/*"
                        ]
                    }
                ]
            }
            
            self.iam.put_role_policy(
                RoleName=role_name,
                PolicyName='VPCFlowLogsPolicy',
                PolicyDocument=json.dumps(policy_document)
            )
            
            return response['Role']['Arn']
    
    def _ensure_s3_bucket_exists(self):
        """Ensure S3 bucket exists for flow logs"""
        try:
            self.s3_client.head_bucket(Bucket=self.s3_bucket)
        except:
            self.s3_client.create_bucket(Bucket=self.s3_bucket)
            log_info(f"✅ Created S3 bucket: {self.s3_bucket}")


def main():
    """Example usage of VPC Flow Logs detector"""
    import argparse
    
    parser = argparse.ArgumentParser(description='VPC Flow Logs DDoS Detector')
    parser.add_argument('--bucket', required=True, help='S3 bucket for flow logs')
    parser.add_argument('--vpc-id', help='VPC ID to monitor')
    parser.add_argument('--setup', action='store_true', help='Set up VPC Flow Logs')
    parser.add_argument('--monitor', action='store_true', help='Start monitoring')
    
    args = parser.parse_args()
    
    if args.setup and args.vpc_id:
        # Set up VPC Flow Logs
        setup = VPCFlowLogsSetup(args.vpc_id, args.bucket)
        setup.setup_flow_logs()
    
    if args.monitor:
        # Start monitoring
        from .utils import SharedState
        from .aws_nacl import NetworkAclManager
        
        shared_state = SharedState()
        nacl_manager = NetworkAclManager()
        
        analyzer = FlowLogAnalyzer(args.bucket)
        
        try:
            analyzer.start_monitoring(shared_state, nacl_manager)
            
            # Keep running
            while True:
                time.sleep(60)
                metrics = analyzer.get_metrics()
                log_info(f"📊 VPC Flow Metrics: {metrics}")
                
        except KeyboardInterrupt:
            log_info("🛑 Stopping VPC Flow Log monitoring...")
            analyzer.stop_monitoring()


if __name__ == "__main__":
    main()
