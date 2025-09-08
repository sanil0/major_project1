from __future__ import annotations

import asyncio
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Callable, Any
import concurrent.futures

from .config import TARGET_PRIVATE_IP, MONITORED_PORTS, DETECTION_THRESHOLDS, ENABLE_MIRROR_INGEST
from .utils import log_info, log_warn, log_error, BlockRecord, SharedState
from .realtime_detector import RealTimeDetector, FallbackDetector
from .streaming_analytics import StreamingAnalytics
from .flowlogs_detector import FlowLogsDetector
from .aws_nacl import NetworkAclManager


@dataclass
class ThreatAlert:
    """Unified threat alert from any detection method"""
    src_ip: str
    threat_type: str
    severity: str  # 'low', 'medium', 'high', 'critical'
    reason: str
    confidence: float  # 0.0 - 1.0
    source: str  # 'realtime', 'streaming', 'flowlogs', 'mirror'
    metadata: Dict[str, Any]
    timestamp: float
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


class ThreatCorrelator:
    """
    Correlates threats from multiple sources to reduce false positives
    and prioritize responses based on consensus
    """
    
    def __init__(self, correlation_window_seconds: int = 30):
        self.window_seconds = correlation_window_seconds
        self._alerts: List[ThreatAlert] = []
        self._confirmed_threats: Dict[str, ThreatAlert] = {}  # IP -> best alert
        self._lock = threading.RLock()
        
        # Confidence thresholds for different actions
        self.block_threshold = 0.7
        self.warning_threshold = 0.4
    
    def add_alert(self, alert: ThreatAlert) -> Optional[ThreatAlert]:
        """Add an alert and return confirmed threat if correlation threshold met"""
        with self._lock:
            self._cleanup_old_alerts()
            self._alerts.append(alert)
            
            return self._correlate_alerts_for_ip(alert.src_ip)
    
    def _cleanup_old_alerts(self) -> None:
        """Remove alerts outside correlation window"""
        current_time = time.time()
        self._alerts = [
            alert for alert in self._alerts 
            if current_time - alert.timestamp <= self.window_seconds
        ]
    
    def _correlate_alerts_for_ip(self, src_ip: str) -> Optional[ThreatAlert]:
        """Correlate alerts for a specific IP and return best confirmed threat"""
        current_time = time.time()
        
        # Get recent alerts for this IP
        ip_alerts = [
            alert for alert in self._alerts 
            if alert.src_ip == src_ip and 
            current_time - alert.timestamp <= self.window_seconds
        ]
        
        if not ip_alerts:
            return None
        
        # Calculate correlation score
        sources = set(alert.source for alert in ip_alerts)
        threat_types = set(alert.threat_type for alert in ip_alerts)
        
        # Base confidence on number of independent sources
        source_confidence = min(0.9, len(sources) * 0.3)
        
        # Boost confidence if multiple threat types detected
        type_confidence = min(0.8, len(threat_types) * 0.25)
        
        # Take the highest individual confidence
        max_confidence = max(alert.confidence for alert in ip_alerts)
        
        # Combined confidence
        final_confidence = min(1.0, source_confidence + type_confidence + max_confidence * 0.5)
        
        # Determine severity
        severities = [alert.severity for alert in ip_alerts]
        if 'critical' in severities:
            severity = 'critical'
        elif 'high' in severities:
            severity = 'high'
        elif 'medium' in severities:
            severity = 'medium'
        else:
            severity = 'low'
        
        # Create or update confirmed threat
        if (final_confidence >= self.warning_threshold and 
            (src_ip not in self._confirmed_threats or 
             final_confidence > self._confirmed_threats[src_ip].confidence)):
            
            # Find the most descriptive alert
            best_alert = max(ip_alerts, key=lambda a: (a.confidence, len(a.reason)))
            
            confirmed_threat = ThreatAlert(
                src_ip=src_ip,
                threat_type=f"correlated_{best_alert.threat_type}",
                severity=severity,
                reason=f"Multi-source detection: {', '.join(sources)} - {best_alert.reason}",
                confidence=final_confidence,
                source='correlation',
                metadata={
                    'source_alerts': len(ip_alerts),
                    'independent_sources': list(sources),
                    'threat_types': list(threat_types),
                    'original_alerts': [
                        {'source': a.source, 'type': a.threat_type, 'confidence': a.confidence}
                        for a in ip_alerts
                    ]
                },
                timestamp=current_time
            )
            
            self._confirmed_threats[src_ip] = confirmed_threat
            return confirmed_threat
        
        return None
    
    def get_confirmed_threats(self) -> List[ThreatAlert]:
        """Get all confirmed threats above block threshold"""
        with self._lock:
            return [
                threat for threat in self._confirmed_threats.values()
                if threat.confidence >= self.block_threshold
            ]
    
    def remove_threat(self, src_ip: str) -> None:
        """Remove confirmed threat for IP (when unblocked)"""
        with self._lock:
            self._confirmed_threats.pop(src_ip, None)


class HybridDetector:
    """
    Hybrid DDoS detection system combining multiple detection methods:
    1. Real-time packet capture (immediate, requires root)
    2. Streaming analytics (sub-second processing)
    3. VPC Flow Logs (delayed but comprehensive)
    4. System-based fallback (when packet capture unavailable)
    5. Traffic mirroring (if configured)
    """
    
    def __init__(self, state: SharedState, nacl_manager: NetworkAclManager):
        self.state = state
        self.nacl_manager = nacl_manager
        self.running = False
        
        # Detection components
        self.realtime_detector: Optional[RealTimeDetector] = None
        self.fallback_detector: Optional[FallbackDetector] = None
        self.streaming_analytics = StreamingAnalytics()
        self.flowlogs_detector: Optional[FlowLogsDetector] = None
        self.correlator = ThreatCorrelator()
        
        # Threading
        self._threads: List[threading.Thread] = []
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        
        # Statistics
        self._stats = {
            'threats_detected': 0,
            'blocks_applied': 0,
            'false_positives': 0,
            'detection_latency_ms': [],
        }
        self._stats_lock = threading.RLock()
        
        log_info("Hybrid detector initialized")
    
    def start(self) -> None:
        """Start all detection components"""
        if self.running:
            log_warn("Hybrid detector already running")
            return
        
        self.running = True
        log_info("Starting hybrid DDoS detection system...")
        
        # Start streaming analytics first (core component)
        self._start_streaming_analytics()
        
        # Start real-time detection (try packet capture first, fallback if needed)
        self._start_realtime_detection()
        
        # Start VPC Flow Logs detection (background)
        self._start_flowlogs_detection()
        
        # Start correlation and response system
        self._start_response_system()
        
        log_info("Hybrid detection system started successfully")
    
    def _start_streaming_analytics(self) -> None:
        """Start the streaming analytics engine"""
        try:
            # Register alert callback
            self.streaming_analytics.add_alert_callback(self._on_streaming_alert)
            self.streaming_analytics.start_processing()
            
            # Start cleanup thread
            cleanup_thread = threading.Thread(
                target=self._streaming_cleanup_loop, daemon=True
            )
            cleanup_thread.start()
            self._threads.append(cleanup_thread)
            
        except Exception as e:
            log_error(f"Failed to start streaming analytics: {e}")
    
    def _start_realtime_detection(self) -> None:
        """Start real-time packet capture or fallback detection"""
        try:
            # Try to start real-time packet capture
            self.realtime_detector = RealTimeDetector()
            self.realtime_detector.start_monitoring(
                self.state, 
                self._on_realtime_threat
            )
            log_info("Real-time packet capture started")
            
        except (PermissionError, OSError) as e:
            # Handle both Unix PermissionError and Windows OSError for access denied
            if hasattr(e, 'errno') and e.errno in (1, 13, 10013):  # EPERM, EACCES, WSAEACCES
                log_warn("Raw socket access denied, using fallback detection")
            else:
                log_warn(f"Socket error ({e}), using fallback detection")
            self.realtime_detector = None  # Clear failed detector
            self._start_fallback_detection()
        except Exception as e:
            log_warn(f"Real-time detection failed: {e}, using fallback")
            self.realtime_detector = None  # Clear failed detector
            self._start_fallback_detection()
    
    def _start_fallback_detection(self) -> None:
        """Start system-based fallback detection"""
        try:
            self.fallback_detector = FallbackDetector()
            self.fallback_detector.start_monitoring(
                self.state,
                self._on_fallback_threat
            )
            log_info("Fallback network monitoring started")
        except Exception as e:
            log_error(f"Fallback detection failed: {e}")
    
    def _start_flowlogs_detection(self) -> None:
        """Start VPC Flow Logs detection"""
        try:
            self.flowlogs_detector = FlowLogsDetector()
            
            # Start in background thread
            flowlogs_thread = threading.Thread(
                target=self._flowlogs_loop, daemon=True
            )
            flowlogs_thread.start()
            self._threads.append(flowlogs_thread)
            
            log_info("VPC Flow Logs detection started")
        except Exception as e:
            log_warn(f"VPC Flow Logs detection failed: {e}")
    
    def _start_response_system(self) -> None:
        """Start the threat response system"""
        response_thread = threading.Thread(
            target=self._response_loop, daemon=True
        )
        response_thread.start()
        self._threads.append(response_thread)
        log_info("Threat response system started")
    
    def _on_streaming_alert(self, src_ip: str, reason: str, metadata: Dict) -> None:
        """Handle alert from streaming analytics"""
        if src_ip in self.state.allowed_ips:
            return
        
        # Determine severity and confidence based on metadata
        threat_type = metadata.get('type', 'unknown')
        rate = metadata.get('rate', 0)
        trend = metadata.get('trend', 0)
        
        if threat_type == 'connection_flood':
            severity = 'high' if rate > 100 else 'medium'
            confidence = min(0.9, rate / 200)
        elif threat_type == 'packet_flood':
            severity = 'high' if rate > 500 else 'medium'
            confidence = min(0.8, rate / 1000)
        elif threat_type == 'bandwidth_flood':
            severity = 'critical'
            confidence = 0.9
        else:
            severity = 'medium'
            confidence = 0.6
        
        # Boost confidence for increasing trends
        if trend > 0:
            confidence = min(1.0, confidence + 0.1)
        
        alert = ThreatAlert(
            src_ip=src_ip,
            threat_type=threat_type,
            severity=severity,
            reason=reason,
            confidence=confidence,
            source='streaming',
            metadata=metadata,
            timestamp=time.time()
        )
        
        self._process_threat_alert(alert)
    
    def _on_realtime_threat(self, src_ip: str, reason: str) -> None:
        """Handle threat from real-time detector"""
        if src_ip in self.state.allowed_ips:
            return
        
        # Real-time detection has high confidence
        alert = ThreatAlert(
            src_ip=src_ip,
            threat_type='realtime_flood',
            severity='high',
            reason=reason,
            confidence=0.9,
            source='realtime',
            metadata={'detection_method': 'packet_capture'},
            timestamp=time.time()
        )
        
        self._process_threat_alert(alert)
    
    def _on_fallback_threat(self, src_ip: str, reason: str) -> None:
        """Handle threat from fallback detector"""
        if src_ip in self.state.allowed_ips:
            return
        
        # Fallback detection has lower confidence
        alert = ThreatAlert(
            src_ip=src_ip,
            threat_type='connection_flood',
            severity='medium',
            reason=reason,
            confidence=0.6,
            source='fallback',
            metadata={'detection_method': 'system_stats'},
            timestamp=time.time()
        )
        
        self._process_threat_alert(alert)
    
    def _flowlogs_loop(self) -> None:
        """Background VPC Flow Logs detection loop"""
        while self.running:
            try:
                if self.flowlogs_detector:
                    offenders, metrics = self.flowlogs_detector.detect_offenders(
                        per_ip_conn_threshold=DETECTION_THRESHOLDS["per_ip_conn_threshold"],
                        unique_src_threshold=DETECTION_THRESHOLDS["unique_src_threshold"],
                    )
                    
                    self.state.update_metrics(metrics)
                    
                    # Process offenders from Flow Logs
                    for offender in offenders:
                        if offender.source_ip not in self.state.allowed_ips:
                            alert = ThreatAlert(
                                src_ip=offender.source_ip,
                                threat_type='flowlogs_flood',
                                severity='medium',
                                reason=f"Flow Logs: {offender.connections_per_min} conn/min",
                                confidence=0.7,
                                source='flowlogs',
                                metadata={
                                    'connections_per_min': offender.connections_per_min,
                                    'packets': offender.packets,
                                    'bytes': offender.bytes
                                },
                                timestamp=time.time()
                            )
                            
                            self._process_threat_alert(alert)
                
                time.sleep(30)  # Flow Logs check every 30 seconds
                
            except Exception as e:
                if self.running:
                    log_error(f"Flow Logs detection error: {e}")
                time.sleep(30)
    
    def _streaming_cleanup_loop(self) -> None:
        """Periodic cleanup of streaming analytics windows"""
        while self.running:
            try:
                time.sleep(300)  # Every 5 minutes
                if self.running:
                    self.streaming_analytics.cleanup_old_windows()
            except Exception as e:
                if self.running:
                    log_warn(f"Streaming cleanup error: {e}")
    
    def _process_threat_alert(self, alert: ThreatAlert) -> None:
        """Process a threat alert through correlation"""
        try:
            # Feed data to streaming analytics if it's a real-time event
            if alert.source in ('realtime', 'fallback') and alert.src_ip:
                self.streaming_analytics.add_connection_event(
                    alert.src_ip, 
                    MONITORED_PORTS[0],  # Default to first monitored port
                    {'alert_source': alert.source}
                )
            
            # Add to correlator
            confirmed_threat = self.correlator.add_alert(alert)
            
            if confirmed_threat and confirmed_threat.confidence >= self.correlator.block_threshold:
                log_warn(f"CONFIRMED THREAT: {confirmed_threat.src_ip} - {confirmed_threat.reason} "
                        f"(confidence: {confirmed_threat.confidence:.2f})")
                
                # Trigger immediate blocking through response system
                with self._stats_lock:
                    self._stats['threats_detected'] += 1
            
        except Exception as e:
            log_error(f"Error processing threat alert: {e}")
    
    def _response_loop(self) -> None:
        """Main threat response loop"""
        while self.running:
            try:
                # Get confirmed threats that need blocking
                confirmed_threats = self.correlator.get_confirmed_threats()
                
                for threat in confirmed_threats:
                    src_ip = threat.src_ip
                    
                    # Skip if already blocked or allowed
                    if src_ip in self.state.blocked or src_ip in self.state.allowed_ips:
                        continue
                    
                    # Apply block immediately
                    try:
                        self.nacl_manager.add_deny(src_ip, MONITORED_PORTS)
                        
                        # Update state
                        self.state.add_block(
                            BlockRecord(
                                source_ip=src_ip,
                                first_blocked_at=datetime.now(timezone.utc),
                                last_seen_at=datetime.now(timezone.utc),
                                packet_rate_per_min=int(threat.metadata.get('rate', 0) * 60),
                                bytes_per_min=int(threat.metadata.get('byte_rate', 0) * 60),
                            )
                        )
                        
                        log_warn(f"BLOCKED: {src_ip} - {threat.reason} "
                                f"(confidence: {threat.confidence:.2f})")
                        
                        with self._stats_lock:
                            self._stats['blocks_applied'] += 1
                        
                    except Exception as e:
                        log_error(f"Failed to block {src_ip}: {e}")
                
                time.sleep(1)  # Check every second for immediate response
                
            except Exception as e:
                if self.running:
                    log_error(f"Response loop error: {e}")
                time.sleep(1)
    
    def feed_mirror_data(self, mirror_data: List[Dict[str, Any]]) -> None:
        """Feed traffic mirror data for analysis"""
        if not ENABLE_MIRROR_INGEST:
            return
        
        for data in mirror_data:
            src_ip = data.get('source_ip')
            if not src_ip:
                continue
            
            # Convert mirror data to streaming events
            connections = data.get('connections_per_min', 0)
            bytes_per_min = data.get('bytes_per_min', 0)
            
            if connections > 0:
                # Add as connection events
                for _ in range(min(connections, 1000)):  # Cap to prevent flooding
                    self.streaming_analytics.add_connection_event(
                        src_ip, 
                        MONITORED_PORTS[0],
                        {'source': 'mirror'}
                    )
            
            # Also create a direct alert if thresholds exceeded
            if connections >= DETECTION_THRESHOLDS["per_ip_conn_threshold"] / 60:
                alert = ThreatAlert(
                    src_ip=src_ip,
                    threat_type='mirror_flood',
                    severity='medium',
                    reason=f"Mirror: {connections} conn/min, {bytes_per_min} bytes/min",
                    confidence=0.6,
                    source='mirror',
                    metadata={
                        'connections_per_min': connections,
                        'bytes_per_min': bytes_per_min
                    },
                    timestamp=time.time()
                )
                
                self._process_threat_alert(alert)
    
    def stop(self) -> None:
        """Stop all detection components"""
        if not self.running:
            return
        
        log_info("Stopping hybrid detection system...")
        self.running = False
        
        # Stop components
        if self.realtime_detector:
            self.realtime_detector.stop_monitoring()
        
        if self.fallback_detector:
            self.fallback_detector.stop_monitoring()
        
        self.streaming_analytics.stop_processing()
        
        # Wait for threads to finish
        for thread in self._threads:
            thread.join(timeout=5)
        
        # Shutdown executor
        self._executor.shutdown(wait=True)
        
        log_info("Hybrid detection system stopped")
    
    def get_comprehensive_stats(self) -> Dict[str, Any]:
        """Get comprehensive statistics from all components"""
        stats = {'hybrid': self._stats.copy()}
        
        # Real-time detector stats (only if successfully started)
        if self.realtime_detector and hasattr(self.realtime_detector, 'running') and self.realtime_detector.running:
            stats['realtime'] = self.realtime_detector.get_stats()
        elif self.fallback_detector:
            stats['fallback'] = self.fallback_detector.get_stats()
        
        # Streaming analytics stats
        stats['streaming'] = self.streaming_analytics.get_global_stats()
        
        # Correlator stats
        confirmed_threats = self.correlator.get_confirmed_threats()
        stats['correlation'] = {
            'confirmed_threats': len(confirmed_threats),
            'threat_ips': [t.src_ip for t in confirmed_threats],
            'avg_confidence': sum(t.confidence for t in confirmed_threats) / len(confirmed_threats) if confirmed_threats else 0.0
        }
        
        return stats
    
    def get_threat_details(self, src_ip: str) -> Optional[Dict[str, Any]]:
        """Get detailed threat information for a specific IP"""
        # Get streaming analytics data
        stream_stats = self.streaming_analytics.get_ip_stats(src_ip)
        
        # Get confirmed threat if exists
        confirmed_threat = self.correlator._confirmed_threats.get(src_ip)
        
        if not stream_stats and not confirmed_threat:
            return None
        
        return {
            'streaming_stats': stream_stats,
            'confirmed_threat': {
                'threat_type': confirmed_threat.threat_type,
                'severity': confirmed_threat.severity,
                'confidence': confirmed_threat.confidence,
                'reason': confirmed_threat.reason,
                'source': confirmed_threat.source,
                'metadata': confirmed_threat.metadata,
                'timestamp': confirmed_threat.timestamp
            } if confirmed_threat else None,
            'is_blocked': src_ip in self.state.blocked,
            'is_allowed': src_ip in self.state.allowed_ips
        }
