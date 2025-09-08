from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple, Deque, Callable, Any
import statistics

from .config import DETECTION_THRESHOLDS, MONITORED_PORTS
from .utils import log_info, log_warn, log_error


@dataclass
class StreamEvent:
    """Single streaming event"""
    src_ip: str
    dst_port: int
    event_type: str  # 'connection', 'packet', 'bytes'
    value: float
    timestamp: float
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WindowStats:
    """Statistics for a time window"""
    count: int
    sum_value: float
    min_value: float
    max_value: float
    avg_value: float
    rate_per_second: float


class SlidingWindow:
    """
    Efficient sliding window implementation for stream processing
    """
    
    def __init__(self, window_seconds: int, granularity_seconds: float = 1.0):
        self.window_seconds = window_seconds
        self.granularity = granularity_seconds
        self.max_buckets = int(window_seconds / granularity_seconds) + 1
        
        # Ring buffer for time buckets
        self._buckets: Deque[Tuple[float, List[float]]] = deque(maxlen=self.max_buckets)
        self._lock = threading.RLock()
        
        # Cached aggregates
        self._cached_stats: Optional[WindowStats] = None
        self._cache_timestamp = 0.0
        self._cache_ttl = 0.5  # Cache for 500ms
    
    def add_event(self, value: float, timestamp: Optional[float] = None) -> None:
        """Add an event to the sliding window"""
        if timestamp is None:
            timestamp = time.time()
        
        with self._lock:
            # Find or create bucket for this timestamp
            bucket_time = self._get_bucket_time(timestamp)
            
            # Remove old buckets
            current_time = time.time()
            while (self._buckets and 
                   current_time - self._buckets[0][0] > self.window_seconds):
                self._buckets.popleft()
            
            # Find existing bucket or create new one
            if self._buckets and self._buckets[-1][0] == bucket_time:
                self._buckets[-1][1].append(value)
            else:
                self._buckets.append((bucket_time, [value]))
            
            # Invalidate cache
            self._cached_stats = None
    
    def _get_bucket_time(self, timestamp: float) -> float:
        """Get the bucket time for a given timestamp"""
        return int(timestamp / self.granularity) * self.granularity
    
    def get_stats(self) -> Optional[WindowStats]:
        """Get current window statistics"""
        current_time = time.time()
        
        with self._lock:
            # Return cached stats if still valid
            if (self._cached_stats and 
                current_time - self._cache_timestamp < self._cache_ttl):
                return self._cached_stats
            
            # Clean expired buckets
            while (self._buckets and 
                   current_time - self._buckets[0][0] > self.window_seconds):
                self._buckets.popleft()
            
            if not self._buckets:
                return None
            
            # Calculate statistics
            all_values = []
            for _, values in self._buckets:
                all_values.extend(values)
            
            if not all_values:
                return None
            
            window_duration = current_time - self._buckets[0][0]
            if window_duration <= 0:
                window_duration = self.granularity
            
            stats = WindowStats(
                count=len(all_values),
                sum_value=sum(all_values),
                min_value=min(all_values),
                max_value=max(all_values),
                avg_value=statistics.mean(all_values),
                rate_per_second=len(all_values) / window_duration
            )
            
            # Cache the result
            self._cached_stats = stats
            self._cache_timestamp = current_time
            
            return stats
    
    def get_rate_trend(self, trend_window_seconds: int = 10) -> float:
        """Get the trend in rate over a smaller window (positive = increasing)"""
        current_time = time.time()
        
        with self._lock:
            if len(self._buckets) < 2:
                return 0.0
            
            # Split buckets into recent and older
            recent_threshold = current_time - trend_window_seconds
            recent_values = []
            older_values = []
            
            for bucket_time, values in self._buckets:
                if bucket_time >= recent_threshold:
                    recent_values.extend(values)
                else:
                    older_values.extend(values)
            
            if not recent_values or not older_values:
                return 0.0
            
            recent_rate = len(recent_values) / min(trend_window_seconds, 
                                                  current_time - recent_threshold)
            older_rate = len(older_values) / (self.window_seconds - trend_window_seconds)
            
            return recent_rate - older_rate


class StreamingAnalytics:
    """
    Real-time streaming analytics engine with sliding windows
    """
    
    def __init__(self):
        self.running = False
        
        # Per-IP sliding windows for different metrics
        self._connection_windows: Dict[str, SlidingWindow] = {}
        self._packet_windows: Dict[str, SlidingWindow] = {}
        self._byte_windows: Dict[str, SlidingWindow] = {}
        
        # Global windows
        self._global_connection_window = SlidingWindow(60, 1.0)
        self._global_packet_window = SlidingWindow(60, 1.0)
        
        # Event processing
        self._event_queue: Deque[StreamEvent] = deque(maxlen=10000)
        self._processing_lock = threading.RLock()
        
        # Anomaly thresholds
        self._connection_threshold = DETECTION_THRESHOLDS["per_ip_conn_threshold"] / 60  # Per second
        self._packet_threshold = 100  # packets per second
        self._byte_threshold = 1024 * 1024  # 1MB per second
        
        # Alert callbacks
        self._alert_callbacks: List[Callable[[str, str, Dict], None]] = []
    
    def add_alert_callback(self, callback: Callable[[str, str, Dict], None]) -> None:
        """Add callback for alerts"""
        self._alert_callbacks.append(callback)
    
    def add_event(self, event: StreamEvent) -> None:
        """Add a streaming event for processing"""
        with self._processing_lock:
            self._event_queue.append(event)
    
    def add_connection_event(self, src_ip: str, dst_port: int, 
                           metadata: Optional[Dict] = None) -> None:
        """Add a connection event"""
        self.add_event(StreamEvent(
            src_ip=src_ip,
            dst_port=dst_port,
            event_type='connection',
            value=1.0,
            timestamp=time.time(),
            metadata=metadata or {}
        ))
    
    def add_packet_event(self, src_ip: str, dst_port: int, packet_size: int,
                        metadata: Optional[Dict] = None) -> None:
        """Add a packet event"""
        self.add_event(StreamEvent(
            src_ip=src_ip,
            dst_port=dst_port,
            event_type='packet',
            value=float(packet_size),
            timestamp=time.time(),
            metadata=metadata or {}
        ))
    
    def start_processing(self) -> None:
        """Start the streaming analytics engine"""
        self.running = True
        log_info("Starting streaming analytics engine...")
        
        # Start event processing thread
        processing_thread = threading.Thread(target=self._processing_loop, daemon=True)
        processing_thread.start()
        
        # Start anomaly detection thread
        detection_thread = threading.Thread(target=self._detection_loop, daemon=True)
        detection_thread.start()
        
        log_info("Streaming analytics engine started")
    
    def _processing_loop(self) -> None:
        """Main event processing loop"""
        while self.running:
            try:
                events_processed = 0
                current_time = time.time()
                
                # Process events in batches
                with self._processing_lock:
                    while self._event_queue and events_processed < 1000:
                        event = self._event_queue.popleft()
                        self._process_event(event)
                        events_processed += 1
                
                # Sleep briefly if no events
                if events_processed == 0:
                    time.sleep(0.01)  # 10ms
                
            except Exception as e:
                if self.running:
                    log_error(f"Event processing error: {e}")
                time.sleep(0.1)
    
    def _process_event(self, event: StreamEvent) -> None:
        """Process a single streaming event"""
        # Ensure windows exist for this IP
        if event.src_ip not in self._connection_windows:
            self._connection_windows[event.src_ip] = SlidingWindow(60, 1.0)
            self._packet_windows[event.src_ip] = SlidingWindow(60, 1.0)
            self._byte_windows[event.src_ip] = SlidingWindow(60, 1.0)
        
        # Add to appropriate windows
        if event.event_type == 'connection':
            self._connection_windows[event.src_ip].add_event(1.0, event.timestamp)
            self._global_connection_window.add_event(1.0, event.timestamp)
        
        elif event.event_type == 'packet':
            self._packet_windows[event.src_ip].add_event(1.0, event.timestamp)
            self._byte_windows[event.src_ip].add_event(event.value, event.timestamp)
            self._global_packet_window.add_event(1.0, event.timestamp)
    
    def _detection_loop(self) -> None:
        """Anomaly detection loop"""
        while self.running:
            try:
                self._check_anomalies()
                time.sleep(1.0)  # Check every second
                
            except Exception as e:
                if self.running:
                    log_error(f"Anomaly detection error: {e}")
                time.sleep(1.0)
    
    def _check_anomalies(self) -> None:
        """Check for anomalies in current data"""
        current_time = time.time()
        alerts = []
        
        # Check per-IP anomalies
        for src_ip in list(self._connection_windows.keys()):
            try:
                # Connection rate anomaly
                conn_stats = self._connection_windows[src_ip].get_stats()
                if conn_stats and conn_stats.rate_per_second > self._connection_threshold:
                    trend = self._connection_windows[src_ip].get_rate_trend()
                    alerts.append((
                        src_ip, 
                        f"High connection rate: {conn_stats.rate_per_second:.1f}/sec",
                        {"type": "connection_flood", "rate": conn_stats.rate_per_second, "trend": trend}
                    ))
                
                # Packet rate anomaly
                packet_stats = self._packet_windows[src_ip].get_stats()
                if packet_stats and packet_stats.rate_per_second > self._packet_threshold:
                    trend = self._packet_windows[src_ip].get_rate_trend()
                    alerts.append((
                        src_ip,
                        f"High packet rate: {packet_stats.rate_per_second:.1f}/sec", 
                        {"type": "packet_flood", "rate": packet_stats.rate_per_second, "trend": trend}
                    ))
                
                # Byte rate anomaly
                byte_stats = self._byte_windows[src_ip].get_stats()
                if byte_stats and byte_stats.rate_per_second > self._byte_threshold:
                    trend = self._byte_windows[src_ip].get_rate_trend()
                    alerts.append((
                        src_ip,
                        f"High bandwidth: {byte_stats.rate_per_second/1024/1024:.1f} MB/sec",
                        {"type": "bandwidth_flood", "rate": byte_stats.rate_per_second, "trend": trend}
                    ))
                
            except Exception as e:
                log_warn(f"Error checking anomalies for {src_ip}: {e}")
        
        # Check global anomalies
        try:
            global_conn_stats = self._global_connection_window.get_stats()
            if (global_conn_stats and 
                global_conn_stats.rate_per_second > DETECTION_THRESHOLDS["unique_src_threshold"] / 60):
                
                alerts.append((
                    "GLOBAL",
                    f"Global connection spike: {global_conn_stats.rate_per_second:.1f}/sec",
                    {"type": "global_spike", "rate": global_conn_stats.rate_per_second}
                ))
        except Exception as e:
            log_warn(f"Error checking global anomalies: {e}")
        
        # Fire alerts
        for src_ip, reason, metadata in alerts:
            self._fire_alert(src_ip, reason, metadata)
    
    def _fire_alert(self, src_ip: str, reason: str, metadata: Dict) -> None:
        """Fire an alert to all registered callbacks"""
        for callback in self._alert_callbacks:
            try:
                callback(src_ip, reason, metadata)
            except Exception as e:
                log_warn(f"Alert callback error: {e}")
    
    def stop_processing(self) -> None:
        """Stop the streaming analytics engine"""
        self.running = False
        log_info("Streaming analytics engine stopped")
    
    def get_global_stats(self) -> Dict[str, Any]:
        """Get global streaming statistics"""
        try:
            conn_stats = self._global_connection_window.get_stats()
            packet_stats = self._global_packet_window.get_stats()
            
            return {
                "active_source_ips": len(self._connection_windows),
                "queue_length": len(self._event_queue),
                "global_connection_rate": conn_stats.rate_per_second if conn_stats else 0.0,
                "global_packet_rate": packet_stats.rate_per_second if packet_stats else 0.0,
                "windows_count": {
                    "connection": len(self._connection_windows),
                    "packet": len(self._packet_windows),
                    "byte": len(self._byte_windows)
                }
            }
        except Exception as e:
            log_warn(f"Error getting global stats: {e}")
            return {}
    
    def get_ip_stats(self, src_ip: str) -> Optional[Dict[str, Any]]:
        """Get statistics for a specific IP"""
        try:
            if src_ip not in self._connection_windows:
                return None
            
            conn_stats = self._connection_windows[src_ip].get_stats()
            packet_stats = self._packet_windows[src_ip].get_stats()
            byte_stats = self._byte_windows[src_ip].get_stats()
            
            return {
                "connection_rate": conn_stats.rate_per_second if conn_stats else 0.0,
                "packet_rate": packet_stats.rate_per_second if packet_stats else 0.0,
                "byte_rate": byte_stats.rate_per_second if byte_stats else 0.0,
                "connection_trend": self._connection_windows[src_ip].get_rate_trend(),
                "packet_trend": self._packet_windows[src_ip].get_rate_trend(),
                "total_connections": conn_stats.count if conn_stats else 0,
                "total_packets": packet_stats.count if packet_stats else 0,
                "total_bytes": byte_stats.sum_value if byte_stats else 0.0,
            }
        except Exception as e:
            log_warn(f"Error getting stats for {src_ip}: {e}")
            return None
    
    def cleanup_old_windows(self, max_idle_seconds: int = 300) -> int:
        """Clean up windows for IPs that haven't been seen recently"""
        current_time = time.time()
        removed = 0
        
        # Find IPs to remove
        to_remove = []
        for src_ip, window in self._connection_windows.items():
            stats = window.get_stats()
            if not stats:  # No recent data
                to_remove.append(src_ip)
        
        # Remove old windows
        for src_ip in to_remove:
            if src_ip in self._connection_windows:
                del self._connection_windows[src_ip]
            if src_ip in self._packet_windows:
                del self._packet_windows[src_ip]
            if src_ip in self._byte_windows:
                del self._byte_windows[src_ip]
            removed += 1
        
        if removed > 0:
            log_info(f"Cleaned up {removed} idle IP windows")
        
        return removed
