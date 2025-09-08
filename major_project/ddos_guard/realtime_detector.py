from __future__ import annotations

import socket
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple, Deque
import psutil
import netifaces

from .config import TARGET_PRIVATE_IP, MONITORED_PORTS, DETECTION_THRESHOLDS
from .utils import log_info, log_warn, log_error, BlockRecord, SharedState


@dataclass
class PacketInfo:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    packet_size: int
    timestamp: float
    flags: int = 0


@dataclass
class ConnectionState:
    src_ip: str
    dst_port: int
    first_seen: float
    last_seen: float
    packet_count: int
    byte_count: int
    syn_count: int = 0
    established: bool = False


class RealTimeDetector:
    """
    Real-time packet capture and analysis for immediate DDoS detection.
    Uses raw sockets and connection tracking for sub-second detection.
    """
    
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface or self._get_primary_interface()
        self.running = False
        self._connections: Dict[str, ConnectionState] = {}
        self._rate_windows: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=1000))
        self._lock = threading.RLock()
        
        # Sliding window parameters
        self.window_seconds = 60
        self.detection_interval = 1.0  # Check every second
        
        # Real-time thresholds (more aggressive than batch)
        self.rt_conn_threshold = DETECTION_THRESHOLDS["per_ip_conn_threshold"] // 60  # Per second
        self.rt_syn_flood_threshold = 50  # SYN packets per second
        self.rt_packet_rate_threshold = 100  # Packets per second
        
        log_info(f"Real-time detector initialized on interface: {self.interface}")
    
    def _get_primary_interface(self) -> str:
        """Get the primary network interface"""
        try:
            # Get default gateway interface
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)
            if default_gateway:
                return default_gateway[1]
            
            # Fallback: get first non-loopback interface
            interfaces = netifaces.interfaces()
            for iface in interfaces:
                if iface != 'lo' and not iface.startswith('docker'):
                    addrs = netifaces.ifaddresses(iface)
                    if netifaces.AF_INET in addrs:
                        return iface
            
            return 'eth0'  # Final fallback
        except Exception as e:
            log_warn(f"Could not detect primary interface: {e}, using eth0")
            return 'eth0'
    
    def _create_raw_socket(self) -> socket.socket:
        """Create raw socket for packet capture"""
        try:
            # Try to create raw socket (requires root/admin privileges)
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.bind((self._get_interface_ip(), 0))
            sock.settimeout(1.0)
            return sock
        except (PermissionError, OSError) as e:
            # Handle both Unix PermissionError and Windows OSError for access denied
            if hasattr(e, 'errno') and e.errno in (1, 13, 10013):  # EPERM, EACCES, WSAEACCES
                log_error("Raw socket creation failed - need administrator privileges")
            else:
                log_error(f"Socket creation failed: {e}")
            raise
        except Exception as e:
            log_error(f"Socket creation failed: {e}")
            raise
    
    def _get_interface_ip(self) -> str:
        """Get IP address of the monitoring interface"""
        try:
            addrs = netifaces.ifaddresses(self.interface)
            inet_addrs = addrs.get(netifaces.AF_INET, [])
            if inet_addrs:
                return inet_addrs[0]['addr']
            return '0.0.0.0'
        except Exception:
            return '0.0.0.0'
    
    def _parse_ip_packet(self, packet: bytes) -> Optional[PacketInfo]:
        """Parse IP packet and extract relevant information"""
        try:
            # IP header is at least 20 bytes
            if len(packet) < 20:
                return None
            
            # Parse IP header
            ip_header = struct.unpack('!BBHHHBBH4s4s', packet[:20])
            version_ihl = ip_header[0]
            protocol = ip_header[6]
            src_ip = socket.inet_ntoa(ip_header[8])
            dst_ip = socket.inet_ntoa(ip_header[9])
            
            # We only care about TCP packets to our target
            if protocol != 6 or dst_ip != TARGET_PRIVATE_IP:
                return None
            
            # Calculate IP header length
            ihl = (version_ihl & 0xF) * 4
            if len(packet) < ihl + 20:  # IP header + TCP header
                return None
            
            # Parse TCP header
            tcp_header = struct.unpack('!HHLLBBHHH', packet[ihl:ihl+20])
            src_port = tcp_header[0]
            dst_port = tcp_header[1]
            flags = tcp_header[5]
            
            # Only monitor our target ports
            if dst_port not in MONITORED_PORTS:
                return None
            
            return PacketInfo(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                packet_size=len(packet),
                timestamp=time.time(),
                flags=flags
            )
        
        except Exception as e:
            # Silently ignore malformed packets
            return None
    
    def _update_connection_state(self, packet: PacketInfo) -> None:
        """Update connection tracking state"""
        conn_key = f"{packet.src_ip}:{packet.dst_port}"
        
        with self._lock:
            if conn_key not in self._connections:
                self._connections[conn_key] = ConnectionState(
                    src_ip=packet.src_ip,
                    dst_port=packet.dst_port,
                    first_seen=packet.timestamp,
                    last_seen=packet.timestamp,
                    packet_count=0,
                    byte_count=0
                )
            
            conn = self._connections[conn_key]
            conn.last_seen = packet.timestamp
            conn.packet_count += 1
            conn.byte_count += packet.packet_size
            
            # Track SYN packets (potential flood)
            if packet.flags & 0x02:  # SYN flag
                conn.syn_count += 1
            
            # Track established connections
            if packet.flags & 0x10:  # ACK flag
                conn.established = True
            
            # Add to rate tracking window
            self._rate_windows[packet.src_ip].append(packet.timestamp)
    
    def _analyze_rates(self) -> List[Tuple[str, str]]:
        """Analyze current rates and detect potential attacks"""
        current_time = time.time()
        threats = []
        
        with self._lock:
            # Analyze per-IP rates
            for src_ip, timestamps in self._rate_windows.items():
                # Remove old timestamps
                while timestamps and current_time - timestamps[0] > self.window_seconds:
                    timestamps.popleft()
                
                if not timestamps:
                    continue
                
                # Calculate rates
                window_duration = min(self.window_seconds, current_time - timestamps[0])
                if window_duration <= 0:
                    continue
                
                packets_per_sec = len(timestamps) / window_duration
                
                # Check for high packet rates
                if packets_per_sec >= self.rt_packet_rate_threshold:
                    threats.append((src_ip, f"High packet rate: {packets_per_sec:.1f} pps"))
                
                # Check SYN flood patterns
                syn_count = sum(1 for conn in self._connections.values() 
                              if conn.src_ip == src_ip and 
                              current_time - conn.first_seen <= 10 and 
                              conn.syn_count > 0 and not conn.established)
                
                if syn_count >= self.rt_syn_flood_threshold:
                    threats.append((src_ip, f"SYN flood: {syn_count} incomplete connections"))
            
            # Connection-based analysis
            ip_connections = defaultdict(int)
            for conn in self._connections.values():
                if current_time - conn.last_seen <= 60:  # Active in last minute
                    ip_connections[conn.src_ip] += 1
            
            for src_ip, conn_count in ip_connections.items():
                if conn_count >= self.rt_conn_threshold:
                    threats.append((src_ip, f"High connection count: {conn_count}"))
        
        return threats
    
    def _cleanup_old_connections(self) -> None:
        """Clean up old connection state"""
        current_time = time.time()
        cleanup_threshold = 300  # 5 minutes
        
        with self._lock:
            # Remove old connections
            to_remove = [
                key for key, conn in self._connections.items()
                if current_time - conn.last_seen > cleanup_threshold
            ]
            
            for key in to_remove:
                del self._connections[key]
            
            # Clean up rate windows
            for ip, timestamps in list(self._rate_windows.items()):
                while timestamps and current_time - timestamps[0] > self.window_seconds:
                    timestamps.popleft()
                
                if not timestamps:
                    del self._rate_windows[ip]
    
    def start_monitoring(self, state: SharedState, on_threat_detected=None) -> None:
        """Start real-time monitoring"""
        self.running = True
        log_info("Starting real-time packet monitoring...")
        
        try:
            # Test socket creation before starting threads
            # This will raise an exception if we don't have permissions
            test_sock = self._create_raw_socket()
            test_sock.close()
            log_info("Raw socket creation test successful")
            
            # Start packet capture thread
            capture_thread = threading.Thread(target=self._packet_capture_loop, daemon=True)
            capture_thread.start()
            
            # Start analysis thread
            analysis_thread = threading.Thread(
                target=self._analysis_loop, 
                args=(state, on_threat_detected), 
                daemon=True
            )
            analysis_thread.start()
            
            log_info("Real-time monitoring started successfully")
            
        except Exception as e:
            log_error(f"Failed to start real-time monitoring: {e}")
            self.running = False
            raise
    
    def _packet_capture_loop(self) -> None:
        """Main packet capture loop"""
        try:
            sock = self._create_raw_socket()
            log_info("Raw socket created successfully")
            
            while self.running:
                try:
                    packet, addr = sock.recvfrom(65535)
                    packet_info = self._parse_ip_packet(packet)
                    
                    if packet_info:
                        self._update_connection_state(packet_info)
                
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        log_warn(f"Packet capture error: {e}")
                    continue
        
        except Exception as e:
            log_error(f"Packet capture loop failed: {e}")
            self.running = False
    
    def _analysis_loop(self, state: SharedState, on_threat_detected=None) -> None:
        """Main analysis loop"""
        last_cleanup = time.time()
        
        while self.running:
            try:
                # Analyze current traffic patterns
                threats = self._analyze_rates()
                
                # Process detected threats
                for src_ip, reason in threats:
                    if src_ip not in state.allowed_ips:
                        log_warn(f"REAL-TIME THREAT: {src_ip} - {reason}")
                        
                        if on_threat_detected:
                            on_threat_detected(src_ip, reason)
                        
                        # Add to blocked state if not already blocked
                        if src_ip not in state.blocked:
                            with self._lock:
                                conn_stats = [c for c in self._connections.values() if c.src_ip == src_ip]
                                total_packets = sum(c.packet_count for c in conn_stats)
                                total_bytes = sum(c.byte_count for c in conn_stats)
                            
                            state.add_block(
                                BlockRecord(
                                    source_ip=src_ip,
                                    first_blocked_at=datetime.now(timezone.utc),
                                    last_seen_at=datetime.now(timezone.utc),
                                    packet_rate_per_min=total_packets,
                                    bytes_per_min=total_bytes,
                                )
                            )
                
                # Periodic cleanup
                current_time = time.time()
                if current_time - last_cleanup > 60:  # Every minute
                    self._cleanup_old_connections()
                    last_cleanup = current_time
                
                time.sleep(self.detection_interval)
            
            except Exception as e:
                if self.running:
                    log_error(f"Analysis loop error: {e}")
                time.sleep(1)
    
    def stop_monitoring(self) -> None:
        """Stop real-time monitoring"""
        self.running = False
        log_info("Real-time monitoring stopped")
    
    def get_stats(self) -> Dict[str, int]:
        """Get current monitoring statistics"""
        with self._lock:
            active_connections = len([
                c for c in self._connections.values()
                if time.time() - c.last_seen <= 60
            ])
            
            active_ips = len(set(
                c.src_ip for c in self._connections.values()
                if time.time() - c.last_seen <= 60
            ))
            
            return {
                "active_connections": active_connections,
                "active_source_ips": active_ips,
                "total_tracked_connections": len(self._connections),
                "rate_windows_count": len(self._rate_windows),
            }


class FallbackDetector:
    """
    Fallback detection using system network statistics when raw sockets aren't available
    """
    
    def __init__(self):
        self.running = False
        self._last_stats = {}
    
    def start_monitoring(self, state: SharedState, on_threat_detected=None):
        """Start system-based monitoring"""
        self.running = True
        log_info("Starting fallback network monitoring...")
        
        monitor_thread = threading.Thread(
            target=self._monitor_loop,
            args=(state, on_threat_detected),
            daemon=True
        )
        monitor_thread.start()
    
    def _monitor_loop(self, state: SharedState, on_threat_detected=None):
        """Monitor network connections using system tools"""
        while self.running:
            try:
                # Get current network connections
                connections = psutil.net_connections(kind='tcp')
                
                # Analyze connections to target ports
                ip_counts = defaultdict(int)
                for conn in connections:
                    if (hasattr(conn, 'laddr') and conn.laddr and 
                        len(conn.laddr) >= 2 and conn.laddr[1] in MONITORED_PORTS):
                        
                        if hasattr(conn, 'raddr') and conn.raddr and conn.raddr[0]:
                            ip_counts[conn.raddr[0]] += 1
                
                # Check for suspicious patterns
                threshold = DETECTION_THRESHOLDS["per_ip_conn_threshold"] // 10
                for src_ip, count in ip_counts.items():
                    if count >= threshold and src_ip not in state.allowed_ips:
                        reason = f"High connection count: {count} active connections"
                        log_warn(f"FALLBACK THREAT: {src_ip} - {reason}")
                        
                        if on_threat_detected:
                            on_threat_detected(src_ip, reason)
                
                time.sleep(5)  # Check every 5 seconds
                
            except Exception as e:
                if self.running:
                    log_warn(f"Fallback monitoring error: {e}")
                time.sleep(5)
    
    def stop_monitoring(self):
        """Stop fallback monitoring"""
        self.running = False
        log_info("Fallback monitoring stopped")
    
    def get_stats(self) -> Dict[str, int]:
        """Get fallback monitoring stats"""
        try:
            connections = psutil.net_connections(kind='tcp')
            target_connections = [
                c for c in connections 
                if (hasattr(c, 'laddr') and c.laddr and 
                    len(c.laddr) >= 2 and c.laddr[1] in MONITORED_PORTS)
            ]
            
            return {
                "active_connections": len(target_connections),
                "total_system_connections": len(connections)
            }
        except Exception:
            return {"active_connections": 0, "total_system_connections": 0}
