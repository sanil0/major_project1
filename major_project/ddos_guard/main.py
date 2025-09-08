from __future__ import annotations

import argparse
import threading
import time
from datetime import datetime, timezone

from dotenv import load_dotenv

from . import config
from .aws_nacl import NetworkAclManager
from .fast_nacl import FastNetworkAclManager
from .dashboard import create_app
from .flowlogs_detector import FlowLogsDetector
from .hybrid_detector import HybridDetector
from .utils import BlockRecord, SharedState, log_info, log_warn, log_error
from .config import ENABLE_MIRROR_INGEST, MIRROR_CONN_THRESHOLD
from .multi_target_config import MultiTargetConfigManager
from .cross_vpc_monitor import CrossVPCMonitor
from .dynamic_discovery import DynamicTargetDiscovery
from .cloudwatch_integration import CloudWatchIntegration


def run_dashboard(state: SharedState, 
                 hybrid_detector=None, 
                 config_manager=None, 
                 cross_vpc_monitor=None, 
                 dynamic_discovery=None, 
                 cloudwatch_integration=None) -> None:
    app = create_app(
        state, 
        hybrid_detector, 
        config_manager, 
        cross_vpc_monitor, 
        dynamic_discovery, 
        cloudwatch_integration
    )
    app.run(host=config.DASHBOARD_HOST, port=config.DASHBOARD_PORT)


def ensure_allowlist(nacl, state: SharedState) -> None:
    # Normalize allowlist to CIDRs
    allowlist = []
    for ip in config.ALLOWLIST_IPS:
        if not ip:
            continue
        if "/" in ip:
            allowlist.append(ip)
        else:
            allowlist.append(f"{ip}/32")
    
    # Handle both NetworkAclManager and FastNetworkAclManager
    if hasattr(nacl, 'ensure_allowlist'):
        nacl.ensure_allowlist(allowlist, config.MONITORED_PORTS)
    else:
        log_warn("Fast NACL manager doesn't support allowlist enforcement yet")
    
    with state.lock:
        state.allowed_ips = set(ip.split("/")[0] for ip in allowlist)


def run_legacy_detection(detector: FlowLogsDetector, state: SharedState, nacl, once: bool) -> None:
    """Run the legacy Flow Logs only detection system"""
    log_info("Starting legacy detection mode...")
    
    while True:
        try:
            offenders, metrics = detector.detect_offenders(
                per_ip_conn_threshold=config.DETECTION_THRESHOLDS["per_ip_conn_threshold"],
                unique_src_threshold=config.DETECTION_THRESHOLDS["unique_src_threshold"],
            )
            state.update_metrics(metrics)

            # Process mirror suggestions (optional)
            if ENABLE_MIRROR_INGEST:
                for src_ip, cpm, bpm in state.drain_mirror_suggestions():
                    if not src_ip or src_ip in state.allowed_ips:
                        continue
                    if cpm >= MIRROR_CONN_THRESHOLD:
                        if src_ip not in state.blocked:
                            if hasattr(nacl, 'add_deny'):
                                nacl.add_deny(src_ip, config.MONITORED_PORTS)
                            else:
                                nacl.add_deny_immediate(src_ip, config.MONITORED_PORTS)
                            state.add_block(
                                BlockRecord(
                                    source_ip=src_ip,
                                    first_blocked_at=datetime.now(timezone.utc),
                                    last_seen_at=datetime.now(timezone.utc),
                                    packet_rate_per_min=cpm,
                                    bytes_per_min=bpm,
                                )
                            )
                        else:
                            state.refresh_block(src_ip, cpm, bpm)

            # Block offenders
            for off in offenders:
                src_ip = off.source_ip
                if not src_ip or src_ip in state.allowed_ips:
                    continue
                if src_ip not in state.blocked:
                    if hasattr(nacl, 'add_deny'):
                        nacl.add_deny(src_ip, config.MONITORED_PORTS)
                    else:
                        nacl.add_deny_immediate(src_ip, config.MONITORED_PORTS)
                    state.add_block(
                        BlockRecord(
                            source_ip=src_ip,
                            first_blocked_at=datetime.now(timezone.utc),
                            last_seen_at=(
                                datetime.fromtimestamp(off.last_seen_epoch, tz=timezone.utc)
                                if getattr(off, "last_seen_epoch", 0)
                                else datetime.now(timezone.utc)
                            ),
                            packet_rate_per_min=off.connections_per_min,
                            bytes_per_min=off.bytes,
                        )
                    )
                else:
                    state.refresh_block(src_ip, off.connections_per_min, off.bytes)

            # Expire old blocks
            expired = state.expire_blocks(config.DETECTION_THRESHOLDS["block_expire_minutes"])
            for ip in expired:
                if hasattr(nacl, 'remove_deny_for_ip'):
                    nacl.remove_deny_for_ip(ip, config.MONITORED_PORTS)
                else:
                    nacl.remove_deny_queued(ip, config.MONITORED_PORTS)

            # Cap number of active denies
            max_denies = config.DETECTION_THRESHOLDS["max_active_denies"]
            with state.lock:
                if len(state.blocked) > max_denies:
                    # Remove oldest
                    sorted_ips = sorted(state.blocked.values(), key=lambda r: r.first_blocked_at)
                    to_remove = sorted_ips[: len(state.blocked) - max_denies]
                    for rec in to_remove:
                        if hasattr(nacl, 'remove_deny_for_ip'):
                            nacl.remove_deny_for_ip(rec.source_ip, config.MONITORED_PORTS)
                        else:
                            nacl.remove_deny_queued(rec.source_ip, config.MONITORED_PORTS)
                        del state.blocked[rec.source_ip]

            log_info(f"Legacy cycle complete: metrics={state.metrics} active_blocks={len(state.blocked)}")
        except Exception as exc:
            log_error(f"Legacy cycle error: {exc}")

        if once:
            break
        time.sleep(config.DETECTOR_POLL_SECONDS)


def run_hybrid_detection(hybrid_detector: HybridDetector, state: SharedState, nacl, once: bool) -> None:
    """Run the hybrid real-time detection system"""
    log_info("Starting hybrid real-time detection...")
    
    try:
        # Start the hybrid detection system
        hybrid_detector.start()
        
        if once:
            # For once mode, run for a short period then exit
            log_info("Running hybrid detection for 60 seconds...")
            time.sleep(60)
            
            # Show final statistics
            stats = hybrid_detector.get_comprehensive_stats()
            log_info(f"Hybrid detection stats: {stats}")
        else:
            # Continuous monitoring mode
            log_info("Hybrid detection running continuously. Press Ctrl+C to stop.")
            
            last_stats_time = time.time()
            
            while True:
                time.sleep(5)
                
                # Periodic cleanup
                current_time = time.time()
                if current_time - last_stats_time > 60:  # Every minute
                    # Expire old blocks
                    expired = state.expire_blocks(config.DETECTION_THRESHOLDS["block_expire_minutes"])
                    for ip in expired:
                        if hasattr(nacl, 'remove_deny_for_ip'):
                            nacl.remove_deny_for_ip(ip, config.MONITORED_PORTS)
                        else:
                            nacl.remove_deny_queued(ip, config.MONITORED_PORTS, priority=1)
                        
                        # Remove from correlator as well
                        hybrid_detector.correlator.remove_threat(ip)
                    
                    # Cap number of active denies
                    max_denies = config.DETECTION_THRESHOLDS["max_active_denies"]
                    with state.lock:
                        if len(state.blocked) > max_denies:
                            # Remove oldest
                            sorted_ips = sorted(state.blocked.values(), key=lambda r: r.first_blocked_at)
                            to_remove = sorted_ips[: len(state.blocked) - max_denies]
                            for rec in to_remove:
                                if hasattr(nacl, 'remove_deny_for_ip'):
                                    nacl.remove_deny_for_ip(rec.source_ip, config.MONITORED_PORTS)
                                else:
                                    nacl.remove_deny_queued(rec.source_ip, config.MONITORED_PORTS, priority=1)
                                del state.blocked[rec.source_ip]
                                hybrid_detector.correlator.remove_threat(rec.source_ip)
                    
                    # Show statistics
                    stats = hybrid_detector.get_comprehensive_stats()
                    log_info(f"Hybrid stats: active_blocks={len(state.blocked)} "
                            f"threats_detected={stats.get('hybrid', {}).get('threats_detected', 0)} "
                            f"streaming_queue={stats.get('streaming', {}).get('queue_length', 0)}")
                    
                    last_stats_time = current_time
                
                # Process any mirror data if available
                if ENABLE_MIRROR_INGEST:
                    mirror_suggestions = state.drain_mirror_suggestions()
                    if mirror_suggestions:
                        mirror_data = [
                            {
                                'source_ip': src_ip,
                                'connections_per_min': cpm,
                                'bytes_per_min': bpm
                            }
                            for src_ip, cpm, bpm in mirror_suggestions
                        ]
                        hybrid_detector.feed_mirror_data(mirror_data)
    
    except Exception as e:
        log_error(f"Hybrid detection error: {e}")
        raise


def main() -> None:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Intelligent DDoS Detection and Mitigation System with Multi-Target Support")
    parser.add_argument("--dry-run", action="store_true", default=config.DRY_RUN_ENV_DEFAULT, help="Do not modify AWS resources")
    parser.add_argument("--no-dashboard", action="store_true", help="Disable Flask dashboard")
    parser.add_argument("--once", action="store_true", help="Run a single detection cycle and exit")
    parser.add_argument("--cleanup", action="store_true", help="Remove all managed NACL rules and exit")
    parser.add_argument("--legacy", action="store_true", help="Use legacy flow-logs only detection")
    parser.add_argument("--fast-nacl", action="store_true", help="Use optimized NACL manager")
    parser.add_argument("--enable-cross-vpc", action="store_true", help="Enable cross-VPC monitoring")
    parser.add_argument("--enable-discovery", action="store_true", help="Enable dynamic service discovery")
    parser.add_argument("--enable-cloudwatch", action="store_true", help="Enable CloudWatch integration")
    parser.add_argument("--discovery-interval", type=int, default=300, help="Service discovery interval in seconds")
    args = parser.parse_args()

    state = SharedState()
    
    # Initialize multi-target configuration manager
    config_manager = MultiTargetConfigManager()
    log_info(f"Initialized multi-target config with {len(config_manager.targets)} targets")
    
    # Initialize cross-VPC monitoring if enabled
    cross_vpc_monitor = None
    if args.enable_cross_vpc:
        cross_vpc_monitor = CrossVPCMonitor(config_manager)
        log_info("Cross-VPC monitoring initialized")
    
    # Initialize dynamic service discovery if enabled
    dynamic_discovery = None
    if args.enable_discovery:
        dynamic_discovery = DynamicTargetDiscovery(config_manager, cross_vpc_monitor)
        log_info("Dynamic service discovery initialized")
    
    # Initialize CloudWatch integration if enabled
    cloudwatch_integration = None
    if args.enable_cloudwatch:
        cloudwatch_integration = CloudWatchIntegration(
            config_manager, 
            state, 
            cross_vpc_monitor, 
            dynamic_discovery
        )
        log_info("CloudWatch integration initialized")

    # Choose NACL manager
    if args.fast_nacl:
        nacl = FastNetworkAclManager(dry_run=args.dry_run)
        nacl.start_batch_processor()
        nacl.pre_allocate_rule_numbers()
        log_info("Using optimized Fast NACL manager")
    else:
        nacl = NetworkAclManager(dry_run=args.dry_run)
        log_info("Using standard NACL manager")

    # Initialize detection system
    if args.legacy:
        detector = FlowLogsDetector(log_group_name=config.LOG_GROUP_NAME)
        hybrid_detector = None
        log_info("Using legacy Flow Logs only detection")
    else:
        detector = None
        hybrid_detector = HybridDetector(state, nacl)
        log_info("Using hybrid real-time detection system")

    if args.cleanup:
        removed = nacl.cleanup_all_managed_rules()
        log_info(f"Removed {len(removed)} managed rules")
        return

    if not args.no_dashboard:
        dashboard_detector = hybrid_detector if not args.legacy else None
        t = threading.Thread(
            target=run_dashboard, 
            args=(state, dashboard_detector, config_manager, cross_vpc_monitor, dynamic_discovery, cloudwatch_integration), 
            daemon=True
        )
        t.start()
        log_info(f"Enhanced dashboard running at http://{config.DASHBOARD_HOST}:{config.DASHBOARD_PORT}")

    # Initial allowlist enforcement
    ensure_allowlist(nacl, state)
    
    # Start additional monitoring services
    if cross_vpc_monitor and not args.once:
        cross_vpc_monitor.start_cross_vpc_monitoring()
        log_info("Started cross-VPC monitoring")
    
    if dynamic_discovery and not args.once:
        dynamic_discovery.start_dynamic_discovery(interval=args.discovery_interval)
        log_info(f"Started dynamic service discovery (interval: {args.discovery_interval}s)")
    
    if cloudwatch_integration and not args.once:
        cloudwatch_integration.start_metric_publishing()
        log_info("Started CloudWatch metric publishing")

    try:
        if args.legacy:
            # Legacy detection loop
            run_legacy_detection(detector, state, nacl, args.once)
        else:
            # Hybrid real-time detection
            run_hybrid_detection(hybrid_detector, state, nacl, args.once)
    
    except KeyboardInterrupt:
        log_info("Shutdown requested by user")
    except Exception as e:
        log_error(f"Detection system error: {e}")
    finally:
        # Cleanup
        log_info("Shutting down DDoS Guard...")
        
        if cross_vpc_monitor:
            cross_vpc_monitor.stop_cross_vpc_monitoring()
            
        if dynamic_discovery:
            dynamic_discovery.stop_dynamic_discovery()
            
        if cloudwatch_integration:
            cloudwatch_integration.stop_metric_publishing()
            
        if hybrid_detector:
            hybrid_detector.stop()
            
        if hasattr(nacl, 'stop_batch_processor'):
            nacl.stop_batch_processor()
            
        log_info("DDoS Guard stopped")


if __name__ == "__main__":
    main()
