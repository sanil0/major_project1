from __future__ import annotations

import boto3
import time
import json
import threading
from typing import Dict, List, Optional, Any, Union
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.exceptions import ClientError

from .utils import log_info, log_warn, log_error, SharedState
from .multi_target_config import TargetWebApp, MultiTargetConfigManager
from .cross_vpc_monitor import CrossVPCMonitor
from .dynamic_discovery import DynamicTargetDiscovery, DiscoveredService


@dataclass
class CloudWatchMetric:
    """Represents a CloudWatch metric"""
    namespace: str
    metric_name: str
    value: Union[int, float]
    unit: str = "Count"
    dimensions: Dict[str, str] = field(default_factory=dict)
    timestamp: Optional[datetime] = None


@dataclass
class CloudWatchAlarm:
    """Represents a CloudWatch alarm configuration"""
    name: str
    description: str
    metric_namespace: str
    metric_name: str
    statistic: str = "Sum"
    period: int = 300  # 5 minutes
    evaluation_periods: int = 2
    threshold: float = 100.0
    comparison_operator: str = "GreaterThanThreshold"
    dimensions: Dict[str, str] = field(default_factory=dict)
    alarm_actions: List[str] = field(default_factory=list)
    treat_missing_data: str = "notBreaching"


@dataclass
class MetricFilter:
    """CloudWatch Logs metric filter for custom metrics"""
    name: str
    log_group: str
    filter_pattern: str
    metric_namespace: str
    metric_name: str
    metric_value: str = "1"
    default_value: Optional[float] = None


class CloudWatchIntegration:
    """
    Comprehensive CloudWatch integration for DDoS monitoring system
    Handles custom metrics, alarms, dashboards, and log-based monitoring
    """
    
    def __init__(self, 
                 config_manager: MultiTargetConfigManager,
                 shared_state: SharedState,
                 cross_vpc_monitor: CrossVPCMonitor = None,
                 dynamic_discovery: DynamicTargetDiscovery = None):
        self.config_manager = config_manager
        self.shared_state = shared_state
        self.cross_vpc_monitor = cross_vpc_monitor
        self.dynamic_discovery = dynamic_discovery
        
        # CloudWatch clients per region
        self.cloudwatch_clients: Dict[str, boto3.client] = {}
        self.logs_clients: Dict[str, boto3.client] = {}
        
        # Metrics and alarms
        self.custom_metrics: List[CloudWatchMetric] = []
        self.active_alarms: Dict[str, CloudWatchAlarm] = {}
        self.metric_filters: Dict[str, MetricFilter] = {}
        
        # Publishing control
        self.metric_publishing_thread: Optional[threading.Thread] = None
        self.stop_publishing = threading.Event()
        self.publishing_interval = 60  # 1 minute
        
        # Configuration
        self.metric_namespace = "DDoSGuard/Protection"
        self.dashboard_name = "DDoSGuard-MultiTarget-Dashboard"
        
        # Initialize default metrics and alarms
        self._initialize_default_configuration()
    
    def _initialize_default_configuration(self) -> None:
        """Initialize default CloudWatch configuration"""
        # Default metric filters for common attack patterns
        default_filters = [
            MetricFilter(
                name="HighConnectionRate",
                log_group="",  # Will be set per target
                filter_pattern='[timestamp, account, eni, source, destination, srcport, destport, protocol, packets, bytes, windowstart, windowend, action, flowlogstatus] | filter packets > 100 and action = "ACCEPT"',
                metric_namespace=self.metric_namespace,
                metric_name="HighConnectionRate",
                metric_value="$packets"
            ),
            MetricFilter(
                name="SuspiciousTrafficSpikes",
                log_group="",
                filter_pattern='[timestamp, account, eni, source, destination, srcport, destport, protocol, packets, bytes, windowstart, windowend, action, flowlogstatus] | filter bytes > 1000000',
                metric_namespace=self.metric_namespace,
                metric_name="SuspiciousTrafficSpikes",
                metric_value="$bytes"
            ),
            MetricFilter(
                name="BlockedConnections",
                log_group="",
                filter_pattern='[timestamp, account, eni, source, destination, srcport, destport, protocol, packets, bytes, windowstart, windowend, action, flowlogstatus] | filter action = "REJECT"',
                metric_namespace=self.metric_namespace,
                metric_name="BlockedConnections"
            )
        ]
        
        for filter_config in default_filters:
            self.metric_filters[filter_config.name] = filter_config
        
        log_info(f"Initialized {len(default_filters)} default metric filters")
    
    def _get_cloudwatch_client(self, region: str, account_session: boto3.Session = None) -> boto3.client:
        """Get or create CloudWatch client for a specific region"""
        client_key = f"{region}-{id(account_session) if account_session else 'default'}"
        
        if client_key not in self.cloudwatch_clients:
            session = account_session or boto3.Session()
            self.cloudwatch_clients[client_key] = session.client("cloudwatch", region_name=region)
        
        return self.cloudwatch_clients[client_key]
    
    def _get_logs_client(self, region: str, account_session: boto3.Session = None) -> boto3.client:
        """Get or create CloudWatch Logs client for a specific region"""
        client_key = f"{region}-{id(account_session) if account_session else 'default'}"
        
        if client_key not in self.logs_clients:
            session = account_session or boto3.Session()
            self.logs_clients[client_key] = session.client("logs", region_name=region)
        
        return self.logs_clients[client_key]
    
    def start_metric_publishing(self, interval: int = 60) -> None:
        """Start publishing custom metrics to CloudWatch"""
        if self.metric_publishing_thread and self.metric_publishing_thread.is_alive():
            log_warn("Metric publishing already running")
            return
        
        self.publishing_interval = interval
        self.stop_publishing.clear()
        
        self.metric_publishing_thread = threading.Thread(
            target=self._metric_publishing_worker,
            daemon=True,
            name="CloudWatch-MetricPublisher"
        )
        self.metric_publishing_thread.start()
        
        log_info(f"Started CloudWatch metric publishing (interval: {interval}s)")
    
    def stop_metric_publishing(self) -> None:
        """Stop publishing custom metrics"""
        if not self.metric_publishing_thread:
            return
        
        self.stop_publishing.set()
        if self.metric_publishing_thread.is_alive():
            self.metric_publishing_thread.join(timeout=10)
        
        log_info("Stopped CloudWatch metric publishing")
    
    def _metric_publishing_worker(self) -> None:
        """Worker thread for publishing metrics to CloudWatch"""
        while not self.stop_publishing.is_set():
            try:
                # Collect current metrics from shared state
                metrics = self._collect_current_metrics()
                
                # Publish metrics to CloudWatch
                if metrics:
                    self._publish_metrics_batch(metrics)
                
                # Collect metrics from discovered services
                if self.dynamic_discovery:
                    discovery_metrics = self._collect_discovery_metrics()
                    if discovery_metrics:
                        self._publish_metrics_batch(discovery_metrics)
                
                log_info(f"Published {len(metrics)} metrics to CloudWatch")
                
            except Exception as e:
                log_error(f"Error in metric publishing worker: {e}")
            
            # Wait for next publishing cycle
            if self.stop_publishing.wait(timeout=self.publishing_interval):
                break
    
    def _collect_current_metrics(self) -> List[CloudWatchMetric]:
        """Collect current system metrics"""
        metrics = []
        current_time = datetime.now(timezone.utc)
        
        with self.shared_state.lock:
            # Active blocks metric
            metrics.append(CloudWatchMetric(
                namespace=self.metric_namespace,
                metric_name="ActiveBlocks",
                value=len(self.shared_state.blocked),
                unit="Count",
                timestamp=current_time
            ))
            
            # Threats detected
            metrics.append(CloudWatchMetric(
                namespace=self.metric_namespace,
                metric_name="ThreatsDetected",
                value=self.shared_state.metrics.get("threats_detected", 0),
                unit="Count",
                timestamp=current_time
            ))
            
            # Detection cycles
            metrics.append(CloudWatchMetric(
                namespace=self.metric_namespace,
                metric_name="DetectionCycles",
                value=self.shared_state.metrics.get("detection_cycles", 0),
                unit="Count",
                timestamp=current_time
            ))
        
        # Per-target metrics
        for target in self.config_manager.get_enabled_targets():
            target_dimensions = {
                "TargetName": target.name,
                "InstanceId": target.instance_id,
                "Region": target.region,
                "VPC": target.vpc_id
            }
            
            # Target-specific blocked IPs
            target_blocks = sum(1 for ip, record in self.shared_state.blocked.items() 
                              if self._is_ip_targeting_instance(ip, target.instance_id))
            
            metrics.append(CloudWatchMetric(
                namespace=self.metric_namespace,
                metric_name="TargetBlocks",
                value=target_blocks,
                unit="Count",
                dimensions=target_dimensions,
                timestamp=current_time
            ))
        
        return metrics
    
    def _collect_discovery_metrics(self) -> List[CloudWatchMetric]:
        """Collect metrics from dynamic service discovery"""
        metrics = []
        current_time = datetime.now(timezone.utc)
        
        if not self.dynamic_discovery:
            return metrics
        
        discovery_stats = self.dynamic_discovery.get_discovery_statistics()
        
        # Overall discovery metrics
        metrics.append(CloudWatchMetric(
            namespace=f"{self.metric_namespace}/Discovery",
            metric_name="DiscoveredServices",
            value=discovery_stats["total_discovered"],
            unit="Count",
            timestamp=current_time
        ))
        
        metrics.append(CloudWatchMetric(
            namespace=f"{self.metric_namespace}/Discovery",
            metric_name="AutoMonitoredServices",
            value=discovery_stats["auto_monitored"],
            unit="Count",
            timestamp=current_time
        ))
        
        # Per-region discovery metrics
        for region, count in discovery_stats["services_by_region"].items():
            metrics.append(CloudWatchMetric(
                namespace=f"{self.metric_namespace}/Discovery",
                metric_name="ServicesByRegion",
                value=count,
                unit="Count",
                dimensions={"Region": region},
                timestamp=current_time
            ))
        
        # Per-service-type metrics
        for service_type, count in discovery_stats["services_by_type"].items():
            metrics.append(CloudWatchMetric(
                namespace=f"{self.metric_namespace}/Discovery",
                metric_name="ServicesByType",
                value=count,
                unit="Count",
                dimensions={"ServiceType": service_type},
                timestamp=current_time
            ))
        
        return metrics
    
    def _is_ip_targeting_instance(self, ip: str, instance_id: str) -> bool:
        """Check if a blocked IP was targeting a specific instance"""
        # This would require looking at flow logs or threat correlation data
        # For now, return a simple heuristic
        return True  # Simplified for demonstration
    
    def _publish_metrics_batch(self, metrics: List[CloudWatchMetric]) -> None:
        """Publish a batch of metrics to CloudWatch"""
        if not metrics:
            return
        
        # Group metrics by region
        metrics_by_region = {}
        for metric in metrics:
            # Default to us-east-1 if no region specified in dimensions
            region = metric.dimensions.get("Region", "us-east-1")
            if region not in metrics_by_region:
                metrics_by_region[region] = []
            metrics_by_region[region].append(metric)
        
        # Publish to each region
        for region, region_metrics in metrics_by_region.items():
            try:
                self._publish_metrics_to_region(region_metrics, region)
            except Exception as e:
                log_error(f"Failed to publish metrics to region {region}: {e}")
    
    def _publish_metrics_to_region(self, metrics: List[CloudWatchMetric], region: str) -> None:
        """Publish metrics to a specific region"""
        try:
            cloudwatch = self._get_cloudwatch_client(region)
            
            # CloudWatch allows max 20 metrics per put_metric_data call
            for i in range(0, len(metrics), 20):
                batch = metrics[i:i+20]
                
                metric_data = []
                for metric in batch:
                    metric_entry = {
                        "MetricName": metric.metric_name,
                        "Value": metric.value,
                        "Unit": metric.unit
                    }
                    
                    if metric.dimensions:
                        metric_entry["Dimensions"] = [
                            {"Name": name, "Value": value}
                            for name, value in metric.dimensions.items()
                        ]
                    
                    if metric.timestamp:
                        metric_entry["Timestamp"] = metric.timestamp
                    
                    metric_data.append(metric_entry)
                
                cloudwatch.put_metric_data(
                    Namespace=batch[0].namespace,
                    MetricData=metric_data
                )
        
        except Exception as e:
            log_error(f"Error publishing metrics to region {region}: {e}")
            raise
    
    def create_alarm(self, alarm: CloudWatchAlarm, region: str = "us-east-1") -> bool:
        """Create a CloudWatch alarm"""
        try:
            cloudwatch = self._get_cloudwatch_client(region)
            
            alarm_kwargs = {
                "AlarmName": alarm.name,
                "AlarmDescription": alarm.description,
                "MetricName": alarm.metric_name,
                "Namespace": alarm.metric_namespace,
                "Statistic": alarm.statistic,
                "Period": alarm.period,
                "EvaluationPeriods": alarm.evaluation_periods,
                "Threshold": alarm.threshold,
                "ComparisonOperator": alarm.comparison_operator,
                "TreatMissingData": alarm.treat_missing_data
            }
            
            if alarm.dimensions:
                alarm_kwargs["Dimensions"] = [
                    {"Name": name, "Value": value}
                    for name, value in alarm.dimensions.items()
                ]
            
            if alarm.alarm_actions:
                alarm_kwargs["AlarmActions"] = alarm.alarm_actions
            
            cloudwatch.put_metric_alarm(**alarm_kwargs)
            
            self.active_alarms[f"{region}-{alarm.name}"] = alarm
            log_info(f"Created CloudWatch alarm: {alarm.name} in {region}")
            return True
            
        except Exception as e:
            log_error(f"Failed to create alarm {alarm.name}: {e}")
            return False
    
    def create_default_alarms(self, targets: List[TargetWebApp] = None) -> List[str]:
        """Create default alarms for DDoS protection"""
        created_alarms = []
        
        targets = targets or self.config_manager.get_enabled_targets()
        
        # Global alarms
        global_alarms = [
            CloudWatchAlarm(
                name="DDoSGuard-HighThreatCount",
                description="High number of threats detected",
                metric_namespace=self.metric_namespace,
                metric_name="ThreatsDetected",
                threshold=10.0,
                evaluation_periods=2,
                period=300
            ),
            CloudWatchAlarm(
                name="DDoSGuard-ExcessiveBlocks",
                description="Too many IPs blocked - possible false positives",
                metric_namespace=self.metric_namespace,
                metric_name="ActiveBlocks",
                threshold=100.0,
                evaluation_periods=3,
                period=300
            )
        ]
        
        # Create global alarms in primary region
        primary_region = "us-east-1"
        if targets:
            primary_region = targets[0].region
        
        for alarm in global_alarms:
            if self.create_alarm(alarm, primary_region):
                created_alarms.append(f"{primary_region}-{alarm.name}")
        
        # Per-target alarms
        for target in targets:
            target_alarms = [
                CloudWatchAlarm(
                    name=f"DDoSGuard-{target.name}-TargetBlocks",
                    description=f"High number of blocks for {target.name}",
                    metric_namespace=self.metric_namespace,
                    metric_name="TargetBlocks",
                    threshold=50.0,
                    evaluation_periods=2,
                    period=300,
                    dimensions={
                        "TargetName": target.name,
                        "InstanceId": target.instance_id,
                        "Region": target.region
                    }
                )
            ]
            
            for alarm in target_alarms:
                if self.create_alarm(alarm, target.region):
                    created_alarms.append(f"{target.region}-{alarm.name}")
        
        log_info(f"Created {len(created_alarms)} default CloudWatch alarms")
        return created_alarms
    
    def create_metric_filters(self, targets: List[TargetWebApp] = None) -> List[str]:
        """Create CloudWatch Logs metric filters for flow logs analysis"""
        created_filters = []
        
        targets = targets or self.config_manager.get_enabled_targets()
        
        for target in targets:
            # Find flow logs group for this target's VPC
            flow_logs_group = self._find_flow_logs_group(target.vpc_id, target.region)
            
            if not flow_logs_group:
                log_warn(f"No flow logs group found for target {target.name}")
                continue
            
            # Create metric filters for this target
            for filter_name, filter_template in self.metric_filters.items():
                filter_config = MetricFilter(
                    name=f"{filter_name}-{target.name}",
                    log_group=flow_logs_group,
                    filter_pattern=filter_template.filter_pattern,
                    metric_namespace=filter_template.metric_namespace,
                    metric_name=f"{filter_template.metric_name}-{target.name}",
                    metric_value=filter_template.metric_value,
                    default_value=filter_template.default_value
                )
                
                if self._create_metric_filter(filter_config, target.region):
                    created_filters.append(f"{target.region}-{filter_config.name}")
        
        log_info(f"Created {len(created_filters)} metric filters")
        return created_filters
    
    def _find_flow_logs_group(self, vpc_id: str, region: str) -> Optional[str]:
        """Find the CloudWatch Logs group for VPC Flow Logs"""
        try:
            session = boto3.Session()  # Could be enhanced to use cross-account sessions
            ec2 = session.client("ec2", region_name=region)
            
            response = ec2.describe_flow_logs(
                Filters=[
                    {"Name": "resource-id", "Values": [vpc_id]},
                    {"Name": "log-destination-type", "Values": ["cloud-watch-logs"]}
                ]
            )
            
            for flow_log in response["FlowLogs"]:
                if flow_log.get("LogDestination"):
                    log_destination = flow_log["LogDestination"]
                    if ":log-group:" in log_destination:
                        return log_destination.split(":log-group:")[1].split(":")[0]
            
            return None
            
        except Exception as e:
            log_error(f"Error finding flow logs group for VPC {vpc_id}: {e}")
            return None
    
    def _create_metric_filter(self, filter_config: MetricFilter, region: str) -> bool:
        """Create a CloudWatch Logs metric filter"""
        try:
            logs_client = self._get_logs_client(region)
            
            metric_transformations = [{
                "metricName": filter_config.metric_name,
                "metricNamespace": filter_config.metric_namespace,
                "metricValue": filter_config.metric_value
            }]
            
            if filter_config.default_value is not None:
                metric_transformations[0]["defaultValue"] = filter_config.default_value
            
            logs_client.put_metric_filter(
                logGroupName=filter_config.log_group,
                filterName=filter_config.name,
                filterPattern=filter_config.filter_pattern,
                metricTransformations=metric_transformations
            )
            
            log_info(f"Created metric filter: {filter_config.name}")
            return True
            
        except Exception as e:
            log_error(f"Failed to create metric filter {filter_config.name}: {e}")
            return False
    
    def create_dashboard(self, dashboard_name: str = None) -> bool:
        """Create a comprehensive CloudWatch dashboard"""
        dashboard_name = dashboard_name or self.dashboard_name
        
        try:
            # Build dashboard body
            dashboard_body = self._build_dashboard_body()
            
            # Create dashboard in primary region
            primary_region = "us-east-1"
            targets = self.config_manager.get_enabled_targets()
            if targets:
                primary_region = targets[0].region
            
            cloudwatch = self._get_cloudwatch_client(primary_region)
            
            cloudwatch.put_dashboard(
                DashboardName=dashboard_name,
                DashboardBody=json.dumps(dashboard_body)
            )
            
            log_info(f"Created CloudWatch dashboard: {dashboard_name}")
            return True
            
        except Exception as e:
            log_error(f"Failed to create dashboard: {e}")
            return False
    
    def _build_dashboard_body(self) -> Dict[str, Any]:
        """Build the dashboard configuration"""
        widgets = []
        
        # Overview metrics
        widgets.append({
            "type": "metric",
            "x": 0, "y": 0,
            "width": 12, "height": 6,
            "properties": {
                "metrics": [
                    [self.metric_namespace, "ActiveBlocks"],
                    [self.metric_namespace, "ThreatsDetected"],
                    [f"{self.metric_namespace}/Discovery", "DiscoveredServices"]
                ],
                "period": 300,
                "stat": "Sum",
                "region": "us-east-1",
                "title": "DDoS Protection Overview"
            }
        })
        
        # Per-target metrics
        targets = self.config_manager.get_enabled_targets()
        y_offset = 6
        
        for i, target in enumerate(targets):
            if i % 2 == 0:  # New row every 2 targets
                x_pos = 0
                if i > 0:
                    y_offset += 6
            else:
                x_pos = 12
            
            widgets.append({
                "type": "metric",
                "x": x_pos, "y": y_offset,
                "width": 12, "height": 6,
                "properties": {
                    "metrics": [
                        [self.metric_namespace, "TargetBlocks", "TargetName", target.name, "InstanceId", target.instance_id]
                    ],
                    "period": 300,
                    "stat": "Sum",
                    "region": target.region,
                    "title": f"Blocks for {target.name}"
                }
            })
        
        # Service discovery metrics
        if self.dynamic_discovery:
            y_offset += 6
            widgets.append({
                "type": "metric",
                "x": 0, "y": y_offset,
                "width": 24, "height": 6,
                "properties": {
                    "metrics": [
                        [f"{self.metric_namespace}/Discovery", "ServicesByType", "ServiceType", "ec2"],
                        [f"{self.metric_namespace}/Discovery", "ServicesByType", "ServiceType", "ecs"],
                        [f"{self.metric_namespace}/Discovery", "ServicesByType", "ServiceType", "load_balancer"]
                    ],
                    "period": 300,
                    "stat": "Average",
                    "region": "us-east-1",
                    "title": "Discovered Services by Type"
                }
            })
        
        return {"widgets": widgets}
    
    def query_metrics(self, 
                     metric_name: str,
                     namespace: str = None,
                     start_time: datetime = None,
                     end_time: datetime = None,
                     region: str = "us-east-1",
                     dimensions: Dict[str, str] = None) -> List[Dict[str, Any]]:
        """Query CloudWatch metrics"""
        try:
            namespace = namespace or self.metric_namespace
            end_time = end_time or datetime.now(timezone.utc)
            start_time = start_time or (end_time - timedelta(hours=1))
            
            cloudwatch = self._get_cloudwatch_client(region)
            
            query_kwargs = {
                "MetricName": metric_name,
                "Namespace": namespace,
                "StartTime": start_time,
                "EndTime": end_time,
                "Period": 300,
                "Statistics": ["Sum", "Average", "Maximum"]
            }
            
            if dimensions:
                query_kwargs["Dimensions"] = [
                    {"Name": name, "Value": value}
                    for name, value in dimensions.items()
                ]
            
            response = cloudwatch.get_metric_statistics(**query_kwargs)
            
            # Sort by timestamp
            datapoints = sorted(response["Datapoints"], key=lambda x: x["Timestamp"])
            
            return datapoints
            
        except Exception as e:
            log_error(f"Error querying metrics: {e}")
            return []
    
    def get_alarm_history(self, alarm_name: str, region: str = "us-east-1", max_records: int = 10) -> List[Dict[str, Any]]:
        """Get CloudWatch alarm history"""
        try:
            cloudwatch = self._get_cloudwatch_client(region)
            
            response = cloudwatch.describe_alarm_history(
                AlarmName=alarm_name,
                MaxRecords=max_records
            )
            
            return response.get("AlarmHistoryItems", [])
            
        except Exception as e:
            log_error(f"Error getting alarm history: {e}")
            return []
    
    def setup_cross_account_monitoring(self) -> None:
        """Set up CloudWatch monitoring across multiple AWS accounts"""
        if not self.cross_vpc_monitor:
            log_warn("Cross-VPC monitor not available for cross-account setup")
            return
        
        log_info("Setting up cross-account CloudWatch monitoring...")
        
        # Create metric filters and alarms for each cross-account VPC
        for target in self.cross_vpc_monitor.get_vpc_targets():
            if not target.web_apps:
                continue
            
            # Get cross-account session
            session = None
            if target.account_id in self.cross_vpc_monitor.aws_accounts:
                session = self.cross_vpc_monitor._get_cross_account_session(target.account_id)
            
            if not session:
                log_warn(f"No cross-account session available for {target.account_id}")
                continue
            
            # Create clients for this account
            cloudwatch = session.client("cloudwatch", region_name=target.region)
            logs_client = session.client("logs", region_name=target.region)
            
            # Create metrics and alarms for web apps in this VPC
            for web_app in target.web_apps:
                try:
                    self._setup_cross_account_target_monitoring(
                        web_app, target, cloudwatch, logs_client
                    )
                except Exception as e:
                    log_error(f"Failed to setup monitoring for {web_app.name}: {e}")
        
        log_info("Cross-account CloudWatch monitoring setup completed")
    
    def _setup_cross_account_target_monitoring(self, 
                                             web_app: TargetWebApp,
                                             vpc_target,
                                             cloudwatch_client,
                                             logs_client) -> None:
        """Set up monitoring for a specific cross-account target"""
        # Create custom metrics for this target
        target_namespace = f"{self.metric_namespace}/CrossAccount"
        
        # Create alarm for high connection rate to this target
        alarm = CloudWatchAlarm(
            name=f"CrossAccount-HighConnections-{web_app.name}",
            description=f"High connection rate detected for {web_app.name}",
            metric_namespace=target_namespace,
            metric_name="ConnectionRate",
            threshold=500.0,
            dimensions={
                "TargetName": web_app.name,
                "AccountId": vpc_target.account_id,
                "VPC": vpc_target.vpc_id
            }
        )
        
        # Create the alarm in the target account
        try:
            alarm_kwargs = {
                "AlarmName": alarm.name,
                "AlarmDescription": alarm.description,
                "MetricName": alarm.metric_name,
                "Namespace": alarm.metric_namespace,
                "Statistic": alarm.statistic,
                "Period": alarm.period,
                "EvaluationPeriods": alarm.evaluation_periods,
                "Threshold": alarm.threshold,
                "ComparisonOperator": alarm.comparison_operator,
                "Dimensions": [
                    {"Name": name, "Value": value}
                    for name, value in alarm.dimensions.items()
                ]
            }
            
            cloudwatch_client.put_metric_alarm(**alarm_kwargs)
            log_info(f"Created cross-account alarm: {alarm.name}")
            
        except Exception as e:
            log_error(f"Failed to create cross-account alarm: {e}")
    
    def get_monitoring_summary(self) -> Dict[str, Any]:
        """Get comprehensive monitoring summary"""
        summary = {
            "metric_publishing_active": (
                self.metric_publishing_thread and 
                self.metric_publishing_thread.is_alive()
            ),
            "publishing_interval": self.publishing_interval,
            "active_alarms": len(self.active_alarms),
            "metric_filters": len(self.metric_filters),
            "monitored_regions": len(set(
                target.region for target in self.config_manager.get_enabled_targets()
            )),
            "cloudwatch_clients": len(self.cloudwatch_clients),
            "logs_clients": len(self.logs_clients),
            "dashboard_name": self.dashboard_name,
            "metric_namespace": self.metric_namespace
        }
        
        # Add cross-account info if available
        if self.cross_vpc_monitor:
            summary["cross_account_monitoring"] = {
                "accounts_configured": len(self.cross_vpc_monitor.aws_accounts),
                "vpc_targets": len(self.cross_vpc_monitor.get_vpc_targets())
            }
        
        # Add discovery info if available
        if self.dynamic_discovery:
            discovery_stats = self.dynamic_discovery.get_discovery_statistics()
            summary["service_discovery"] = {
                "discovered_services": discovery_stats["total_discovered"],
                "auto_monitored": discovery_stats["auto_monitored"]
            }
        
        return summary
