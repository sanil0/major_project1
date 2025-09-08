from __future__ import annotations

import boto3
import time
import json
import threading
from typing import Dict, List, Optional, Set, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from botocore.exceptions import ClientError

from .utils import log_info, log_warn, log_error
from .multi_target_config import TargetWebApp, MultiTargetConfigManager
from .cross_vpc_monitor import CrossVPCMonitor, AWSAccount


@dataclass
class ServiceDiscoveryRule:
    """Rule for discovering services automatically"""
    name: str
    description: str
    filters: Dict[str, Any]
    tags: Dict[str, str] = field(default_factory=dict)
    ports: List[int] = field(default_factory=lambda: [80, 443])
    enabled: bool = True
    priority: int = 1
    
    # Service type detection
    service_indicators: List[str] = field(default_factory=list)  # Tag values or names to look for
    security_group_ports: List[int] = field(default_factory=list)
    load_balancer_integration: bool = False
    
    # Auto-configuration
    auto_enable_monitoring: bool = False
    custom_thresholds: Optional[Dict[str, int]] = None


@dataclass
class DiscoveredService:
    """Represents a discovered service that can be monitored"""
    instance_id: str
    name: str
    private_ip: str
    public_ip: str
    vpc_id: str
    region: str
    account_id: str
    service_type: str
    ports: List[int]
    tags: Dict[str, str]
    discovery_rule: str
    discovered_at: datetime
    confidence_score: float = 0.8
    
    # Additional metadata
    availability_zone: str = ""
    subnet_id: str = ""
    security_groups: List[str] = field(default_factory=list)
    load_balancers: List[str] = field(default_factory=list)
    auto_scaling_group: Optional[str] = None


class DynamicTargetDiscovery:
    """
    Automatically discovers and tracks web services across AWS environments
    Supports ECS, EC2, Lambda, Load Balancers, and other service types
    """
    
    def __init__(self, config_manager: MultiTargetConfigManager, cross_vpc_monitor: CrossVPCMonitor = None):
        self.config_manager = config_manager
        self.cross_vpc_monitor = cross_vpc_monitor
        
        # Discovery state
        self.discovery_rules: Dict[str, ServiceDiscoveryRule] = {}
        self.discovered_services: Dict[str, DiscoveredService] = {}
        self.monitored_services: Set[str] = set()
        
        # Discovery threads and control
        self.discovery_threads: Dict[str, threading.Thread] = {}
        self.stop_discovery = threading.Event()
        self.discovery_interval = 300  # 5 minutes
        
        # Callbacks for when new services are discovered
        self.discovery_callbacks: List[Callable[[DiscoveredService], None]] = []
        
        # Load default discovery rules
        self._load_default_discovery_rules()
    
    def _load_default_discovery_rules(self) -> None:
        """Load default service discovery rules"""
        default_rules = [
            ServiceDiscoveryRule(
                name="WebApplications",
                description="Web applications and APIs",
                filters={
                    "instance-state-name": ["running"],
                    "tag:Type": ["web", "webapp", "api", "application"]
                },
                service_indicators=["web", "api", "app", "frontend", "backend"],
                security_group_ports=[80, 443, 8080, 8443],
                ports=[80, 443],
                auto_enable_monitoring=True,
                priority=1
            ),
            ServiceDiscoveryRule(
                name="LoadBalancedServices",
                description="Services behind load balancers",
                filters={
                    "instance-state-name": ["running"]
                },
                service_indicators=["elb", "alb", "nlb", "lb"],
                load_balancer_integration=True,
                ports=[80, 443],
                auto_enable_monitoring=True,
                priority=2
            ),
            ServiceDiscoveryRule(
                name="DatabaseServices",
                description="Database and cache servers",
                filters={
                    "instance-state-name": ["running"],
                    "tag:Type": ["database", "db", "cache", "redis", "mongodb"]
                },
                service_indicators=["db", "database", "mysql", "postgres", "redis", "mongo"],
                ports=[3306, 5432, 6379, 27017],
                auto_enable_monitoring=False,  # Usually internal
                priority=3
            ),
            ServiceDiscoveryRule(
                name="MicroservicesECS",
                description="ECS-based microservices",
                filters={
                    "tag:Environment": ["production", "staging"],
                    "tag:Service": ["*"]
                },
                service_indicators=["service", "microservice", "container"],
                ports=[80, 443, 8080],
                auto_enable_monitoring=True,
                priority=1
            )
        ]
        
        for rule in default_rules:
            self.discovery_rules[rule.name] = rule
        
        log_info(f"Loaded {len(default_rules)} default discovery rules")
    
    def add_discovery_rule(self, rule: ServiceDiscoveryRule) -> None:
        """Add a custom discovery rule"""
        self.discovery_rules[rule.name] = rule
        log_info(f"Added discovery rule: {rule.name}")
    
    def remove_discovery_rule(self, rule_name: str) -> bool:
        """Remove a discovery rule"""
        if rule_name in self.discovery_rules:
            del self.discovery_rules[rule_name]
            log_info(f"Removed discovery rule: {rule_name}")
            return True
        return False
    
    def add_discovery_callback(self, callback: Callable[[DiscoveredService], None]) -> None:
        """Add a callback function to be called when new services are discovered"""
        self.discovery_callbacks.append(callback)
    
    def start_dynamic_discovery(self, regions: List[str] = None, interval: int = 300) -> None:
        """Start dynamic service discovery across specified regions"""
        log_info("Starting dynamic target discovery...")
        
        self.discovery_interval = interval
        self.stop_discovery.clear()
        
        # Determine regions to monitor
        regions_to_monitor = regions or self._get_regions_to_monitor()
        
        for region in regions_to_monitor:
            thread = threading.Thread(
                target=self._discovery_worker,
                args=(region,),
                daemon=True,
                name=f"Discovery-{region}"
            )
            thread.start()
            self.discovery_threads[region] = thread
            log_info(f"Started discovery thread for region {region}")
        
        log_info(f"Dynamic discovery started for {len(regions_to_monitor)} regions")
    
    def stop_dynamic_discovery(self) -> None:
        """Stop dynamic service discovery"""
        log_info("Stopping dynamic target discovery...")
        
        self.stop_discovery.set()
        
        # Wait for all threads to finish
        for region, thread in self.discovery_threads.items():
            thread.join(timeout=10)
            log_info(f"Stopped discovery thread for region {region}")
        
        self.discovery_threads.clear()
        log_info("Dynamic discovery stopped")
    
    def _get_regions_to_monitor(self) -> List[str]:
        """Get list of regions to monitor based on existing configuration"""
        regions = set()
        
        # Get regions from config manager
        for region_name in self.config_manager.regions.keys():
            regions.add(region_name)
        
        # Get regions from cross-VPC monitor if available
        if self.cross_vpc_monitor:
            for target in self.cross_vpc_monitor.get_vpc_targets():
                regions.add(target.region)
        
        # Default regions if none configured
        if not regions:
            regions = {"us-east-1", "us-west-2"}
        
        return list(regions)
    
    def _discovery_worker(self, region: str) -> None:
        """Worker thread for discovering services in a specific region"""
        while not self.stop_discovery.is_set():
            try:
                log_info(f"Running service discovery for region {region}")
                
                # Discover EC2 instances
                self._discover_ec2_services(region)
                
                # Discover ECS services
                self._discover_ecs_services(region)
                
                # Discover Load Balancers
                self._discover_load_balancer_services(region)
                
                # Discover Lambda functions (if they have HTTP triggers)
                self._discover_lambda_services(region)
                
                log_info(f"Discovery cycle completed for region {region}. "
                        f"Total discovered services: {len(self.discovered_services)}")
                
            except Exception as e:
                log_error(f"Error during discovery in region {region}: {e}")
            
            # Wait for next discovery cycle
            if self.stop_discovery.wait(timeout=self.discovery_interval):
                break
    
    def _discover_ec2_services(self, region: str) -> None:
        """Discover EC2-based services"""
        try:
            # Try cross-account sessions first, then default session
            sessions_to_try = []
            
            if self.cross_vpc_monitor:
                for account_id in self.cross_vpc_monitor.aws_accounts:
                    session = self.cross_vpc_monitor._get_cross_account_session(account_id)
                    if session:
                        sessions_to_try.append((session, account_id))
            
            # Add default session for current account
            sessions_to_try.append((boto3.Session(), self._get_current_account_id() or "current"))
            
            for session, account_id in sessions_to_try:
                self._discover_ec2_services_in_account(session, region, account_id)
                
        except Exception as e:
            log_error(f"Error discovering EC2 services in region {region}: {e}")
    
    def _discover_ec2_services_in_account(self, session: boto3.Session, region: str, account_id: str) -> None:
        """Discover EC2 services in a specific account"""
        try:
            ec2 = session.client("ec2", region_name=region)
            
            for rule in self.discovery_rules.values():
                if not rule.enabled:
                    continue
                
                # Convert rule filters to EC2 filters
                ec2_filters = []
                for key, values in rule.filters.items():
                    if isinstance(values, list):
                        ec2_filters.append({"Name": key, "Values": values})
                    else:
                        ec2_filters.append({"Name": key, "Values": [values]})
                
                # Discover instances matching this rule
                response = ec2.describe_instances(Filters=ec2_filters)
                
                for reservation in response["Reservations"]:
                    for instance in reservation["Instances"]:
                        service = self._create_discovered_service_from_ec2(
                            instance, region, account_id, rule
                        )
                        
                        if service and self._is_valid_service(service, rule):
                            service_key = f"{account_id}-{region}-{service.instance_id}"
                            
                            # Check if this is a new discovery
                            is_new = service_key not in self.discovered_services
                            
                            self.discovered_services[service_key] = service
                            
                            if is_new:
                                log_info(f"Discovered new service: {service.name} ({service.instance_id})")
                                self._handle_new_service_discovery(service)
                
        except Exception as e:
            log_error(f"Error discovering EC2 services in account {account_id}, region {region}: {e}")
    
    def _discover_ecs_services(self, region: str) -> None:
        """Discover ECS-based services"""
        try:
            sessions_to_try = []
            
            if self.cross_vpc_monitor:
                for account_id in self.cross_vpc_monitor.aws_accounts:
                    session = self.cross_vpc_monitor._get_cross_account_session(account_id)
                    if session:
                        sessions_to_try.append((session, account_id))
            
            sessions_to_try.append((boto3.Session(), self._get_current_account_id() or "current"))
            
            for session, account_id in sessions_to_try:
                self._discover_ecs_services_in_account(session, region, account_id)
                
        except Exception as e:
            log_error(f"Error discovering ECS services in region {region}: {e}")
    
    def _discover_ecs_services_in_account(self, session: boto3.Session, region: str, account_id: str) -> None:
        """Discover ECS services in a specific account"""
        try:
            ecs = session.client("ecs", region_name=region)
            
            # Get ECS clusters
            clusters_response = ecs.list_clusters()
            
            for cluster_arn in clusters_response["clusterArns"]:
                # Get services in this cluster
                services_response = ecs.list_services(cluster=cluster_arn)
                
                if not services_response["serviceArns"]:
                    continue
                
                # Get service details
                services_detail = ecs.describe_services(
                    cluster=cluster_arn,
                    services=services_response["serviceArns"]
                )
                
                for service in services_detail["services"]:
                    if service["status"] != "ACTIVE" or service["runningCount"] == 0:
                        continue
                    
                    # Get task definition
                    task_def_response = ecs.describe_task_definition(
                        taskDefinition=service["taskDefinition"]
                    )
                    
                    task_def = task_def_response["taskDefinition"]
                    
                    # Create discovered service from ECS service
                    discovered_service = self._create_discovered_service_from_ecs(
                        service, task_def, cluster_arn, region, account_id
                    )
                    
                    if discovered_service:
                        service_key = f"{account_id}-{region}-ecs-{service['serviceName']}"
                        
                        is_new = service_key not in self.discovered_services
                        self.discovered_services[service_key] = discovered_service
                        
                        if is_new:
                            log_info(f"Discovered new ECS service: {discovered_service.name}")
                            self._handle_new_service_discovery(discovered_service)
                
        except Exception as e:
            log_error(f"Error discovering ECS services in account {account_id}, region {region}: {e}")
    
    def _discover_load_balancer_services(self, region: str) -> None:
        """Discover services behind load balancers"""
        try:
            sessions_to_try = []
            
            if self.cross_vpc_monitor:
                for account_id in self.cross_vpc_monitor.aws_accounts:
                    session = self.cross_vpc_monitor._get_cross_account_session(account_id)
                    if session:
                        sessions_to_try.append((session, account_id))
            
            sessions_to_try.append((boto3.Session(), self._get_current_account_id() or "current"))
            
            for session, account_id in sessions_to_try:
                self._discover_load_balancers_in_account(session, region, account_id)
                
        except Exception as e:
            log_error(f"Error discovering load balancer services in region {region}: {e}")
    
    def _discover_load_balancers_in_account(self, session: boto3.Session, region: str, account_id: str) -> None:
        """Discover load balancers in a specific account"""
        try:
            # Application Load Balancers and Network Load Balancers
            elbv2 = session.client("elbv2", region_name=region)
            response = elbv2.describe_load_balancers()
            
            for lb in response["LoadBalancers"]:
                if lb["State"]["Code"] != "active":
                    continue
                
                discovered_service = self._create_discovered_service_from_load_balancer(
                    lb, region, account_id
                )
                
                if discovered_service:
                    service_key = f"{account_id}-{region}-lb-{lb['LoadBalancerName']}"
                    
                    is_new = service_key not in self.discovered_services
                    self.discovered_services[service_key] = discovered_service
                    
                    if is_new:
                        log_info(f"Discovered new Load Balancer: {discovered_service.name}")
                        self._handle_new_service_discovery(discovered_service)
            
            # Classic Load Balancers
            elb = session.client("elb", region_name=region)
            classic_response = elb.describe_load_balancers()
            
            for lb in classic_response["LoadBalancerDescriptions"]:
                discovered_service = self._create_discovered_service_from_classic_lb(
                    lb, region, account_id
                )
                
                if discovered_service:
                    service_key = f"{account_id}-{region}-clb-{lb['LoadBalancerName']}"
                    
                    is_new = service_key not in self.discovered_services
                    self.discovered_services[service_key] = discovered_service
                    
                    if is_new:
                        log_info(f"Discovered new Classic Load Balancer: {discovered_service.name}")
                        self._handle_new_service_discovery(discovered_service)
                
        except Exception as e:
            log_error(f"Error discovering load balancers in account {account_id}, region {region}: {e}")
    
    def _discover_lambda_services(self, region: str) -> None:
        """Discover Lambda functions with HTTP triggers"""
        try:
            sessions_to_try = []
            
            if self.cross_vpc_monitor:
                for account_id in self.cross_vpc_monitor.aws_accounts:
                    session = self.cross_vpc_monitor._get_cross_account_session(account_id)
                    if session:
                        sessions_to_try.append((session, account_id))
            
            sessions_to_try.append((boto3.Session(), self._get_current_account_id() or "current"))
            
            for session, account_id in sessions_to_try:
                self._discover_lambda_functions_in_account(session, region, account_id)
                
        except Exception as e:
            log_error(f"Error discovering Lambda services in region {region}: {e}")
    
    def _discover_lambda_functions_in_account(self, session: boto3.Session, region: str, account_id: str) -> None:
        """Discover Lambda functions in a specific account"""
        try:
            lambda_client = session.client("lambda", region_name=region)
            
            # Get all Lambda functions
            response = lambda_client.list_functions()
            
            for function in response["Functions"]:
                # Check if function has API Gateway or ALB triggers
                if self._lambda_has_http_trigger(lambda_client, function["FunctionName"]):
                    discovered_service = self._create_discovered_service_from_lambda(
                        function, region, account_id
                    )
                    
                    if discovered_service:
                        service_key = f"{account_id}-{region}-lambda-{function['FunctionName']}"
                        
                        is_new = service_key not in self.discovered_services
                        self.discovered_services[service_key] = discovered_service
                        
                        if is_new:
                            log_info(f"Discovered new Lambda service: {discovered_service.name}")
                            self._handle_new_service_discovery(discovered_service)
                
        except Exception as e:
            log_error(f"Error discovering Lambda functions in account {account_id}, region {region}: {e}")
    
    def _create_discovered_service_from_ec2(self, instance: Dict, region: str, account_id: str, rule: ServiceDiscoveryRule) -> Optional[DiscoveredService]:
        """Create a DiscoveredService from EC2 instance data"""
        try:
            tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
            
            return DiscoveredService(
                instance_id=instance["InstanceId"],
                name=tags.get("Name", f"EC2-{instance['InstanceId']}"),
                private_ip=instance.get("PrivateIpAddress", ""),
                public_ip=instance.get("PublicIpAddress", ""),
                vpc_id=instance.get("VpcId", ""),
                region=region,
                account_id=account_id,
                service_type="ec2",
                ports=rule.ports,
                tags=tags,
                discovery_rule=rule.name,
                discovered_at=datetime.now(timezone.utc),
                availability_zone=instance.get("Placement", {}).get("AvailabilityZone", ""),
                subnet_id=instance.get("SubnetId", ""),
                security_groups=[sg["GroupId"] for sg in instance.get("SecurityGroups", [])],
                confidence_score=self._calculate_confidence_score(instance, rule)
            )
            
        except Exception as e:
            log_error(f"Error creating discovered service from EC2 instance: {e}")
            return None
    
    def _create_discovered_service_from_ecs(self, service: Dict, task_def: Dict, cluster_arn: str, region: str, account_id: str) -> Optional[DiscoveredService]:
        """Create a DiscoveredService from ECS service data"""
        try:
            # Extract ports from task definition
            ports = []
            for container in task_def.get("containerDefinitions", []):
                for port_mapping in container.get("portMappings", []):
                    ports.append(port_mapping.get("containerPort", 80))
            
            if not ports:
                ports = [80, 443]  # Default web ports
            
            return DiscoveredService(
                instance_id=service["serviceArn"],
                name=service["serviceName"],
                private_ip="",  # ECS services don't have fixed IPs
                public_ip="",
                vpc_id="",  # Will be filled by network configuration if needed
                region=region,
                account_id=account_id,
                service_type="ecs",
                ports=ports,
                tags=service.get("tags", {}),
                discovery_rule="MicroservicesECS",
                discovered_at=datetime.now(timezone.utc),
                confidence_score=0.9  # High confidence for ECS services
            )
            
        except Exception as e:
            log_error(f"Error creating discovered service from ECS service: {e}")
            return None
    
    def _create_discovered_service_from_load_balancer(self, lb: Dict, region: str, account_id: str) -> Optional[DiscoveredService]:
        """Create a DiscoveredService from load balancer data"""
        try:
            # Extract ports from listeners
            ports = [80, 443]  # Default
            
            return DiscoveredService(
                instance_id=lb["LoadBalancerArn"],
                name=lb["LoadBalancerName"],
                private_ip="",
                public_ip=lb.get("DNSName", ""),
                vpc_id=lb.get("VpcId", ""),
                region=region,
                account_id=account_id,
                service_type="load_balancer",
                ports=ports,
                tags={},
                discovery_rule="LoadBalancedServices",
                discovered_at=datetime.now(timezone.utc),
                availability_zone=",".join(az["ZoneName"] for az in lb.get("AvailabilityZones", [])),
                confidence_score=0.95  # High confidence for load balancers
            )
            
        except Exception as e:
            log_error(f"Error creating discovered service from load balancer: {e}")
            return None
    
    def _create_discovered_service_from_classic_lb(self, lb: Dict, region: str, account_id: str) -> Optional[DiscoveredService]:
        """Create a DiscoveredService from classic load balancer data"""
        try:
            # Extract ports from listeners
            ports = [listener["LoadBalancerPort"] for listener in lb.get("ListenerDescriptions", [])]
            if not ports:
                ports = [80, 443]
            
            return DiscoveredService(
                instance_id=lb["LoadBalancerName"],
                name=lb["LoadBalancerName"],
                private_ip="",
                public_ip=lb.get("DNSName", ""),
                vpc_id=lb.get("VPCId", ""),
                region=region,
                account_id=account_id,
                service_type="classic_load_balancer",
                ports=ports,
                tags={},
                discovery_rule="LoadBalancedServices",
                discovered_at=datetime.now(timezone.utc),
                availability_zone=",".join(lb.get("AvailabilityZones", [])),
                confidence_score=0.9
            )
            
        except Exception as e:
            log_error(f"Error creating discovered service from classic load balancer: {e}")
            return None
    
    def _create_discovered_service_from_lambda(self, function: Dict, region: str, account_id: str) -> Optional[DiscoveredService]:
        """Create a DiscoveredService from Lambda function data"""
        try:
            return DiscoveredService(
                instance_id=function["FunctionArn"],
                name=function["FunctionName"],
                private_ip="",
                public_ip="",
                vpc_id=function.get("VpcConfig", {}).get("VpcId", ""),
                region=region,
                account_id=account_id,
                service_type="lambda",
                ports=[443],  # HTTPS for API Gateway
                tags=function.get("Tags", {}),
                discovery_rule="WebApplications",
                discovered_at=datetime.now(timezone.utc),
                confidence_score=0.8
            )
            
        except Exception as e:
            log_error(f"Error creating discovered service from Lambda function: {e}")
            return None
    
    def _lambda_has_http_trigger(self, lambda_client, function_name: str) -> bool:
        """Check if Lambda function has HTTP triggers (API Gateway, ALB)"""
        try:
            # This is a simplified check - in reality you'd need to check
            # API Gateway integrations and ALB target groups
            return True  # For now, assume all lambdas could be HTTP-triggered
        except Exception:
            return False
    
    def _is_valid_service(self, service: DiscoveredService, rule: ServiceDiscoveryRule) -> bool:
        """Validate if a discovered service matches the discovery rule criteria"""
        try:
            # Check service indicators
            if rule.service_indicators:
                name_lower = service.name.lower()
                tags_lower = {k.lower(): v.lower() for k, v in service.tags.items()}
                
                found_indicator = False
                for indicator in rule.service_indicators:
                    indicator_lower = indicator.lower()
                    if (indicator_lower in name_lower or 
                        any(indicator_lower in v for v in tags_lower.values())):
                        found_indicator = True
                        break
                
                if not found_indicator:
                    return False
            
            # Additional validation logic can be added here
            return True
            
        except Exception as e:
            log_error(f"Error validating service {service.name}: {e}")
            return False
    
    def _calculate_confidence_score(self, instance: Dict, rule: ServiceDiscoveryRule) -> float:
        """Calculate confidence score for a discovered service"""
        try:
            score = 0.5  # Base score
            
            tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
            
            # Boost score for matching service indicators
            if rule.service_indicators:
                name_lower = tags.get("Name", "").lower()
                for indicator in rule.service_indicators:
                    if indicator.lower() in name_lower:
                        score += 0.2
                        break
            
            # Boost score for specific tags
            if any(tag in tags for tag in ["Type", "Service", "Application"]):
                score += 0.1
            
            # Boost score for public IP (likely web service)
            if instance.get("PublicIpAddress"):
                score += 0.1
            
            # Boost score for web security groups
            if self._instance_has_web_ports(instance):
                score += 0.2
            
            return min(score, 1.0)  # Cap at 1.0
            
        except Exception:
            return 0.5
    
    def _instance_has_web_ports(self, instance: Dict) -> bool:
        """Check if instance has security groups allowing web traffic"""
        # This would require additional EC2 API calls to check security groups
        # For now, return True as a placeholder
        return True
    
    def _handle_new_service_discovery(self, service: DiscoveredService) -> None:
        """Handle discovery of a new service"""
        try:
            # Find the discovery rule that found this service
            rule = self.discovery_rules.get(service.discovery_rule)
            
            # Auto-enable monitoring if configured
            if rule and rule.auto_enable_monitoring:
                self._auto_enable_monitoring(service)
            
            # Call registered callbacks
            for callback in self.discovery_callbacks:
                try:
                    callback(service)
                except Exception as e:
                    log_error(f"Error in discovery callback: {e}")
                    
        except Exception as e:
            log_error(f"Error handling new service discovery: {e}")
    
    def _auto_enable_monitoring(self, service: DiscoveredService) -> None:
        """Automatically enable monitoring for a discovered service"""
        try:
            # Convert to TargetWebApp and add to config manager
            target_app = TargetWebApp(
                name=service.name,
                instance_id=service.instance_id,
                private_ip=service.private_ip,
                public_ip=service.public_ip,
                vpc_id=service.vpc_id,
                region=service.region,
                ports=service.ports,
                description=f"Auto-discovered {service.service_type} service",
                tags=service.tags,
                enabled=True  # Auto-enable
            )
            
            # Add to configuration manager
            self.config_manager.add_target(target_app)
            self.monitored_services.add(f"{service.account_id}-{service.region}-{service.instance_id}")
            
            log_info(f"Auto-enabled monitoring for discovered service: {service.name}")
            
        except Exception as e:
            log_error(f"Error auto-enabling monitoring for service {service.name}: {e}")
    
    def _get_current_account_id(self) -> Optional[str]:
        """Get the current AWS account ID"""
        try:
            sts = boto3.client("sts")
            return sts.get_caller_identity()["Account"]
        except Exception as e:
            log_error(f"Failed to get current account ID: {e}")
            return None
    
    def get_discovered_services(self) -> List[DiscoveredService]:
        """Get all discovered services"""
        return list(self.discovered_services.values())
    
    def get_discovery_statistics(self) -> Dict[str, Any]:
        """Get discovery statistics"""
        stats = {
            "total_discovered": len(self.discovered_services),
            "auto_monitored": len(self.monitored_services),
            "discovery_rules": len(self.discovery_rules),
            "active_discovery_threads": len(self.discovery_threads),
            "services_by_type": {},
            "services_by_region": {},
            "services_by_account": {}
        }
        
        for service in self.discovered_services.values():
            # By type
            if service.service_type not in stats["services_by_type"]:
                stats["services_by_type"][service.service_type] = 0
            stats["services_by_type"][service.service_type] += 1
            
            # By region
            if service.region not in stats["services_by_region"]:
                stats["services_by_region"][service.region] = 0
            stats["services_by_region"][service.region] += 1
            
            # By account
            if service.account_id not in stats["services_by_account"]:
                stats["services_by_account"][service.account_id] = 0
            stats["services_by_account"][service.account_id] += 1
        
        return stats
    
    def refresh_discovery(self) -> None:
        """Trigger an immediate refresh of service discovery"""
        log_info("Triggering immediate service discovery refresh...")
        
        regions = self._get_regions_to_monitor()
        
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = []
            
            for region in regions:
                futures.append(executor.submit(self._discover_ec2_services, region))
                futures.append(executor.submit(self._discover_ecs_services, region))
                futures.append(executor.submit(self._discover_load_balancer_services, region))
                futures.append(executor.submit(self._discover_lambda_services, region))
            
            # Wait for all discovery tasks to complete
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    log_error(f"Error in discovery refresh: {e}")
        
        log_info(f"Discovery refresh completed. Total services: {len(self.discovered_services)}")
