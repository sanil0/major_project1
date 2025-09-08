from __future__ import annotations

import os
import yaml
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Any
import boto3
from botocore.exceptions import ClientError

from .utils import log_info, log_warn, log_error


@dataclass
class TargetWebApp:
    """Configuration for a target web application to protect"""
    name: str
    instance_id: str
    private_ip: str
    public_ip: str
    vpc_id: str
    region: str
    ports: List[int] = field(default_factory=lambda: [80, 443])
    description: str = ""
    tags: Dict[str, str] = field(default_factory=dict)
    custom_thresholds: Optional[Dict[str, int]] = None
    enabled: bool = True
    
    # Network ACL settings
    nacl_id: Optional[str] = None
    subnet_ids: List[str] = field(default_factory=list)
    
    # Monitoring settings
    flow_logs_group: Optional[str] = None
    cloudwatch_namespace: Optional[str] = None


@dataclass 
class MonitoringRegion:
    """Configuration for monitoring resources in a specific AWS region"""
    region: str
    vpc_ids: List[str] = field(default_factory=list)
    flow_logs_groups: List[str] = field(default_factory=list)
    target_apps: List[TargetWebApp] = field(default_factory=list)


class MultiTargetConfigManager:
    """
    Central configuration manager for monitoring multiple web applications
    across different AWS regions, VPCs, and accounts
    """
    
    def __init__(self, config_file: str = "targets.yaml"):
        self.config_file = config_file
        self.regions: Dict[str, MonitoringRegion] = {}
        self.targets: Dict[str, TargetWebApp] = {}
        self._aws_sessions: Dict[str, boto3.Session] = {}
        
        self.load_configuration()
    
    def load_configuration(self) -> None:
        """Load target configuration from file or environment"""
        try:
            # Try to load from YAML file first
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    config_data = yaml.safe_load(f)
                    self._parse_config_data(config_data)
                    log_info(f"Loaded configuration from {self.config_file}")
            else:
                # Fallback to environment variables
                self._load_from_environment()
                log_info("Loaded configuration from environment variables")
                
        except Exception as e:
            log_error(f"Failed to load configuration: {e}")
            # Create default configuration for calculator app
            self._create_default_config()
    
    def _load_from_environment(self) -> None:
        """Load configuration from environment variables"""
        # Default calculator app config
        calculator_app = TargetWebApp(
            name="Calculator App",
            instance_id=os.getenv("TARGET_INSTANCE_ID", "i-02fdd343671fbf558"),
            private_ip=os.getenv("TARGET_PRIVATE_IP", "10.0.0.5"),
            public_ip=os.getenv("TARGET_PUBLIC_IP", "3.238.134.197"),
            vpc_id=os.getenv("TARGET_VPC_ID", "vpc-08678fdd62e6bbc2d"),
            region=os.getenv("AWS_REGION", "us-east-1"),
            ports=[80, 443],
            description="Main calculator web application"
        )
        
        self.targets["calculator"] = calculator_app
        
        # Create region entry
        region = calculator_app.region
        if region not in self.regions:
            self.regions[region] = MonitoringRegion(region=region)
        
        self.regions[region].target_apps.append(calculator_app)
        self.regions[region].vpc_ids.append(calculator_app.vpc_id)
    
    def _create_default_config(self) -> None:
        """Create default configuration if no config found"""
        log_warn("Creating default configuration for calculator app")
        self._load_from_environment()
        self.save_configuration()  # Save default config to file
    
    def _parse_config_data(self, config_data: Dict[str, Any]) -> None:
        """Parse configuration data from YAML/JSON"""
        for region_name, region_config in config_data.get("regions", {}).items():
            region = MonitoringRegion(region=region_name)
            region.vpc_ids = region_config.get("vpc_ids", [])
            region.flow_logs_groups = region_config.get("flow_logs_groups", [])
            
            # Parse target applications
            for app_name, app_config in region_config.get("targets", {}).items():
                target_app = TargetWebApp(
                    name=app_config.get("name", app_name),
                    instance_id=app_config["instance_id"],
                    private_ip=app_config["private_ip"],
                    public_ip=app_config.get("public_ip", ""),
                    vpc_id=app_config["vpc_id"],
                    region=region_name,
                    ports=app_config.get("ports", [80, 443]),
                    description=app_config.get("description", ""),
                    tags=app_config.get("tags", {}),
                    custom_thresholds=app_config.get("custom_thresholds"),
                    enabled=app_config.get("enabled", True)
                )
                
                self.targets[app_name] = target_app
                region.target_apps.append(target_app)
            
            self.regions[region_name] = region
    
    def save_configuration(self) -> None:
        """Save current configuration to file"""
        try:
            config_data = {"regions": {}}
            
            for region_name, region in self.regions.items():
                region_config = {
                    "vpc_ids": region.vpc_ids,
                    "flow_logs_groups": region.flow_logs_groups,
                    "targets": {}
                }
                
                for target in region.target_apps:
                    app_config = {
                        "name": target.name,
                        "instance_id": target.instance_id,
                        "private_ip": target.private_ip,
                        "public_ip": target.public_ip,
                        "vpc_id": target.vpc_id,
                        "ports": target.ports,
                        "description": target.description,
                        "tags": target.tags,
                        "enabled": target.enabled
                    }
                    
                    if target.custom_thresholds:
                        app_config["custom_thresholds"] = target.custom_thresholds
                    
                    region_config["targets"][target.name.lower().replace(" ", "_")] = app_config
                
                config_data["regions"][region_name] = region_config
            
            with open(self.config_file, 'w') as f:
                yaml.dump(config_data, f, default_flow_style=False, indent=2)
            
            log_info(f"Configuration saved to {self.config_file}")
        
        except Exception as e:
            log_error(f"Failed to save configuration: {e}")
    
    def discover_targets(self, regions: List[str] = None) -> List[TargetWebApp]:
        """Auto-discover web applications in specified regions"""
        discovered_targets = []
        regions_to_scan = regions or list(self.regions.keys()) or ["us-east-1"]
        
        for region in regions_to_scan:
            try:
                ec2_client = self._get_ec2_client(region)
                
                # Find instances with web server tags or running web services
                response = ec2_client.describe_instances(
                    Filters=[
                        {"Name": "instance-state-name", "Values": ["running"]},
                        {"Name": "tag:Type", "Values": ["web", "webapp", "website", "api"]}
                    ]
                )
                
                for reservation in response["Reservations"]:
                    for instance in reservation["Instances"]:
                        instance_id = instance["InstanceId"]
                        
                        # Skip if already configured
                        if any(target.instance_id == instance_id for target in self.targets.values()):
                            continue
                        
                        # Extract instance information
                        private_ip = instance.get("PrivateIpAddress", "")
                        public_ip = instance.get("PublicIpAddress", "")
                        vpc_id = instance.get("VpcId", "")
                        subnet_id = instance.get("SubnetId", "")
                        
                        # Get instance tags
                        tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
                        name = tags.get("Name", f"Instance-{instance_id}")
                        
                        # Create discovered target
                        target = TargetWebApp(
                            name=name,
                            instance_id=instance_id,
                            private_ip=private_ip,
                            public_ip=public_ip,
                            vpc_id=vpc_id,
                            region=region,
                            description=f"Auto-discovered: {tags.get('Description', 'Web application')}",
                            tags=tags,
                            enabled=False  # Discovered targets start disabled
                        )
                        target.subnet_ids = [subnet_id] if subnet_id else []
                        
                        discovered_targets.append(target)
                        log_info(f"Discovered target: {name} ({instance_id}) in {region}")
                
            except Exception as e:
                log_error(f"Failed to discover targets in {region}: {e}")
        
        return discovered_targets
    
    def add_target(self, target: TargetWebApp) -> None:
        """Add a new target to monitor"""
        target_key = target.name.lower().replace(" ", "_")
        self.targets[target_key] = target
        
        # Add to region
        if target.region not in self.regions:
            self.regions[target.region] = MonitoringRegion(region=target.region)
        
        region = self.regions[target.region]
        region.target_apps.append(target)
        
        if target.vpc_id not in region.vpc_ids:
            region.vpc_ids.append(target.vpc_id)
        
        log_info(f"Added target: {target.name} ({target.instance_id})")
        self.save_configuration()
    
    def remove_target(self, target_name: str) -> bool:
        """Remove a target from monitoring"""
        target_key = target_name.lower().replace(" ", "_")
        
        if target_key not in self.targets:
            return False
        
        target = self.targets[target_key]
        
        # Remove from region
        if target.region in self.regions:
            region = self.regions[target.region]
            region.target_apps = [app for app in region.target_apps if app.name != target.name]
        
        del self.targets[target_key]
        log_info(f"Removed target: {target.name}")
        self.save_configuration()
        return True
    
    def get_enabled_targets(self) -> List[TargetWebApp]:
        """Get list of enabled targets"""
        return [target for target in self.targets.values() if target.enabled]
    
    def get_targets_by_region(self, region: str) -> List[TargetWebApp]:
        """Get targets in a specific region"""
        if region not in self.regions:
            return []
        return [target for target in self.regions[region].target_apps if target.enabled]
    
    def update_target_nacl_info(self, target_name: str) -> None:
        """Update NACL information for a target"""
        target_key = target_name.lower().replace(" ", "_")
        if target_key not in self.targets:
            return
        
        target = self.targets[target_key]
        
        try:
            ec2_client = self._get_ec2_client(target.region)
            
            # Get instance subnet
            response = ec2_client.describe_instances(InstanceIds=[target.instance_id])
            if not response["Reservations"]:
                return
            
            instance = response["Reservations"][0]["Instances"][0]
            subnet_id = instance.get("SubnetId")
            
            if subnet_id:
                target.subnet_ids = [subnet_id]
                
                # Find associated NACL
                nacl_response = ec2_client.describe_network_acls(
                    Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
                )
                
                if nacl_response["NetworkAcls"]:
                    target.nacl_id = nacl_response["NetworkAcls"][0]["NetworkAclId"]
                    log_info(f"Updated NACL info for {target.name}: {target.nacl_id}")
        
        except Exception as e:
            log_error(f"Failed to update NACL info for {target.name}: {e}")
    
    def _get_ec2_client(self, region: str) -> boto3.client:
        """Get EC2 client for specified region"""
        if region not in self._aws_sessions:
            self._aws_sessions[region] = boto3.Session(region_name=region)
        
        return self._aws_sessions[region].client("ec2")
    
    def get_summary(self) -> Dict[str, Any]:
        """Get summary of configured targets"""
        enabled_targets = self.get_enabled_targets()
        
        summary = {
            "total_targets": len(self.targets),
            "enabled_targets": len(enabled_targets),
            "regions": len(self.regions),
            "targets_by_region": {},
            "targets_by_vpc": {}
        }
        
        for region_name, region in self.regions.items():
            summary["targets_by_region"][region_name] = len([
                t for t in region.target_apps if t.enabled
            ])
        
        for target in enabled_targets:
            vpc = target.vpc_id
            if vpc not in summary["targets_by_vpc"]:
                summary["targets_by_vpc"][vpc] = []
            summary["targets_by_vpc"][vpc].append(target.name)
        
        return summary
