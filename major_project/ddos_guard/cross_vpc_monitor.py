from __future__ import annotations

import os
import boto3
import json
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime, timezone
import threading
import time
from botocore.exceptions import ClientError, NoCredentialsError
from concurrent.futures import ThreadPoolExecutor, as_completed

from .utils import log_info, log_warn, log_error
from .multi_target_config import TargetWebApp, MultiTargetConfigManager


@dataclass
class AWSAccount:
    """Configuration for cross-account access"""
    account_id: str
    role_arn: str
    external_id: Optional[str] = None
    session_name: str = "DDoSGuardCrossAccount"
    regions: List[str] = None


@dataclass
class VPCMonitoringTarget:
    """Represents a VPC monitoring target across accounts/regions"""
    vpc_id: str
    region: str
    account_id: str
    flow_logs_group: Optional[str] = None
    subnets: List[str] = None
    nacl_ids: List[str] = None
    web_apps: List[TargetWebApp] = None
    
    def __post_init__(self):
        if self.subnets is None:
            self.subnets = []
        if self.nacl_ids is None:
            self.nacl_ids = []
        if self.web_apps is None:
            self.web_apps = []


class CrossVPCMonitor:
    """
    Monitors multiple VPCs across different AWS accounts and regions
    Handles cross-account authentication and VPC peering/connectivity
    """
    
    def __init__(self, config_manager: MultiTargetConfigManager):
        self.config_manager = config_manager
        self.aws_accounts: Dict[str, AWSAccount] = {}
        self.vpc_targets: Dict[str, VPCMonitoringTarget] = {}
        self.cross_account_sessions: Dict[str, boto3.Session] = {}
        self.monitoring_threads: Dict[str, threading.Thread] = {}
        self.stop_monitoring = threading.Event()
        
        # Load cross-account configuration
        self._load_cross_account_config()
        self._discover_vpc_targets()
    
    def _load_cross_account_config(self) -> None:
        """Load cross-account access configuration"""
        try:
            # Try to load from environment variables first
            cross_accounts_json = os.getenv("CROSS_ACCOUNTS_CONFIG", "{}")
            if cross_accounts_json and cross_accounts_json != "{}":
                accounts_config = json.loads(cross_accounts_json)
                for account_id, config in accounts_config.items():
                    self.aws_accounts[account_id] = AWSAccount(
                        account_id=account_id,
                        role_arn=config["role_arn"],
                        external_id=config.get("external_id"),
                        regions=config.get("regions", ["us-east-1"])
                    )
                log_info(f"Loaded {len(self.aws_accounts)} cross-account configurations")
            else:
                # Load from file if exists
                config_file = "cross_account_config.json"
                if os.path.exists(config_file):
                    with open(config_file, 'r') as f:
                        accounts_config = json.load(f)
                        for account_id, config in accounts_config.items():
                            self.aws_accounts[account_id] = AWSAccount(
                                account_id=account_id,
                                role_arn=config["role_arn"],
                                external_id=config.get("external_id"),
                                regions=config.get("regions", ["us-east-1"])
                            )
                    log_info(f"Loaded cross-account config from {config_file}")
                else:
                    log_warn("No cross-account configuration found. Cross-VPC monitoring limited to current account.")
                    
        except Exception as e:
            log_error(f"Failed to load cross-account configuration: {e}")
    
    def add_cross_account(self, account: AWSAccount) -> bool:
        """Add a new cross-account configuration"""
        try:
            # Test the role assumption
            if self._test_cross_account_access(account):
                self.aws_accounts[account.account_id] = account
                log_info(f"Added cross-account access for {account.account_id}")
                return True
            else:
                log_error(f"Failed to test cross-account access for {account.account_id}")
                return False
        except Exception as e:
            log_error(f"Error adding cross-account {account.account_id}: {e}")
            return False
    
    def _test_cross_account_access(self, account: AWSAccount) -> bool:
        """Test if we can assume the cross-account role"""
        try:
            session = self._get_cross_account_session(account.account_id)
            if session:
                # Test basic EC2 access
                ec2 = session.client("ec2", region_name=account.regions[0] if account.regions else "us-east-1")
                ec2.describe_vpcs(MaxResults=5)
                return True
        except Exception as e:
            log_error(f"Cross-account access test failed for {account.account_id}: {e}")
            return False
    
    def _get_cross_account_session(self, account_id: str) -> Optional[boto3.Session]:
        """Get or create a cross-account session"""
        if account_id in self.cross_account_sessions:
            return self.cross_account_sessions[account_id]
        
        if account_id not in self.aws_accounts:
            return None
        
        account = self.aws_accounts[account_id]
        
        try:
            # Create STS client to assume role
            sts = boto3.client("sts")
            
            # Assume the cross-account role
            assume_role_kwargs = {
                "RoleArn": account.role_arn,
                "RoleSessionName": account.session_name,
            }
            
            if account.external_id:
                assume_role_kwargs["ExternalId"] = account.external_id
            
            response = sts.assume_role(**assume_role_kwargs)
            
            # Create session with temporary credentials
            credentials = response["Credentials"]
            session = boto3.Session(
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"]
            )
            
            self.cross_account_sessions[account_id] = session
            log_info(f"Created cross-account session for {account_id}")
            return session
            
        except Exception as e:
            log_error(f"Failed to create cross-account session for {account_id}: {e}")
            return None
    
    def _discover_vpc_targets(self) -> None:
        """Discover VPC monitoring targets across all configured accounts"""
        log_info("Discovering VPC targets across accounts and regions...")
        
        # Current account targets
        current_account_id = self._get_current_account_id()
        if current_account_id:
            self._discover_account_vpc_targets(current_account_id, boto3.Session())
        
        # Cross-account targets
        for account_id, account in self.aws_accounts.items():
            session = self._get_cross_account_session(account_id)
            if session:
                self._discover_account_vpc_targets(account_id, session, account.regions)
        
        log_info(f"Discovered {len(self.vpc_targets)} VPC monitoring targets")
    
    def _get_current_account_id(self) -> Optional[str]:
        """Get the current AWS account ID"""
        try:
            sts = boto3.client("sts")
            return sts.get_caller_identity()["Account"]
        except Exception as e:
            log_error(f"Failed to get current account ID: {e}")
            return None
    
    def _discover_account_vpc_targets(self, account_id: str, session: boto3.Session, regions: List[str] = None) -> None:
        """Discover VPC targets in a specific account"""
        regions_to_scan = regions or ["us-east-1", "us-west-2", "eu-west-1"]
        
        for region in regions_to_scan:
            try:
                ec2 = session.client("ec2", region_name=region)
                
                # Get all VPCs in the region
                vpcs_response = ec2.describe_vpcs()
                
                for vpc in vpcs_response["Vpcs"]:
                    vpc_id = vpc["VpcId"]
                    target_key = f"{account_id}-{region}-{vpc_id}"
                    
                    # Skip default VPCs unless they have running instances
                    if vpc.get("IsDefault", False):
                        instances_response = ec2.describe_instances(
                            Filters=[
                                {"Name": "vpc-id", "Values": [vpc_id]},
                                {"Name": "instance-state-name", "Values": ["running"]}
                            ]
                        )
                        if not instances_response["Reservations"]:
                            continue
                    
                    # Find flow logs for this VPC
                    flow_logs_group = self._find_flow_logs_group(session, region, vpc_id)
                    
                    # Get subnets
                    subnets_response = ec2.describe_subnets(
                        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
                    )
                    subnet_ids = [s["SubnetId"] for s in subnets_response["Subnets"]]
                    
                    # Get Network ACLs
                    nacls_response = ec2.describe_network_acls(
                        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
                    )
                    nacl_ids = [n["NetworkAclId"] for n in nacls_response["NetworkAcls"]]
                    
                    # Find web applications in this VPC
                    web_apps = self._find_web_apps_in_vpc(session, region, vpc_id)
                    
                    target = VPCMonitoringTarget(
                        vpc_id=vpc_id,
                        region=region,
                        account_id=account_id,
                        flow_logs_group=flow_logs_group,
                        subnets=subnet_ids,
                        nacl_ids=nacl_ids,
                        web_apps=web_apps
                    )
                    
                    self.vpc_targets[target_key] = target
                    log_info(f"Added VPC target: {target_key} ({len(web_apps)} web apps)")
                    
            except Exception as e:
                log_error(f"Error discovering VPCs in {account_id}/{region}: {e}")
    
    def _find_flow_logs_group(self, session: boto3.Session, region: str, vpc_id: str) -> Optional[str]:
        """Find CloudWatch Logs group for VPC Flow Logs"""
        try:
            ec2 = session.client("ec2", region_name=region)
            response = ec2.describe_flow_logs(
                Filters=[
                    {"Name": "resource-id", "Values": [vpc_id]},
                    {"Name": "log-destination-type", "Values": ["cloud-watch-logs"]}
                ]
            )
            
            for flow_log in response["FlowLogs"]:
                if flow_log.get("LogDestination"):
                    # Extract log group from ARN
                    log_destination = flow_log["LogDestination"]
                    if ":log-group:" in log_destination:
                        return log_destination.split(":log-group:")[1].split(":")[0]
            
            return None
            
        except Exception as e:
            log_error(f"Error finding flow logs for VPC {vpc_id}: {e}")
            return None
    
    def _find_web_apps_in_vpc(self, session: boto3.Session, region: str, vpc_id: str) -> List[TargetWebApp]:
        """Find web applications running in a VPC"""
        web_apps = []
        
        try:
            ec2 = session.client("ec2", region_name=region)
            
            # Find running instances with web server indicators
            response = ec2.describe_instances(
                Filters=[
                    {"Name": "vpc-id", "Values": [vpc_id]},
                    {"Name": "instance-state-name", "Values": ["running"]}
                ]
            )
            
            for reservation in response["Reservations"]:
                for instance in reservation["Instances"]:
                    # Check for web server indicators
                    tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
                    
                    # Look for web-related tags or security groups
                    is_web_app = (
                        any(tag in tags.get("Name", "").lower() for tag in ["web", "api", "app", "server"]) or
                        any(tag in tags.get("Type", "").lower() for tag in ["web", "webapp", "api"]) or
                        self._has_web_security_groups(ec2, instance.get("SecurityGroups", []))
                    )
                    
                    if is_web_app:
                        app = TargetWebApp(
                            name=tags.get("Name", f"Instance-{instance['InstanceId']}"),
                            instance_id=instance["InstanceId"],
                            private_ip=instance.get("PrivateIpAddress", ""),
                            public_ip=instance.get("PublicIpAddress", ""),
                            vpc_id=vpc_id,
                            region=region,
                            ports=[80, 443],  # Default web ports
                            description=f"Auto-discovered web app in {region}",
                            tags=tags,
                            enabled=False  # Start disabled for cross-account/VPC
                        )
                        web_apps.append(app)
                        
        except Exception as e:
            log_error(f"Error finding web apps in VPC {vpc_id}: {e}")
        
        return web_apps
    
    def _has_web_security_groups(self, ec2_client, security_groups: List[Dict]) -> bool:
        """Check if instance has security groups that allow web traffic"""
        try:
            sg_ids = [sg["GroupId"] for sg in security_groups]
            if not sg_ids:
                return False
            
            response = ec2_client.describe_security_groups(GroupIds=sg_ids)
            
            for sg in response["SecurityGroups"]:
                for rule in sg.get("IpPermissions", []):
                    port = rule.get("FromPort")
                    if port in [80, 443, 8080, 8443]:  # Common web ports
                        return True
            
            return False
            
        except Exception:
            return False
    
    def start_cross_vpc_monitoring(self) -> None:
        """Start monitoring all discovered VPC targets"""
        log_info("Starting cross-VPC monitoring...")
        
        self.stop_monitoring.clear()
        
        for target_key, target in self.vpc_targets.items():
            if target.flow_logs_group:  # Only monitor VPCs with flow logs
                thread = threading.Thread(
                    target=self._monitor_vpc_target,
                    args=(target,),
                    daemon=True,
                    name=f"VPC-Monitor-{target_key}"
                )
                thread.start()
                self.monitoring_threads[target_key] = thread
                log_info(f"Started monitoring thread for {target_key}")
        
        log_info(f"Started {len(self.monitoring_threads)} VPC monitoring threads")
    
    def stop_cross_vpc_monitoring(self) -> None:
        """Stop all VPC monitoring threads"""
        log_info("Stopping cross-VPC monitoring...")
        
        self.stop_monitoring.set()
        
        # Wait for all threads to finish
        for target_key, thread in self.monitoring_threads.items():
            thread.join(timeout=5)
            log_info(f"Stopped monitoring thread for {target_key}")
        
        self.monitoring_threads.clear()
        log_info("Cross-VPC monitoring stopped")
    
    def _monitor_vpc_target(self, target: VPCMonitoringTarget) -> None:
        """Monitor a specific VPC target for threats"""
        session = self._get_cross_account_session(target.account_id) or boto3.Session()
        
        while not self.stop_monitoring.is_set():
            try:
                # Query flow logs for suspicious activity
                threats = self._analyze_vpc_flow_logs(session, target)
                
                if threats:
                    log_warn(f"Detected {len(threats)} threats in VPC {target.vpc_id}")
                    # Here you would integrate with your main threat response system
                    self._handle_cross_vpc_threats(session, target, threats)
                
            except Exception as e:
                log_error(f"Error monitoring VPC {target.vpc_id}: {e}")
            
            # Wait before next check
            if not self.stop_monitoring.wait(timeout=60):  # Check every minute
                break
    
    def _analyze_vpc_flow_logs(self, session: boto3.Session, target: VPCMonitoringTarget) -> List[Dict[str, Any]]:
        """Analyze VPC flow logs for threats"""
        if not target.flow_logs_group:
            return []
        
        try:
            logs_client = session.client("logs", region_name=target.region)
            
            # Query for suspicious patterns in the last 5 minutes
            end_time = int(time.time() * 1000)
            start_time = end_time - (5 * 60 * 1000)  # 5 minutes ago
            
            query = f"""
            fields @timestamp, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes
            | filter dstport in [80, 443]
            | stats count() as connections, sum(packets) as total_packets, sum(bytes) as total_bytes by srcaddr
            | where connections > 100
            | sort connections desc
            | limit 20
            """
            
            response = logs_client.start_query(
                logGroupName=target.flow_logs_group,
                startTime=start_time,
                endTime=end_time,
                queryString=query
            )
            
            query_id = response["queryId"]
            
            # Wait for query to complete
            for _ in range(30):  # Max 30 seconds
                result = logs_client.get_query_results(queryId=query_id)
                if result["status"] == "Complete":
                    break
                time.sleep(1)
            
            threats = []
            if result["status"] == "Complete":
                for row in result.get("results", []):
                    # Parse the query result
                    row_data = {item["field"]: item["value"] for item in row}
                    
                    connections = int(row_data.get("connections", 0))
                    src_ip = row_data.get("srcaddr", "")
                    
                    if connections > 300:  # Threshold for suspicious activity
                        threats.append({
                            "source_ip": src_ip,
                            "connections": connections,
                            "total_packets": int(row_data.get("total_packets", 0)),
                            "total_bytes": int(row_data.get("total_bytes", 0)),
                            "vpc_id": target.vpc_id,
                            "region": target.region,
                            "account_id": target.account_id
                        })
            
            return threats
            
        except Exception as e:
            log_error(f"Error analyzing flow logs for VPC {target.vpc_id}: {e}")
            return []
    
    def _handle_cross_vpc_threats(self, session: boto3.Session, target: VPCMonitoringTarget, threats: List[Dict[str, Any]]) -> None:
        """Handle threats detected in cross-VPC monitoring"""
        # This would integrate with your main threat handling system
        # For now, just log the threats
        for threat in threats:
            log_warn(f"Cross-VPC threat detected: {threat['source_ip']} "
                    f"({threat['connections']} connections) in VPC {target.vpc_id}")
            
            # You could add NACL rules here or forward to main system
            # self._block_ip_in_vpc(session, target, threat['source_ip'])
    
    def get_monitoring_status(self) -> Dict[str, Any]:
        """Get status of all VPC monitoring targets"""
        status = {
            "total_vpc_targets": len(self.vpc_targets),
            "active_monitoring_threads": len(self.monitoring_threads),
            "cross_accounts_configured": len(self.aws_accounts),
            "targets_by_account": {},
            "targets_by_region": {},
        }
        
        for target in self.vpc_targets.values():
            # Count by account
            if target.account_id not in status["targets_by_account"]:
                status["targets_by_account"][target.account_id] = 0
            status["targets_by_account"][target.account_id] += 1
            
            # Count by region
            if target.region not in status["targets_by_region"]:
                status["targets_by_region"][target.region] = 0
            status["targets_by_region"][target.region] += 1
        
        return status
    
    def get_vpc_targets(self) -> List[VPCMonitoringTarget]:
        """Get all VPC monitoring targets"""
        return list(self.vpc_targets.values())
    
    def refresh_vpc_discovery(self) -> None:
        """Refresh VPC target discovery"""
        log_info("Refreshing VPC target discovery...")
        old_count = len(self.vpc_targets)
        
        # Clear existing targets and rediscover
        self.vpc_targets.clear()
        self._discover_vpc_targets()
        
        new_count = len(self.vpc_targets)
        log_info(f"VPC target discovery refreshed: {old_count} -> {new_count} targets")
