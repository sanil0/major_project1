#!/usr/bin/env python3
"""
Test and validation script for the enhanced DDoS Guard multi-target monitoring system.
This script validates all new components and their integration.
"""

import os
import sys
import time
import json
import unittest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timezone

# Add the project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import the DDoS Guard modules
from ddos_guard.multi_target_config import MultiTargetConfigManager, TargetWebApp
from ddos_guard.cross_vpc_monitor import CrossVPCMonitor, AWSAccount, VPCMonitoringTarget
from ddos_guard.dynamic_discovery import DynamicTargetDiscovery, DiscoveredService, ServiceDiscoveryRule
from ddos_guard.cloudwatch_integration import CloudWatchIntegration, CloudWatchMetric, CloudWatchAlarm
from ddos_guard.utils import SharedState


class TestMultiTargetConfig(unittest.TestCase):
    """Test multi-target configuration management"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.config_manager = MultiTargetConfigManager("test_targets.yaml")
    
    def test_target_creation(self):
        """Test creating and managing target web apps"""
        target = TargetWebApp(
            name="Test App",
            instance_id="i-test123",
            private_ip="10.0.0.100",
            public_ip="1.2.3.4",
            vpc_id="vpc-test123",
            region="us-east-1",
            ports=[80, 443],
            description="Test web application",
            enabled=True
        )
        
        self.assertEqual(target.name, "Test App")
        self.assertEqual(target.instance_id, "i-test123")
        self.assertEqual(target.ports, [80, 443])
        self.assertTrue(target.enabled)
    
    def test_config_manager(self):
        """Test configuration manager functionality"""
        initial_count = len(self.config_manager.targets)
        
        # Add a test target
        test_target = TargetWebApp(
            name="Config Test App",
            instance_id="i-config123",
            private_ip="10.0.1.50",
            public_ip="5.6.7.8",
            vpc_id="vpc-config123",
            region="us-west-2"
        )
        
        self.config_manager.add_target(test_target)
        self.assertEqual(len(self.config_manager.targets), initial_count + 1)
        
        # Test getting enabled targets
        enabled_targets = self.config_manager.get_enabled_targets()
        self.assertIsInstance(enabled_targets, list)
        
        # Test summary
        summary = self.config_manager.get_summary()
        self.assertIn("total_targets", summary)
        self.assertIn("enabled_targets", summary)
        self.assertIn("regions", summary)
    
    @patch('os.path.exists')
    def test_config_loading_fallback(self, mock_exists):
        """Test configuration loading fallback to environment"""
        mock_exists.return_value = False
        
        # Test should fall back to environment variables
        config_manager = MultiTargetConfigManager("non_existent.yaml")
        self.assertGreaterEqual(len(config_manager.targets), 1)  # Should have default target


class TestCrossVPCMonitor(unittest.TestCase):
    """Test cross-VPC monitoring functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.config_manager = MultiTargetConfigManager()
        self.cross_vpc_monitor = CrossVPCMonitor(self.config_manager)
    
    def test_aws_account_creation(self):
        """Test AWS account configuration"""
        account = AWSAccount(
            account_id="123456789012",
            role_arn="arn:aws:iam::123456789012:role/TestRole",
            external_id="test-external-id",
            regions=["us-east-1", "us-west-2"]
        )
        
        self.assertEqual(account.account_id, "123456789012")
        self.assertEqual(len(account.regions), 2)
        self.assertIn("us-east-1", account.regions)
    
    def test_vpc_monitoring_target(self):
        """Test VPC monitoring target creation"""
        target = VPCMonitoringTarget(
            vpc_id="vpc-test123",
            region="us-east-1",
            account_id="123456789012",
            flow_logs_group="/aws/vpc/test-logs",
            subnets=["subnet-1", "subnet-2"],
            web_apps=[]
        )
        
        self.assertEqual(target.vpc_id, "vpc-test123")
        self.assertEqual(len(target.subnets), 2)
        self.assertEqual(len(target.web_apps), 0)
    
    def test_monitoring_status(self):
        """Test monitoring status reporting"""
        status = self.cross_vpc_monitor.get_monitoring_status()
        
        self.assertIn("total_vpc_targets", status)
        self.assertIn("active_monitoring_threads", status)
        self.assertIn("cross_accounts_configured", status)
        self.assertIn("targets_by_account", status)
        self.assertIn("targets_by_region", status)


class TestDynamicDiscovery(unittest.TestCase):
    """Test dynamic service discovery"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.config_manager = MultiTargetConfigManager()
        self.dynamic_discovery = DynamicTargetDiscovery(self.config_manager)
    
    def test_service_discovery_rule(self):
        """Test service discovery rule creation"""
        rule = ServiceDiscoveryRule(
            name="TestRule",
            description="Test discovery rule",
            filters={"instance-state-name": ["running"]},
            service_indicators=["web", "api"],
            ports=[80, 443],
            auto_enable_monitoring=True
        )
        
        self.assertEqual(rule.name, "TestRule")
        self.assertTrue(rule.auto_enable_monitoring)
        self.assertEqual(len(rule.ports), 2)
    
    def test_discovered_service(self):
        """Test discovered service creation"""
        service = DiscoveredService(
            instance_id="i-discovered123",
            name="Discovered Service",
            private_ip="10.0.2.100",
            public_ip="9.8.7.6",
            vpc_id="vpc-discovered",
            region="us-east-1",
            account_id="123456789012",
            service_type="ec2",
            ports=[80, 443],
            tags={"Type": "web", "Environment": "prod"},
            discovery_rule="WebApplications",
            discovered_at=datetime.now(timezone.utc),
            confidence_score=0.9
        )
        
        self.assertEqual(service.name, "Discovered Service")
        self.assertEqual(service.service_type, "ec2")
        self.assertEqual(service.confidence_score, 0.9)
        self.assertIn("Type", service.tags)
    
    def test_discovery_statistics(self):
        """Test discovery statistics reporting"""
        stats = self.dynamic_discovery.get_discovery_statistics()
        
        self.assertIn("total_discovered", stats)
        self.assertIn("auto_monitored", stats)
        self.assertIn("discovery_rules", stats)
        self.assertIn("services_by_type", stats)
        self.assertIn("services_by_region", stats)
    
    def test_add_discovery_rule(self):
        """Test adding custom discovery rules"""
        initial_count = len(self.dynamic_discovery.discovery_rules)
        
        custom_rule = ServiceDiscoveryRule(
            name="CustomRule",
            description="Custom test rule",
            filters={"tag:Custom": ["true"]},
            service_indicators=["custom"],
            auto_enable_monitoring=False
        )
        
        self.dynamic_discovery.add_discovery_rule(custom_rule)
        self.assertEqual(len(self.dynamic_discovery.discovery_rules), initial_count + 1)


class TestCloudWatchIntegration(unittest.TestCase):
    """Test CloudWatch integration"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.config_manager = MultiTargetConfigManager()
        self.shared_state = SharedState()
        self.cloudwatch_integration = CloudWatchIntegration(
            self.config_manager,
            self.shared_state
        )
    
    def test_cloudwatch_metric(self):
        """Test CloudWatch metric creation"""
        metric = CloudWatchMetric(
            namespace="Test/Namespace",
            metric_name="TestMetric",
            value=42,
            unit="Count",
            dimensions={"Target": "TestTarget"},
            timestamp=datetime.now(timezone.utc)
        )
        
        self.assertEqual(metric.namespace, "Test/Namespace")
        self.assertEqual(metric.value, 42)
        self.assertEqual(metric.unit, "Count")
        self.assertIn("Target", metric.dimensions)
    
    def test_cloudwatch_alarm(self):
        """Test CloudWatch alarm configuration"""
        alarm = CloudWatchAlarm(
            name="TestAlarm",
            description="Test alarm for validation",
            metric_namespace="Test/Namespace",
            metric_name="TestMetric",
            threshold=100.0,
            comparison_operator="GreaterThanThreshold",
            evaluation_periods=2
        )
        
        self.assertEqual(alarm.name, "TestAlarm")
        self.assertEqual(alarm.threshold, 100.0)
        self.assertEqual(alarm.evaluation_periods, 2)
    
    def test_monitoring_summary(self):
        """Test monitoring summary generation"""
        summary = self.cloudwatch_integration.get_monitoring_summary()
        
        self.assertIn("metric_publishing_active", summary)
        self.assertIn("publishing_interval", summary)
        self.assertIn("active_alarms", summary)
        self.assertIn("metric_filters", summary)
        self.assertIn("monitored_regions", summary)
    
    @patch('boto3.Session')
    def test_metric_collection(self, mock_session):
        """Test metric collection from shared state"""
        # Add some test data to shared state
        with self.shared_state.lock:
            self.shared_state.metrics["threats_detected"] = 5
            self.shared_state.metrics["detection_cycles"] = 100
        
        metrics = self.cloudwatch_integration._collect_current_metrics()
        
        self.assertIsInstance(metrics, list)
        self.assertGreater(len(metrics), 0)
        
        # Check that we have the expected metric types
        metric_names = [m.metric_name for m in metrics]
        self.assertIn("ActiveBlocks", metric_names)
        self.assertIn("ThreatsDetected", metric_names)


class TestIntegration(unittest.TestCase):
    """Test integration between components"""
    
    def setUp(self):
        """Set up integrated test environment"""
        self.config_manager = MultiTargetConfigManager()
        self.cross_vpc_monitor = CrossVPCMonitor(self.config_manager)
        self.dynamic_discovery = DynamicTargetDiscovery(
            self.config_manager, 
            self.cross_vpc_monitor
        )
        self.shared_state = SharedState()
        self.cloudwatch_integration = CloudWatchIntegration(
            self.config_manager,
            self.shared_state,
            self.cross_vpc_monitor,
            self.dynamic_discovery
        )
    
    def test_component_initialization(self):
        """Test that all components initialize correctly"""
        self.assertIsNotNone(self.config_manager)
        self.assertIsNotNone(self.cross_vpc_monitor)
        self.assertIsNotNone(self.dynamic_discovery)
        self.assertIsNotNone(self.cloudwatch_integration)
    
    def test_discovery_callback_integration(self):
        """Test integration between discovery and config management"""
        callback_called = []
        
        def test_callback(service: DiscoveredService):
            callback_called.append(service)
        
        self.dynamic_discovery.add_discovery_callback(test_callback)
        
        # Simulate a service discovery
        test_service = DiscoveredService(
            instance_id="i-callback-test",
            name="Callback Test Service",
            private_ip="10.0.0.200",
            public_ip="",
            vpc_id="vpc-callback-test",
            region="us-east-1",
            account_id="123456789012",
            service_type="ec2",
            ports=[80],
            tags={},
            discovery_rule="TestRule",
            discovered_at=datetime.now(timezone.utc)
        )
        
        # Trigger the callback manually (simulating discovery)
        self.dynamic_discovery._handle_new_service_discovery(test_service)
        
        self.assertEqual(len(callback_called), 1)
        self.assertEqual(callback_called[0].name, "Callback Test Service")
    
    def test_cloudwatch_with_discovery_metrics(self):
        """Test CloudWatch integration with discovery metrics"""
        # Add some discovered services to test metrics
        self.dynamic_discovery.discovered_services["test-1"] = DiscoveredService(
            instance_id="i-test1",
            name="Test Service 1",
            private_ip="10.0.0.1",
            public_ip="",
            vpc_id="vpc-test",
            region="us-east-1",
            account_id="123456789012",
            service_type="ec2",
            ports=[80],
            tags={},
            discovery_rule="TestRule",
            discovered_at=datetime.now(timezone.utc)
        )
        
        # Collect discovery metrics
        metrics = self.cloudwatch_integration._collect_discovery_metrics()
        
        self.assertIsInstance(metrics, list)
        self.assertGreater(len(metrics), 0)
        
        # Check for discovery-specific metrics
        metric_names = [m.metric_name for m in metrics]
        self.assertIn("DiscoveredServices", metric_names)


def run_integration_tests():
    """Run integration tests with real AWS services (if credentials available)"""
    print("Running integration tests...")
    
    try:
        import boto3
        
        # Test AWS connectivity
        try:
            sts = boto3.client('sts')
            account_id = sts.get_caller_identity()['Account']
            print(f"✓ AWS connectivity verified (Account: {account_id})")
        except Exception as e:
            print(f"✗ AWS connectivity failed: {e}")
            print("  Skipping AWS-dependent tests")
            return
        
        # Test basic EC2 access
        try:
            ec2 = boto3.client('ec2', region_name='us-east-1')
            response = ec2.describe_vpcs(MaxResults=1)
            print(f"✓ EC2 access verified ({len(response['Vpcs'])} VPCs found)")
        except Exception as e:
            print(f"✗ EC2 access failed: {e}")
        
        # Test CloudWatch access
        try:
            cloudwatch = boto3.client('cloudwatch', region_name='us-east-1')
            response = cloudwatch.list_metrics(MaxRecords=1)
            print(f"✓ CloudWatch access verified")
        except Exception as e:
            print(f"✗ CloudWatch access failed: {e}")
        
        # Test CloudWatch Logs access
        try:
            logs = boto3.client('logs', region_name='us-east-1')
            response = logs.describe_log_groups(limit=1)
            print(f"✓ CloudWatch Logs access verified")
        except Exception as e:
            print(f"✗ CloudWatch Logs access failed: {e}")
    
    except ImportError:
        print("✗ boto3 not available, skipping integration tests")


def run_performance_tests():
    """Run performance tests for the monitoring system"""
    print("\nRunning performance tests...")
    
    # Test configuration loading performance
    start_time = time.time()
    config_manager = MultiTargetConfigManager()
    load_time = time.time() - start_time
    print(f"✓ Configuration loading: {load_time:.3f}s")
    
    # Test discovery rule evaluation
    discovery = DynamicTargetDiscovery(config_manager)
    
    start_time = time.time()
    for i in range(100):
        # Simulate service validation
        mock_service = DiscoveredService(
            instance_id=f"i-test{i}",
            name=f"Test Service {i}",
            private_ip=f"10.0.0.{i}",
            public_ip="",
            vpc_id="vpc-test",
            region="us-east-1",
            account_id="123456789012",
            service_type="ec2",
            ports=[80],
            tags={"Type": "web"},
            discovery_rule="WebApplications",
            discovered_at=datetime.now(timezone.utc)
        )
        
        for rule in discovery.discovery_rules.values():
            discovery._is_valid_service(mock_service, rule)
    
    validation_time = time.time() - start_time
    print(f"✓ Service validation (100 services): {validation_time:.3f}s")
    
    # Test metric collection performance
    shared_state = SharedState()
    cloudwatch = CloudWatchIntegration(config_manager, shared_state)
    
    start_time = time.time()
    for i in range(50):
        metrics = cloudwatch._collect_current_metrics()
    
    collection_time = time.time() - start_time
    print(f"✓ Metric collection (50 iterations): {collection_time:.3f}s")


if __name__ == "__main__":
    print("🛡️  Enhanced DDoS Guard Multi-Target Monitoring System")
    print("=" * 60)
    print("Running comprehensive test suite...\n")
    
    # Run unit tests
    print("1. Unit Tests")
    print("-" * 20)
    unittest.main(argv=[''], exit=False, verbosity=2)
    
    # Run integration tests
    print("\n2. Integration Tests")
    print("-" * 20)
    run_integration_tests()
    
    # Run performance tests
    print("\n3. Performance Tests")
    print("-" * 20)
    run_performance_tests()
    
    print("\n" + "=" * 60)
    print("✅ Test suite completed!")
    print("\nTo start the enhanced monitoring system:")
    print("  python -m ddos_guard.main --enable-cross-vpc --enable-discovery --enable-cloudwatch")
    print("\nTo access the enhanced dashboard:")
    print("  http://127.0.0.1:5000/")
    print("  Default credentials: admin / ddos123")
