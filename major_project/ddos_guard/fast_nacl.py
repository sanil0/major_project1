from __future__ import annotations

import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple
import asyncio

import boto3
from botocore.exceptions import ClientError

from .config import (
    AWS_REGION,
    TARGET_INSTANCE_ID,
    ALLOW_RULE_START,
    ALLOW_RULE_END,
    DENY_RULE_START,
    DENY_RULE_END,
    MONITORED_PORTS
)
from .utils import log_info, log_warn, log_error


@dataclass
class RuleOperation:
    """Represents a single NACL rule operation"""
    operation: str  # 'add_deny', 'remove_deny', 'add_allow'
    src_ip: str
    ports: List[int]
    priority: int = 0  # Higher priority = more urgent
    timestamp: float = 0.0
    
    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


@dataclass
class BatchRuleOperation:
    """Batch of rule operations for efficient processing"""
    operations: List[RuleOperation]
    nacl_id: str
    estimated_time: float = 0.0


class FastNetworkAclManager:
    """
    Optimized Network ACL manager with:
    - Batch operations for faster blocking
    - Rule prioritization for critical threats  
    - Asynchronous processing
    - Connection pooling
    - Rule pre-allocation
    - Concurrent operations
    """
    
    def __init__(self, dry_run: bool = False, max_workers: int = 8):
        self._dry_run = dry_run
        self._max_workers = max_workers
        
        # AWS clients with connection pooling
        self._ec2 = boto3.client(
            "ec2", 
            region_name=AWS_REGION,
            config=boto3.session.Config(
                max_pool_connections=max_workers * 2,
                retries={'max_attempts': 3}
            )
        )
        
        # Network ACL discovery cache
        self._nacl_id: Optional[str] = None
        self._subnet_id: Optional[str] = None
        self._discovery_lock = threading.RLock()
        
        # Rule number management
        self._allocated_deny_rules: Set[int] = set()
        self._allocated_allow_rules: Set[int] = set()
        self._rule_pool_lock = threading.RLock()
        
        # Operation queue for batching
        self._operation_queue: deque = deque()
        self._queue_lock = threading.RLock()
        self._processing = False
        
        # Executor for concurrent operations
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        
        # Performance tracking
        self._stats = {
            'rules_created': 0,
            'rules_deleted': 0,
            'batch_operations': 0,
            'avg_batch_time': 0.0,
            'errors': 0
        }
        self._stats_lock = threading.RLock()
        
        log_info(f"Fast NACL manager initialized with {max_workers} workers")
    
    def start_batch_processor(self) -> None:
        """Start the batch processing system"""
        if self._processing:
            return
        
        self._processing = True
        
        # Start batch processor thread
        processor_thread = threading.Thread(
            target=self._batch_processor_loop, daemon=True
        )
        processor_thread.start()
        
        log_info("Batch NACL processor started")
    
    def stop_batch_processor(self) -> None:
        """Stop the batch processing system"""
        self._processing = False
        self._executor.shutdown(wait=True)
        log_info("Batch NACL processor stopped")
    
    def discover_nacl(self, instance_id: str = TARGET_INSTANCE_ID) -> Tuple[str, str]:
        """Discover NACL ID and subnet ID for the target instance"""
        with self._discovery_lock:
            if self._nacl_id and self._subnet_id:
                return self._nacl_id, self._subnet_id
            
            try:
                # Get instance details
                response = self._ec2.describe_instances(InstanceIds=[instance_id])
                reservations = response["Reservations"]
                
                if not reservations or not reservations[0]["Instances"]:
                    raise RuntimeError(f"Instance not found: {instance_id}")
                
                instance = reservations[0]["Instances"][0]
                subnet_id = instance["SubnetId"]
                
                # Find associated NACL
                nacl_response = self._ec2.describe_network_acls(
                    Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
                )
                
                if not nacl_response["NetworkAcls"]:
                    raise RuntimeError(f"No Network ACL found for subnet {subnet_id}")
                
                nacl_id = nacl_response["NetworkAcls"][0]["NetworkAclId"]
                
                # Cache the results
                self._nacl_id = nacl_id
                self._subnet_id = subnet_id
                
                log_info(f"Discovered NACL {nacl_id} for subnet {subnet_id}")
                return nacl_id, subnet_id
                
            except Exception as e:
                log_error(f"Failed to discover NACL: {e}")
                raise
    
    def pre_allocate_rule_numbers(self, deny_count: int = 100, allow_count: int = 20) -> None:
        """Pre-allocate rule numbers for faster rule creation"""
        nacl_id, _ = self.discover_nacl()
        
        try:
            # Get current rules
            existing_rules = self._get_existing_rules(nacl_id)
            used_deny = set()
            used_allow = set()
            
            for rule in existing_rules:
                rule_num = rule["RuleNumber"]
                if DENY_RULE_START <= rule_num <= DENY_RULE_END:
                    used_deny.add(rule_num)
                elif ALLOW_RULE_START <= rule_num <= ALLOW_RULE_END:
                    used_allow.add(rule_num)
            
            with self._rule_pool_lock:
                # Pre-allocate deny rules
                for rule_num in range(DENY_RULE_START, DENY_RULE_END + 1):
                    if rule_num not in used_deny and len(self._allocated_deny_rules) < deny_count:
                        self._allocated_deny_rules.add(rule_num)
                
                # Pre-allocate allow rules
                for rule_num in range(ALLOW_RULE_START, ALLOW_RULE_END + 1):
                    if rule_num not in used_allow and len(self._allocated_allow_rules) < allow_count:
                        self._allocated_allow_rules.add(rule_num)
            
            log_info(f"Pre-allocated {len(self._allocated_deny_rules)} deny rules, "
                    f"{len(self._allocated_allow_rules)} allow rules")
            
        except Exception as e:
            log_warn(f"Rule pre-allocation failed: {e}")
    
    def _get_existing_rules(self, nacl_id: str) -> List[Dict]:
        """Get existing NACL rules"""
        response = self._ec2.describe_network_acls(NetworkAclIds=[nacl_id])
        nacl = response["NetworkAcls"][0]
        return [rule for rule in nacl["Entries"] if not rule["Egress"]]
    
    def _allocate_rule_number(self, rule_type: str) -> Optional[int]:
        """Allocate a rule number from the pre-allocated pool"""
        with self._rule_pool_lock:
            if rule_type == 'deny':
                if self._allocated_deny_rules:
                    return self._allocated_deny_rules.pop()
                # Fallback: find first available
                existing = self._get_used_rule_numbers(DENY_RULE_START, DENY_RULE_END)
                for rule_num in range(DENY_RULE_START, DENY_RULE_END + 1):
                    if rule_num not in existing:
                        return rule_num
            
            elif rule_type == 'allow':
                if self._allocated_allow_rules:
                    return self._allocated_allow_rules.pop()
                # Fallback: find first available
                existing = self._get_used_rule_numbers(ALLOW_RULE_START, ALLOW_RULE_END)
                for rule_num in range(ALLOW_RULE_START, ALLOW_RULE_END + 1):
                    if rule_num not in existing:
                        return rule_num
        
        return None
    
    def _get_used_rule_numbers(self, start: int, end: int) -> Set[int]:
        """Get currently used rule numbers in a range"""
        nacl_id, _ = self.discover_nacl()
        rules = self._get_existing_rules(nacl_id)
        return {rule["RuleNumber"] for rule in rules if start <= rule["RuleNumber"] <= end}
    
    def add_deny_immediate(self, src_ip: str, ports: List[int] = None, priority: int = 10) -> List[int]:
        """Add deny rules immediately (bypass queue for critical threats)"""
        if ports is None:
            ports = MONITORED_PORTS
        
        nacl_id, _ = self.discover_nacl()
        created_rules = []
        
        if self._dry_run:
            log_warn(f"DRY RUN: Would deny {src_ip} on ports {ports}")
            return [9999] * len(ports)  # Mock rule numbers
        
        # Use thread pool for concurrent rule creation
        futures = []
        for port in ports:
            future = self._executor.submit(self._create_deny_rule, nacl_id, src_ip, port)
            futures.append(future)
        
        # Wait for all rules to be created
        for future in as_completed(futures, timeout=30):
            try:
                rule_number = future.result()
                if rule_number:
                    created_rules.append(rule_number)
            except Exception as e:
                log_error(f"Failed to create deny rule for {src_ip}: {e}")
                with self._stats_lock:
                    self._stats['errors'] += 1
        
        if created_rules:
            log_warn(f"IMMEDIATE BLOCK: {src_ip} - Rules: {created_rules}")
            with self._stats_lock:
                self._stats['rules_created'] += len(created_rules)
        
        return created_rules
    
    def _create_deny_rule(self, nacl_id: str, src_ip: str, port: int) -> Optional[int]:
        """Create a single deny rule"""
        rule_number = self._allocate_rule_number('deny')
        if not rule_number:
            log_error(f"No available rule numbers for deny rule")
            return None
        
        try:
            self._ec2.create_network_acl_entry(
                NetworkAclId=nacl_id,
                RuleNumber=rule_number,
                Protocol="6",  # TCP
                RuleAction="deny",
                Egress=False,
                CidrBlock=f"{src_ip}/32",
                PortRange={"From": port, "To": port}
            )
            return rule_number
            
        except ClientError as e:
            error_code = e.response.get("Error", {}).get("Code", "")
            
            if error_code == "NetworkAclEntryAlreadyExists":
                # Try to replace the existing rule
                try:
                    self._ec2.replace_network_acl_entry(
                        NetworkAclId=nacl_id,
                        RuleNumber=rule_number,
                        Protocol="6",
                        RuleAction="deny",
                        Egress=False,
                        CidrBlock=f"{src_ip}/32",
                        PortRange={"From": port, "To": port}
                    )
                    return rule_number
                except Exception as replace_error:
                    log_error(f"Failed to replace rule {rule_number}: {replace_error}")
                    return None
            else:
                log_error(f"Failed to create deny rule {rule_number}: {e}")
                return None
    
    def queue_operation(self, operation: RuleOperation) -> None:
        """Queue a rule operation for batch processing"""
        with self._queue_lock:
            self._operation_queue.append(operation)
    
    def add_deny_queued(self, src_ip: str, ports: List[int] = None, priority: int = 5) -> None:
        """Queue a deny operation for batch processing"""
        if ports is None:
            ports = MONITORED_PORTS
        
        operation = RuleOperation(
            operation='add_deny',
            src_ip=src_ip,
            ports=ports,
            priority=priority
        )
        
        self.queue_operation(operation)
    
    def remove_deny_queued(self, src_ip: str, ports: List[int] = None, priority: int = 1) -> None:
        """Queue a remove deny operation for batch processing"""
        if ports is None:
            ports = MONITORED_PORTS
        
        operation = RuleOperation(
            operation='remove_deny',
            src_ip=src_ip,
            ports=ports,
            priority=priority
        )
        
        self.queue_operation(operation)
    
    def _batch_processor_loop(self) -> None:
        """Main batch processing loop"""
        while self._processing:
            try:
                batch_operations = self._collect_batch_operations()
                
                if batch_operations:
                    start_time = time.time()
                    self._execute_batch_operations(batch_operations)
                    
                    # Update performance stats
                    batch_time = time.time() - start_time
                    with self._stats_lock:
                        self._stats['batch_operations'] += 1
                        if self._stats['avg_batch_time'] == 0:
                            self._stats['avg_batch_time'] = batch_time
                        else:
                            self._stats['avg_batch_time'] = (
                                self._stats['avg_batch_time'] * 0.8 + batch_time * 0.2
                            )
                
                time.sleep(0.5)  # Check for new operations every 500ms
                
            except Exception as e:
                if self._processing:
                    log_error(f"Batch processor error: {e}")
                time.sleep(1)
    
    def _collect_batch_operations(self) -> List[RuleOperation]:
        """Collect operations from queue for batch processing"""
        operations = []
        max_batch_size = 20  # AWS API rate limits
        
        with self._queue_lock:
            # Collect up to max_batch_size operations, prioritizing by priority
            available_ops = list(self._operation_queue)
            available_ops.sort(key=lambda op: (-op.priority, op.timestamp))
            
            for _ in range(min(max_batch_size, len(available_ops))):
                if self._operation_queue:
                    operations.append(self._operation_queue.popleft())
        
        return operations
    
    def _execute_batch_operations(self, operations: List[RuleOperation]) -> None:
        """Execute a batch of rule operations"""
        if not operations:
            return
        
        nacl_id, _ = self.discover_nacl()
        
        # Group operations by type for more efficient processing
        add_deny_ops = [op for op in operations if op.operation == 'add_deny']
        remove_deny_ops = [op for op in operations if op.operation == 'remove_deny']
        
        # Process adds first (more urgent)
        if add_deny_ops:
            self._execute_add_deny_batch(nacl_id, add_deny_ops)
        
        # Then process removes
        if remove_deny_ops:
            self._execute_remove_deny_batch(nacl_id, remove_deny_ops)
    
    def _execute_add_deny_batch(self, nacl_id: str, operations: List[RuleOperation]) -> None:
        """Execute a batch of add deny operations"""
        if self._dry_run:
            for op in operations:
                log_warn(f"DRY RUN: Would batch deny {op.src_ip} on ports {op.ports}")
            return
        
        futures = []
        
        for operation in operations:
            for port in operation.ports:
                future = self._executor.submit(
                    self._create_deny_rule, nacl_id, operation.src_ip, port
                )
                futures.append((future, operation.src_ip, port))
        
        # Process results
        successful_blocks = []
        for future, src_ip, port in futures:
            try:
                rule_number = future.result(timeout=10)
                if rule_number:
                    successful_blocks.append(f"{src_ip}:{port}")
            except Exception as e:
                log_error(f"Batch deny failed for {src_ip}:{port}: {e}")
                with self._stats_lock:
                    self._stats['errors'] += 1
        
        if successful_blocks:
            log_warn(f"BATCH BLOCKED: {len(successful_blocks)} rules created")
            with self._stats_lock:
                self._stats['rules_created'] += len(successful_blocks)
    
    def _execute_remove_deny_batch(self, nacl_id: str, operations: List[RuleOperation]) -> None:
        """Execute a batch of remove deny operations"""
        if self._dry_run:
            for op in operations:
                log_info(f"DRY RUN: Would batch unblock {op.src_ip} on ports {op.ports}")
            return
        
        # Get current rules to find what to remove
        existing_rules = self._get_existing_rules(nacl_id)
        
        futures = []
        for operation in operations:
            src_cidr = f"{operation.src_ip}/32"
            
            # Find rules to remove for this IP and ports
            for rule in existing_rules:
                if (rule.get("RuleAction") == "deny" and
                    rule.get("Protocol") == "6" and
                    rule.get("CidrBlock") == src_cidr and
                    DENY_RULE_START <= rule["RuleNumber"] <= DENY_RULE_END):
                    
                    port_range = rule.get("PortRange", {})
                    port = port_range.get("From")
                    
                    if port in operation.ports:
                        future = self._executor.submit(
                            self._remove_deny_rule, nacl_id, rule["RuleNumber"]
                        )
                        futures.append((future, operation.src_ip, port, rule["RuleNumber"]))
        
        # Process results
        removed_rules = []
        for future, src_ip, port, rule_number in futures:
            try:
                success = future.result(timeout=10)
                if success:
                    removed_rules.append(f"{src_ip}:{port}")
                    # Return rule number to pool
                    with self._rule_pool_lock:
                        self._allocated_deny_rules.add(rule_number)
            except Exception as e:
                log_error(f"Batch remove failed for {src_ip}:{port}: {e}")
                with self._stats_lock:
                    self._stats['errors'] += 1
        
        if removed_rules:
            log_info(f"BATCH UNBLOCKED: {len(removed_rules)} rules removed")
            with self._stats_lock:
                self._stats['rules_deleted'] += len(removed_rules)
    
    def _remove_deny_rule(self, nacl_id: str, rule_number: int) -> bool:
        """Remove a single deny rule"""
        try:
            self._ec2.delete_network_acl_entry(
                NetworkAclId=nacl_id,
                RuleNumber=rule_number,
                Egress=False
            )
            return True
        except Exception as e:
            log_error(f"Failed to remove rule {rule_number}: {e}")
            return False
    
    def get_performance_stats(self) -> Dict[str, any]:
        """Get performance statistics"""
        with self._stats_lock:
            stats = self._stats.copy()
        
        with self._queue_lock:
            stats['queue_length'] = len(self._operation_queue)
        
        with self._rule_pool_lock:
            stats['pre_allocated_deny_rules'] = len(self._allocated_deny_rules)
            stats['pre_allocated_allow_rules'] = len(self._allocated_allow_rules)
        
        return stats
    
    def flush_queue(self) -> None:
        """Process all queued operations immediately"""
        while True:
            operations = self._collect_batch_operations()
            if not operations:
                break
            
            log_info(f"Flushing {len(operations)} queued operations")
            self._execute_batch_operations(operations)
    
    def cleanup_all_managed_rules(self) -> List[int]:
        """Remove all managed rules (allow and deny ranges)"""
        nacl_id, _ = self.discover_nacl()
        existing_rules = self._get_existing_rules(nacl_id)
        
        managed_rules = [
            rule for rule in existing_rules
            if ((ALLOW_RULE_START <= rule["RuleNumber"] <= ALLOW_RULE_END) or
                (DENY_RULE_START <= rule["RuleNumber"] <= DENY_RULE_END))
        ]
        
        if self._dry_run:
            log_info(f"DRY RUN: Would remove {len(managed_rules)} managed rules")
            return [rule["RuleNumber"] for rule in managed_rules]
        
        # Remove rules concurrently
        futures = []
        for rule in managed_rules:
            future = self._executor.submit(
                self._remove_deny_rule, nacl_id, rule["RuleNumber"]
            )
            futures.append((future, rule["RuleNumber"]))
        
        removed_rules = []
        for future, rule_number in futures:
            try:
                if future.result(timeout=10):
                    removed_rules.append(rule_number)
            except Exception as e:
                log_warn(f"Failed to remove rule {rule_number}: {e}")
        
        log_info(f"Cleaned up {len(removed_rules)} managed rules")
        return removed_rules
