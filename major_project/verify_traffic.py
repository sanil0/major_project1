#!/usr/bin/env python3
"""
Traffic Verification Diagnostic Script
This script helps diagnose why the DDoS Guard system isn't detecting traffic
"""

import boto3
import time
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any
import os

def print_header(title: str):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)

def print_section(title: str):
    print(f"\n--- {title} ---")

def check_environment():
    """Check environment configuration"""
    print_header("ENVIRONMENT CONFIGURATION CHECK")
    
    config = {
        'AWS_REGION': os.getenv('AWS_REGION', 'us-east-1'),
        'TARGET_VPC_ID': os.getenv('TARGET_VPC_ID', 'vpc-08678fdd62e6bbc2d'),
        'TARGET_INSTANCE_ID': os.getenv('TARGET_INSTANCE_ID', 'i-02fdd343671fbf558'),
        'TARGET_PRIVATE_IP': os.getenv('TARGET_PRIVATE_IP', '10.0.0.5'),
        'LOG_GROUP_NAME': os.getenv('LOG_GROUP_NAME', ''),
    }
    
    for key, value in config.items():
        status = "✅ SET" if value else "❌ NOT SET"
        print(f"{key}: {value} {status}")
    
    return config

def check_aws_credentials():
    """Check AWS credentials and permissions"""
    print_header("AWS CREDENTIALS CHECK")
    
    try:
        sts = boto3.client('sts')
        identity = sts.get_caller_identity()
        print(f"✅ AWS Account: {identity['Account']}")
        print(f"✅ User/Role: {identity['Arn']}")
        return True
    except Exception as e:
        print(f"❌ AWS Credentials Error: {e}")
        return False

def check_vpc_flow_logs(region: str, vpc_id: str):
    """Check VPC Flow Logs configuration"""
    print_header("VPC FLOW LOGS CHECK")
    
    try:
        ec2 = boto3.client('ec2', region_name=region)
        
        # Get all flow logs
        response = ec2.describe_flow_logs()
        flow_logs = response.get('FlowLogs', [])
        
        print(f"Found {len(flow_logs)} total flow logs in {region}")
        
        # Find flow logs for our VPC
        vpc_flow_logs = [fl for fl in flow_logs if fl.get('ResourceId') == vpc_id]
        
        if not vpc_flow_logs:
            print(f"❌ No VPC Flow Logs found for VPC {vpc_id}")
            print("\n🔧 TO FIX: Enable VPC Flow Logs:")
            print(f"aws ec2 create-flow-logs --resource-type VPC --resource-ids {vpc_id} --traffic-type ALL --log-destination-type cloud-watch-logs --log-group-name /aws/vpc/flowlogs")
            return None
        
        print(f"✅ Found {len(vpc_flow_logs)} flow logs for VPC {vpc_id}")
        
        for i, fl in enumerate(vpc_flow_logs):
            print(f"\nFlow Log {i+1}:")
            print(f"  ID: {fl.get('FlowLogId')}")
            print(f"  Status: {fl.get('FlowLogStatus')}")
            print(f"  Traffic Type: {fl.get('TrafficType')}")
            print(f"  Log Destination: {fl.get('LogDestination')}")
            print(f"  Log Group: {fl.get('LogGroupName')}")
            
            if fl.get('FlowLogStatus') != 'ACTIVE':
                print(f"  ❌ Status is {fl.get('FlowLogStatus')} (should be ACTIVE)")
            else:
                print(f"  ✅ Status is ACTIVE")
        
        return vpc_flow_logs[0].get('LogGroupName')
        
    except Exception as e:
        print(f"❌ Error checking VPC Flow Logs: {e}")
        return None

def check_cloudwatch_log_groups(region: str, log_group_name: str = None):
    """Check CloudWatch Log Groups"""
    print_header("CLOUDWATCH LOG GROUPS CHECK")
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        if log_group_name:
            # Check specific log group
            try:
                response = logs_client.describe_log_groups(logGroupNamePrefix=log_group_name)
                log_groups = response.get('logGroups', [])
                
                if log_groups:
                    print(f"✅ Found log group: {log_group_name}")
                    for lg in log_groups:
                        print(f"  Retention Days: {lg.get('retentionInDays', 'Never Expire')}")
                        print(f"  Stored Bytes: {lg.get('storedBytes', 0):,}")
                        print(f"  Creation Time: {datetime.fromtimestamp(lg.get('creationTime', 0)/1000)}")
                    return log_group_name
                else:
                    print(f"❌ Log group not found: {log_group_name}")
            except Exception as e:
                print(f"❌ Error accessing log group {log_group_name}: {e}")
        
        # List all VPC flow log groups
        print_section("All VPC Flow Log Groups")
        response = logs_client.describe_log_groups(logGroupNamePrefix='/aws/vpc')
        vpc_log_groups = response.get('logGroups', [])
        
        if not vpc_log_groups:
            print("❌ No VPC flow log groups found")
            return None
            
        for lg in vpc_log_groups:
            name = lg['logGroupName']
            stored_bytes = lg.get('storedBytes', 0)
            print(f"  📊 {name} - {stored_bytes:,} bytes")
        
        # Return the first one if no specific group provided
        if vpc_log_groups and not log_group_name:
            return vpc_log_groups[0]['logGroupName']
            
        return log_group_name
        
    except Exception as e:
        print(f"❌ Error checking CloudWatch log groups: {e}")
        return None

def test_flow_logs_query(region: str, log_group_name: str, target_ip: str):
    """Test actual flow logs query"""
    print_header("FLOW LOGS QUERY TEST")
    
    if not log_group_name:
        print("❌ No log group available for testing")
        return
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        # Build the query (same as the DDoS Guard system uses)
        end_time = datetime.now(timezone.utc) - timedelta(seconds=60)  # 1 minute ago to account for delay
        start_time = end_time - timedelta(minutes=10)  # Look back 10 minutes
        
        query = (
            f"fields srcAddr, dstAddr, dstPort, action, protocol, bytes, packets, end "
            f"| filter dstAddr='{target_ip}' and dstPort in [80,443] and action='ACCEPT' and protocol=6 "
            f"| stats count() as conn, sum(packets) as packets, sum(bytes) as bytes, max(end) as lastSeen by srcAddr "
            f"| sort conn desc | limit 100"
        )
        
        print(f"📝 Log Group: {log_group_name}")
        print(f"📝 Target IP: {target_ip}")
        print(f"📝 Time Range: {start_time.strftime('%H:%M:%S')} - {end_time.strftime('%H:%M:%S')}")
        print(f"📝 Query: {query}")
        print("\n🔄 Running query...")
        
        # Start query
        response = logs_client.start_query(
            logGroupName=log_group_name,
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=query
        )
        
        query_id = response['queryId']
        print(f"📋 Query ID: {query_id}")
        
        # Wait for results
        for i in range(30):  # Wait up to 30 seconds
            time.sleep(1)
            result = logs_client.get_query_results(queryId=query_id)
            status = result.get('status')
            
            print(f"\r⏳ Status: {status} ({i+1}s)", end='', flush=True)
            
            if status in ['Complete', 'Failed', 'Cancelled']:
                break
        
        print()  # New line
        
        if status == 'Complete':
            results = result.get('results', [])
            print(f"✅ Query completed! Found {len(results)} traffic records")
            
            if results:
                print("\n📊 TRAFFIC FOUND:")
                for i, row in enumerate(results[:10]):  # Show first 10
                    data = {cell['field']: cell['value'] for cell in row}
                    print(f"  {i+1}. Source IP: {data.get('srcAddr', 'N/A')}")
                    print(f"     Connections: {data.get('conn', 'N/A')}")
                    print(f"     Packets: {data.get('packets', 'N/A')}")
                    print(f"     Bytes: {data.get('bytes', 'N/A')}")
                    print()
            else:
                print("❌ No traffic found in the last 10 minutes")
                print("\n🔧 TROUBLESHOOTING:")
                print("1. Make sure you're accessing your webapp during this test")
                print("2. Verify your webapp routes to the correct private IP")
                print("3. Check if VPC Flow Logs are capturing traffic")
                
        else:
            print(f"❌ Query failed with status: {status}")
            
    except Exception as e:
        print(f"❌ Error running flow logs query: {e}")

def test_webapp_access(target_public_ip: str):
    """Test webapp accessibility"""
    print_header("WEBAPP ACCESS TEST")
    
    try:
        import requests
        
        url = f"http://{target_public_ip}"
        print(f"🌐 Testing webapp access: {url}")
        
        response = requests.get(url, timeout=10)
        print(f"✅ Response Code: {response.status_code}")
        print(f"✅ Response Size: {len(response.content)} bytes")
        
        return True
        
    except ImportError:
        print("⚠️ requests library not installed - skipping webapp test")
        print("Run: pip install requests")
        return False
    except Exception as e:
        print(f"❌ Webapp access failed: {e}")
        return False

def main():
    print_header("DDOS GUARD TRAFFIC VERIFICATION DIAGNOSTIC")
    print("This script will help diagnose why traffic isn't being detected")
    
    # Step 1: Check environment
    config = check_environment()
    
    # Step 2: Check AWS credentials
    if not check_aws_credentials():
        return
    
    # Step 3: Test webapp access
    test_webapp_access("3.238.134.197")
    
    # Step 4: Check VPC Flow Logs
    flow_log_group = check_vpc_flow_logs(config['AWS_REGION'], config['TARGET_VPC_ID'])
    
    # Step 5: Check CloudWatch Log Groups
    log_group = check_cloudwatch_log_groups(config['AWS_REGION'], flow_log_group)
    
    # Step 6: Test actual query
    if log_group:
        print("\n🔄 NOW: Please refresh your webapp a few times, then press Enter to test...")
        input()
        test_flow_logs_query(config['AWS_REGION'], log_group, config['TARGET_PRIVATE_IP'])
    
    print_header("DIAGNOSTIC COMPLETE")
    print("If no issues were found but traffic still isn't detected:")
    print("1. VPC Flow Logs may have a 5-15 minute delivery delay")
    print("2. Your webapp traffic might not be routing through the monitored IP")
    print("3. Flow logs might be configured for a different log destination")

if __name__ == "__main__":
    main()
