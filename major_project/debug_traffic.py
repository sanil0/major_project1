#!/usr/bin/env python3
"""
Complete DDoS Guard Traffic Debugging Script
"""

import boto3
import time
import json
from datetime import datetime, timedelta, timezone
import os

def print_header(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print('='*60)

def test_log_group_access():
    """Test access to the DDoSFlowLogs group"""
    print_header("LOG GROUP ACCESS TEST")
    
    region = 'us-east-1'
    log_group_name = 'DDoSFlowLogs'
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        # Check if log group exists
        response = logs_client.describe_log_groups(logGroupNamePrefix=log_group_name)
        log_groups = response.get('logGroups', [])
        
        if not log_groups:
            print(f"❌ Log group '{log_group_name}' not found!")
            
            # List all available log groups
            print("\n📋 Available log groups:")
            all_response = logs_client.describe_log_groups()
            for lg in all_response.get('logGroups', [])[:20]:
                name = lg['logGroupName']
                stored_bytes = lg.get('storedBytes', 0)
                print(f"  - {name} ({stored_bytes:,} bytes)")
            return False
        
        lg = log_groups[0]
        print(f"✅ Found log group: {log_group_name}")
        print(f"   Stored Bytes: {lg.get('storedBytes', 0):,}")
        print(f"   Retention Days: {lg.get('retentionInDays', 'Never Expire')}")
        print(f"   Creation Time: {datetime.fromtimestamp(lg.get('creationTime', 0)/1000)}")
        
        # Check for recent log streams
        streams_response = logs_client.describe_log_streams(
            logGroupName=log_group_name,
            orderBy='LastEventTime',
            descending=True,
            limit=5
        )
        
        streams = streams_response.get('logStreams', [])
        print(f"\n📊 Recent log streams ({len(streams)} found):")
        
        if streams:
            for i, stream in enumerate(streams):
                last_event = stream.get('lastEventTime')
                if last_event:
                    last_time = datetime.fromtimestamp(last_event/1000)
                    print(f"  {i+1}. {stream['logStreamName']} - Last: {last_time}")
                else:
                    print(f"  {i+1}. {stream['logStreamName']} - No events")
        else:
            print("  ❌ No log streams found - Flow Logs may not be working!")
        
        return True
        
    except Exception as e:
        print(f"❌ Error accessing log group: {e}")
        return False

def test_raw_flow_logs_query():
    """Test a very basic flow logs query to see ANY traffic"""
    print_header("RAW FLOW LOGS QUERY TEST")
    
    region = 'us-east-1'
    log_group_name = 'DDoSFlowLogs'
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        # Very basic query - just get any recent flow logs
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=15)  # Look back 15 minutes
        
        basic_query = "fields @timestamp, srcaddr, dstaddr, srcport, dstport, protocol, action | limit 10"
        
        print(f"⏰ Time range: {start_time.strftime('%H:%M:%S')} - {end_time.strftime('%H:%M:%S')}")
        print(f"📝 Query: {basic_query}")
        print("🔄 Running basic query to see ANY flow logs...")
        
        response = logs_client.start_query(
            logGroupName=log_group_name,
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=basic_query
        )
        
        query_id = response['queryId']
        
        # Wait for results
        for i in range(30):
            time.sleep(1)
            result = logs_client.get_query_results(queryId=query_id)
            status = result.get('status')
            
            print(f"\r⏳ Status: {status} ({i+1}s)", end='', flush=True)
            
            if status == 'Complete':
                results = result.get('results', [])
                print(f"\n✅ Basic query found {len(results)} flow log entries!")
                
                if results:
                    print("\n📊 SAMPLE FLOW LOGS:")
                    for j, row in enumerate(results[:5]):
                        data = {cell['field']: cell['value'] for cell in row}
                        print(f"  {j+1}. {data.get('srcaddr', 'N/A')} → {data.get('dstaddr', 'N/A')}:{data.get('dstport', 'N/A')} ({data.get('action', 'N/A')})")
                    
                    return True
                else:
                    print("\n❌ No flow logs found at all!")
                    print("This means:")
                    print("1. VPC Flow Logs are not enabled, or")
                    print("2. They're not being delivered to this log group, or") 
                    print("3. There's no network traffic in your VPC")
                    return False
                
            elif status in ['Failed', 'Cancelled']:
                print(f"\n❌ Query failed: {status}")
                return False
        
        print(f"\n⏰ Query timed out after 30 seconds")
        return False
        
    except Exception as e:
        print(f"❌ Error running basic query: {e}")
        return False

def test_specific_target_query():
    """Test the exact query DDoS Guard uses"""
    print_header("DDOS GUARD SPECIFIC QUERY TEST")
    
    region = 'us-east-1'
    log_group_name = 'DDoSFlowLogs'
    target_ip = '10.0.0.5'
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        # Exact query from DDoS Guard system
        end_time = datetime.now(timezone.utc) - timedelta(seconds=60)  # 1 min ago for delivery delay
        start_time = end_time - timedelta(minutes=10)  # Look back 10 minutes
        
        # This is the EXACT query from flowlogs_detector.py
        ddos_query = (
            f"fields srcAddr, dstAddr, dstPort, action, protocol, bytes, packets, end "
            f"| filter dstAddr='{target_ip}' and dstPort in [80,443] and action='ACCEPT' and protocol=6 "
            f"| stats count() as conn, sum(packets) as packets, sum(bytes) as bytes, max(end) as lastSeen by srcAddr "
            f"| sort conn desc | limit 5000"
        )
        
        print(f"🎯 Target IP: {target_ip}")
        print(f"⏰ Time range: {start_time.strftime('%H:%M:%S')} - {end_time.strftime('%H:%M:%S')}")
        print(f"📝 DDoS Guard Query:")
        print(f"   {ddos_query}")
        print("🔄 Running DDoS Guard specific query...")
        
        response = logs_client.start_query(
            logGroupName=log_group_name,
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=ddos_query
        )
        
        query_id = response['queryId']
        
        # Wait for results
        for i in range(30):
            time.sleep(1)
            result = logs_client.get_query_results(queryId=query_id)
            status = result.get('status')
            
            print(f"\r⏳ Status: {status} ({i+1}s)", end='', flush=True)
            
            if status == 'Complete':
                results = result.get('results', [])
                print(f"\n✅ DDoS Guard query found {len(results)} traffic records!")
                
                if results:
                    print("\n📊 TRAFFIC TO YOUR TARGET:")
                    for j, row in enumerate(results):
                        data = {cell['field']: cell['value'] for cell in row}
                        print(f"  {j+1}. Source: {data.get('srcAddr', 'N/A')}")
                        print(f"      Connections: {data.get('conn', 'N/A')}")
                        print(f"      Packets: {data.get('packets', 'N/A')}")
                        print(f"      Bytes: {data.get('bytes', 'N/A')}")
                        print()
                    
                    return True
                else:
                    print(f"\n❌ No traffic found to {target_ip}:80,443!")
                    print("\n🔧 TROUBLESHOOTING:")
                    print("1. Make sure you access http://34.239.155.230 (not 3.238.134.197)")
                    print("2. Verify your EC2 instance private IP is actually 10.0.0.5")
                    print("3. Check if traffic is being routed through a load balancer")
                    print("4. Verify VPC Flow Logs capture the right traffic type")
                    return False
                
            elif status in ['Failed', 'Cancelled']:
                print(f"\n❌ Query failed: {status}")
                return False
        
        print(f"\n⏰ Query timed out after 30 seconds")
        return False
        
    except Exception as e:
        print(f"❌ Error running DDoS Guard query: {e}")
        return False

def check_vpc_flow_logs_config():
    """Check VPC Flow Logs configuration"""
    print_header("VPC FLOW LOGS CONFIGURATION CHECK")
    
    region = 'us-east-1'
    vpc_id = 'vpc-08678fdd62e6bbc2d'
    
    try:
        ec2 = boto3.client('ec2', region_name=region)
        
        # Get flow logs for our VPC
        response = ec2.describe_flow_logs(
            Filters=[
                {'Name': 'resource-id', 'Values': [vpc_id]}
            ]
        )
        
        flow_logs = response.get('FlowLogs', [])
        
        if not flow_logs:
            print(f"❌ No flow logs found for VPC {vpc_id}")
            print("\n🔧 TO FIX: Create VPC Flow Logs:")
            print(f"aws ec2 create-flow-logs --resource-type VPC --resource-ids {vpc_id} --traffic-type ALL --log-destination-type cloud-watch-logs --log-group-name DDoSFlowLogs --region {region}")
            return False
        
        print(f"✅ Found {len(flow_logs)} flow log(s) for VPC {vpc_id}")
        
        for i, fl in enumerate(flow_logs):
            print(f"\nFlow Log {i+1}:")
            print(f"  ID: {fl.get('FlowLogId')}")
            print(f"  Status: {fl.get('FlowLogStatus')}")
            print(f"  Traffic Type: {fl.get('TrafficType')}")
            print(f"  Log Destination: {fl.get('LogDestination')}")
            print(f"  Log Group: {fl.get('LogGroupName')}")
            
            status = fl.get('FlowLogStatus')
            if status != 'ACTIVE':
                print(f"  ❌ Status: {status} (should be ACTIVE)")
            else:
                print(f"  ✅ Status: ACTIVE")
                
            # Check if it's going to our log group
            log_dest = fl.get('LogGroupName')
            if log_dest == 'DDoSFlowLogs':
                print(f"  ✅ Delivering to correct log group: {log_dest}")
            else:
                print(f"  ❌ Wrong log group: {log_dest} (expected: DDoSFlowLogs)")
        
        return True
        
    except Exception as e:
        print(f"❌ Error checking VPC Flow Logs: {e}")
        return False

def main():
    print_header("COMPLETE DDOS GUARD TRAFFIC DIAGNOSTIC")
    print("This will run a comprehensive check of your traffic detection setup")
    
    print(f"\n📍 Current time: {datetime.now()}")
    print("💡 Before running this test:")
    print("   1. Access http://34.239.155.230 several times")  
    print("   2. Wait 2-3 minutes for flow logs delivery")
    print("   3. Then run this diagnostic")
    
    input("\nPress Enter when ready...")
    
    # Step 1: Check VPC Flow Logs configuration
    flow_logs_ok = check_vpc_flow_logs_config()
    
    # Step 2: Check log group access
    log_group_ok = test_log_group_access()
    
    # Step 3: Test basic flow logs query
    if log_group_ok:
        basic_ok = test_raw_flow_logs_query()
        
        # Step 4: Test specific DDoS Guard query
        if basic_ok:
            specific_ok = test_specific_target_query()
        else:
            print("\n⚠️ Skipping specific query test - no flow logs found")
    
    print_header("DIAGNOSTIC SUMMARY")
    print(f"VPC Flow Logs Config: {'✅' if flow_logs_ok else '❌'}")
    print(f"Log Group Access: {'✅' if log_group_ok else '❌'}")
    
    if not flow_logs_ok:
        print("\n🔧 NEXT STEPS:")
        print("1. Enable VPC Flow Logs for your VPC")
        print("2. Make sure they deliver to 'DDoSFlowLogs' log group")
    elif not log_group_ok:
        print("\n🔧 NEXT STEPS:")
        print("1. Check if log group 'DDoSFlowLogs' exists")
        print("2. Verify AWS permissions for CloudWatch Logs")
    else:
        print("\n🔧 If still no traffic detected:")
        print("1. Verify you're accessing the correct webapp URL")
        print("2. Check VPC Flow Logs delivery delay (can be 5-15 minutes)")
        print("3. Ensure traffic actually reaches your EC2 instance")

if __name__ == "__main__":
    main()
