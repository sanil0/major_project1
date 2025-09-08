#!/usr/bin/env python3
"""
Quick traffic test - run this after refreshing your webapp
"""

import boto3
import time
from datetime import datetime, timedelta, timezone

def quick_test():
    print("🔍 QUICK TRAFFIC TEST")
    print("=" * 50)
    
    # Configuration
    region = 'us-east-1'
    target_ip = '10.0.0.5'
    log_group_name = 'DDoSFlowLogs'  # Your custom log group
    
    try:
        logs_client = boto3.client('logs', region_name=region)
        
        # Check if your custom log group exists
        try:
            response = logs_client.describe_log_groups(logGroupNamePrefix=log_group_name)
            log_groups = response.get('logGroups', [])
            
            if not log_groups:
                print(f"❌ Log group '{log_group_name}' not found!")
                print("Available log groups:")
                # Show all log groups
                all_response = logs_client.describe_log_groups()
                for lg in all_response.get('logGroups', [])[:10]:
                    print(f"  - {lg['logGroupName']}")
                return
            else:
                print(f"✅ Found log group: {log_group_name}")
                stored_bytes = log_groups[0].get('storedBytes', 0)
                print(f"📊 Stored data: {stored_bytes:,} bytes")
                
        except Exception as e:
            print(f"❌ Error accessing log group: {e}")
            return
        print(f"📊 Using log group: {log_group_name}")
        
        # Query for the last 5 minutes
        end_time = datetime.now(timezone.utc) - timedelta(minutes=1)  # 1 min ago for delivery delay
        start_time = end_time - timedelta(minutes=5)  # Look back 5 minutes
        
        query = (
            f"fields srcAddr, dstAddr, dstPort, action, protocol "
            f"| filter dstAddr='{target_ip}' and dstPort in [80,443] "
            f"| limit 20"
        )
        
        print(f"⏰ Checking traffic from {start_time.strftime('%H:%M')} to {end_time.strftime('%H:%M')}")
        print(f"🎯 Looking for traffic to: {target_ip}:80,443")
        print("🔄 Running query...")
        
        # Start query
        response = logs_client.start_query(
            logGroupName=log_group_name,
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=query
        )
        
        query_id = response['queryId']
        
        # Wait for results
        for i in range(20):
            time.sleep(1)
            result = logs_client.get_query_results(queryId=query_id)
            status = result.get('status')
            
            if status == 'Complete':
                results = result.get('results', [])
                print(f"\n✅ Found {len(results)} flow log entries!")
                
                if results:
                    print("\n📊 RECENT TRAFFIC:")
                    for i, row in enumerate(results[:10]):
                        data = {cell['field']: cell['value'] for cell in row}
                        print(f"  {i+1}. {data.get('srcAddr', 'N/A')} → {data.get('dstAddr', 'N/A')}:{data.get('dstPort', 'N/A')} ({data.get('action', 'N/A')})")
                else:
                    print("\n❌ No traffic found!")
                    print("\n🔧 Try this:")
                    print("1. Refresh your webapp several times: http://3.238.134.197")
                    print("2. Wait 2-3 minutes for flow logs delivery")
                    print("3. Run this script again")
                    print("4. Verify your EC2 instance private IP is actually 10.0.0.5")
                break
                
            elif status in ['Failed', 'Cancelled']:
                print(f"❌ Query failed: {status}")
                break
            
            print(f"\r⏳ Waiting... ({i+1}s)", end='', flush=True)
        
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    quick_test()
