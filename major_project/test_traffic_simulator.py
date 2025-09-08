#!/usr/bin/env python3
"""
Traffic Simulator for DDoS Guard Testing
This simulates traffic patterns to test the detection system locally
"""

import asyncio
import random
import time
import requests
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import argparse

class TrafficSimulator:
    def __init__(self, target_url="http://127.0.0.1:8000", dashboard_url="http://127.0.0.1:5000"):
        self.target_url = target_url
        self.dashboard_url = dashboard_url
        self.running = False
        
    def simulate_normal_traffic(self, duration_seconds=60, requests_per_second=2):
        """Simulate normal user traffic"""
        print(f"🟢 Simulating normal traffic: {requests_per_second} req/sec for {duration_seconds}s")
        
        start_time = time.time()
        request_count = 0
        
        while time.time() - start_time < duration_seconds and self.running:
            try:
                # Simulate normal user behavior
                response = requests.get(self.target_url, timeout=5)
                request_count += 1
                
                if request_count % 10 == 0:
                    print(f"📊 Normal traffic: {request_count} requests sent")
                
                # Random delay between requests (normal user behavior)
                time.sleep(1/requests_per_second + random.uniform(-0.1, 0.1))
                
            except Exception as e:
                print(f"⚠️ Request failed: {e}")
                time.sleep(1)
        
        print(f"✅ Normal traffic simulation complete: {request_count} requests")
    
    def simulate_ddos_attack(self, duration_seconds=30, requests_per_second=50, source_ips=None):
        """Simulate DDoS attack traffic"""
        if source_ips is None:
            source_ips = [f"192.168.1.{i}" for i in range(100, 110)]
        
        print(f"🔴 Simulating DDoS attack: {requests_per_second} req/sec for {duration_seconds}s")
        print(f"📡 Attack sources: {len(source_ips)} IPs")
        
        def send_attack_requests(source_ip):
            """Send requests from a single source IP"""
            requests_sent = 0
            start_time = time.time()
            
            while time.time() - start_time < duration_seconds and self.running:
                try:
                    # Simulate attack request with fake source IP header
                    headers = {
                        'X-Forwarded-For': source_ip,
                        'X-Real-IP': source_ip,
                        'User-Agent': 'AttackBot/1.0'
                    }
                    
                    response = requests.get(self.target_url, headers=headers, timeout=2)
                    requests_sent += 1
                    
                    # High frequency requests (DDoS pattern)
                    time.sleep(1/requests_per_second)
                    
                except Exception:
                    # Ignore errors during attack simulation
                    pass
            
            return requests_sent
        
        # Use thread pool for concurrent attacks
        with ThreadPoolExecutor(max_workers=len(source_ips)) as executor:
            futures = [
                executor.submit(send_attack_requests, ip) 
                for ip in source_ips
            ]
            
            total_requests = sum(future.result() for future in futures)
        
        print(f"💥 DDoS attack simulation complete: {total_requests} total requests")
    
    def send_mirror_data(self, source_ip, connections_per_min, bytes_per_min):
        """Send traffic mirror data to the DDoS Guard dashboard"""
        try:
            mirror_data = {
                "source_ip": source_ip,
                "connections_per_min": connections_per_min,
                "bytes_per_min": bytes_per_min
            }
            
            response = requests.post(
                f"{self.dashboard_url}/ingest-mirror",
                json=mirror_data,
                timeout=5
            )
            
            if response.status_code == 200:
                print(f"📤 Mirror data sent for {source_ip}: {connections_per_min} conn/min")
            else:
                print(f"❌ Mirror data failed: {response.status_code}")
                
        except Exception as e:
            print(f"⚠️ Mirror data error: {e}")
    
    def simulate_mirror_traffic(self, duration_seconds=60):
        """Simulate traffic mirror data for testing"""
        print(f"📡 Simulating traffic mirror data for {duration_seconds}s")
        
        attack_ips = [
            "203.0.113.10",
            "203.0.113.11", 
            "203.0.113.12",
            "198.51.100.5",
            "198.51.100.6"
        ]
        
        start_time = time.time()
        
        while time.time() - start_time < duration_seconds and self.running:
            for ip in attack_ips:
                # Simulate high connection rates from attack IPs
                connections = random.randint(400, 800)  # Above threshold
                bytes_rate = random.randint(1000000, 5000000)  # 1-5 MB/min
                
                self.send_mirror_data(ip, connections, bytes_rate)
            
            # Also simulate some normal IPs
            for i in range(3):
                normal_ip = f"10.0.{random.randint(1,10)}.{random.randint(1,254)}"
                connections = random.randint(10, 50)  # Below threshold
                bytes_rate = random.randint(10000, 100000)  # 10-100 KB/min
                
                self.send_mirror_data(normal_ip, connections, bytes_rate)
            
            time.sleep(10)  # Send mirror data every 10 seconds
        
        print("✅ Traffic mirror simulation complete")
    
    def run_test_scenario(self, scenario="mixed"):
        """Run a complete test scenario"""
        self.running = True
        print(f"🚀 Starting test scenario: {scenario}")
        print(f"⏰ Test started at: {datetime.now()}")
        
        try:
            if scenario == "normal":
                self.simulate_normal_traffic(duration_seconds=120, requests_per_second=3)
            
            elif scenario == "attack":
                print("Phase 1: Normal traffic (30s)")
                self.simulate_normal_traffic(duration_seconds=30, requests_per_second=2)
                
                print("Phase 2: DDoS Attack (60s)")
                self.simulate_ddos_attack(duration_seconds=60, requests_per_second=100)
                
                print("Phase 3: Recovery (30s)")
                self.simulate_normal_traffic(duration_seconds=30, requests_per_second=1)
            
            elif scenario == "mirror":
                # Test mirror data ingestion
                self.simulate_mirror_traffic(duration_seconds=180)
            
            elif scenario == "mixed":
                print("🎭 Mixed scenario: Normal + Mirror + Attack")
                
                # Start mirror data simulation in background
                mirror_thread = threading.Thread(
                    target=self.simulate_mirror_traffic,
                    args=(300,),  # 5 minutes
                    daemon=True
                )
                mirror_thread.start()
                
                # Normal traffic
                print("Phase 1: Normal baseline (60s)")
                self.simulate_normal_traffic(duration_seconds=60, requests_per_second=2)
                
                # Attack phase
                print("Phase 2: DDoS Attack (90s)")
                self.simulate_ddos_attack(duration_seconds=90, requests_per_second=150)
                
                # Recovery
                print("Phase 3: Post-attack monitoring (60s)")
                self.simulate_normal_traffic(duration_seconds=60, requests_per_second=1)
        
        except KeyboardInterrupt:
            print("\n⏹️ Test interrupted by user")
        finally:
            self.running = False
            print(f"🏁 Test scenario complete at: {datetime.now()}")

def main():
    parser = argparse.ArgumentParser(description="DDoS Guard Traffic Simulator")
    parser.add_argument("--target", default="http://127.0.0.1:8000", help="Target URL to test")
    parser.add_argument("--dashboard", default="http://127.0.0.1:5000", help="DDoS Guard dashboard URL")
    parser.add_argument("--scenario", choices=["normal", "attack", "mirror", "mixed"], 
                       default="mixed", help="Test scenario to run")
    parser.add_argument("--aws-target", action="store_true", help="Use AWS EC2 target (3.238.134.197)")
    
    args = parser.parse_args()
    
    # Use AWS targets if specified
    if args.aws_target:
        target_url = "http://3.238.134.197"
        dashboard_url = "http://3.238.134.197:8080"
        print(f"🌩️ Using AWS targets: {target_url} | {dashboard_url}")
    else:
        target_url = args.target
        dashboard_url = args.dashboard
        print(f"💻 Using local targets: {target_url} | {dashboard_url}")
    
    simulator = TrafficSimulator(target_url, dashboard_url)
    
    print("=" * 60)
    print("🛡️ DDoS Guard Traffic Simulator")
    print("=" * 60)
    print(f"Target: {target_url}")
    print(f"Dashboard: {dashboard_url}")
    print(f"Scenario: {args.scenario}")
    print("=" * 60)
    print("\nPress Ctrl+C to stop the simulation\n")
    
    simulator.run_test_scenario(args.scenario)

if __name__ == "__main__":
    main()
