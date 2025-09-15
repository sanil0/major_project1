#!/usr/bin/env python3
"""
DDoS Protection Test Script for DDoS Guard
Tests various DDoS attack scenarios and protection mechanisms
"""

import asyncio
import aiohttp
import time
import random
import subprocess
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

class DDoSAttackSimulator:
    def __init__(self, target_url="http://localhost:80"):
        self.target_url = target_url
        self.test_results = []
        
    def log(self, message, status="INFO"):
        """Log test messages with status"""
        status_colors = {
            "INFO": "\033[94m",
            "SUCCESS": "\033[92m",
            "WARNING": "\033[93m",
            "ERROR": "\033[91m",
            "RESET": "\033[0m"
        }
        color = status_colors.get(status, status_colors["INFO"])
        reset = status_colors["RESET"]
        print(f"{color}[{status}]{reset} {message}")
        
    def add_result(self, test_name, passed, message="", metrics=None):
        """Add test result"""
        self.test_results.append({
            "test": test_name,
            "passed": passed,
            "message": message,
            "metrics": metrics or {},
            "timestamp": time.time()
        })
    
    async def send_requests(self, num_requests, delay=0, headers=None, ip_address=None):
        """Send multiple requests with optional delay and headers"""
        if headers is None:
            headers = {}
        
        if ip_address:
            headers["X-Forwarded-For"] = ip_address
        
        async with aiohttp.ClientSession() as session:
            start_time = time.time()
            responses = []
            
            for i in range(num_requests):
                try:
                    async with session.get(self.target_url, headers=headers) as response:
                        responses.append({
                            "status": response.status,
                            "response_time": time.time() - start_time
                        })
                except Exception as e:
                    responses.append({
                        "status": "error",
                        "error": str(e),
                        "response_time": time.time() - start_time
                    })
                
                if delay > 0:
                    await asyncio.sleep(delay)
            
            total_time = time.time() - start_time
            return responses, total_time
    
    async def test_volume_attack(self):
        """Test high-volume DDoS attack"""
        self.log("Testing high-volume DDoS attack...")
        
        num_requests = 1000
        start_time = time.time()
        
        responses, total_time = await self.send_requests(num_requests, delay=0.001)
        
        # Analyze responses
        status_codes = {}
        for response in responses:
            status = response.get("status", "error")
            status_codes[status] = status_codes.get(status, 0) + 1
        
        rps = num_requests / total_time if total_time > 0 else 0
        
        self.log(f"Volume Attack Results:")
        self.log(f"  Total requests: {num_requests}")
        self.log(f"  Total time: {total_time:.2f}s")
        self.log(f"  RPS: {rps:.2f}")
        self.log(f"  Status codes: {status_codes}")
        
        # Check if protection is working
        blocked_requests = status_codes.get(403, 0) + status_codes.get(429, 0)
        block_rate = (blocked_requests / num_requests) * 100 if num_requests > 0 else 0
        
        if block_rate > 50:  # More than 50% blocked
            self.add_result("Volume Attack Protection", True, 
                          f"High block rate: {block_rate:.1f}%", 
                          {"block_rate": block_rate, "rps": rps})
            self.log(f"✓ Volume attack protection working: {block_rate:.1f}% blocked", "SUCCESS")
        else:
            self.add_result("Volume Attack Protection", False, 
                          f"Low block rate: {block_rate:.1f}%", 
                          {"block_rate": block_rate, "rps": rps})
            self.log(f"✗ Volume attack protection insufficient: {block_rate:.1f}% blocked", "WARNING")
    
    async def test_bot_attack(self):
        """Test bot-based DDoS attack"""
        self.log("Testing bot-based DDoS attack...")
        
        # Different bot user agents
        bot_user_agents = [
            "python-requests/2.25.1",
            "curl/7.68.0",
            "wget/1.20.3",
            "BadBot/1.0",
            "Spider/1.0",
            "Crawler/2.0",
            "Scraper/1.0",
            "Bot/1.0",
            "python-urllib/3.8",
            "Go-http-client/1.1"
        ]
        
        num_requests = 200
        responses = []
        
        for i in range(num_requests):
            user_agent = random.choice(bot_user_agents)
            headers = {"User-Agent": user_agent}
            
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(self.target_url, headers=headers) as response:
                        responses.append({
                            "status": response.status,
                            "user_agent": user_agent
                        })
                except Exception as e:
                    responses.append({
                        "status": "error",
                        "error": str(e),
                        "user_agent": user_agent
                    })
        
        # Analyze responses
        status_codes = {}
        for response in responses:
            status = response.get("status", "error")
            status_codes[status] = status_codes.get(status, 0) + 1
        
        self.log(f"Bot Attack Results:")
        self.log(f"  Total requests: {num_requests}")
        self.log(f"  Status codes: {status_codes}")
        
        # Check if bot detection is working
        blocked_requests = status_codes.get(403, 0) + status_codes.get(429, 0)
        block_rate = (blocked_requests / num_requests) * 100 if num_requests > 0 else 0
        
        if block_rate > 30:  # More than 30% blocked
            self.add_result("Bot Attack Protection", True, 
                          f"Bot detection working: {block_rate:.1f}% blocked", 
                          {"block_rate": block_rate})
            self.log(f"✓ Bot attack protection working: {block_rate:.1f}% blocked", "SUCCESS")
        else:
            self.add_result("Bot Attack Protection", False, 
                          f"Bot detection insufficient: {block_rate:.1f}% blocked", 
                          {"block_rate": block_rate})
            self.log(f"✗ Bot attack protection insufficient: {block_rate:.1f}% blocked", "WARNING")
    
    async def test_geographic_attack(self):
        """Test geographic-based attack simulation"""
        self.log("Testing geographic attack simulation...")
        
        # Simulate attacks from different countries
        country_ips = {
            "US": ["8.8.8.8", "1.1.1.1", "208.67.222.222"],
            "China": ["114.114.114.114", "223.5.5.5", "180.76.76.76"],
            "Russia": ["77.88.8.8", "77.88.8.1"],
            "Test": ["192.168.1.100", "10.0.0.1", "172.16.0.1"]
        }
        
        total_requests = 0
        total_blocked = 0
        country_results = {}
        
        for country, ips in country_ips.items():
            country_blocked = 0
            country_requests = 0
            
            for ip in ips:
                headers = {"X-Forwarded-For": ip}
                responses, _ = await self.send_requests(10, delay=0.1, headers=headers)
                
                for response in responses:
                    country_requests += 1
                    total_requests += 1
                    if response.get("status") in [403, 429]:
                        country_blocked += 1
                        total_blocked += 1
            
            country_block_rate = (country_blocked / country_requests) * 100 if country_requests > 0 else 0
            country_results[country] = {
                "requests": country_requests,
                "blocked": country_blocked,
                "block_rate": country_block_rate
            }
            
            self.log(f"  {country}: {country_requests} requests, {country_blocked} blocked ({country_block_rate:.1f}%)")
        
        overall_block_rate = (total_blocked / total_requests) * 100 if total_requests > 0 else 0
        
        self.log(f"Geographic Attack Results:")
        self.log(f"  Total requests: {total_requests}")
        self.log(f"  Total blocked: {total_blocked}")
        self.log(f"  Overall block rate: {overall_block_rate:.1f}%")
        
        # Check if geographic filtering is working
        china_block_rate = country_results.get("China", {}).get("block_rate", 0)
        us_block_rate = country_results.get("US", {}).get("block_rate", 0)
        
        if china_block_rate > us_block_rate:
            self.add_result("Geographic Attack Protection", True, 
                          f"Geographic filtering working: China {china_block_rate:.1f}% vs US {us_block_rate:.1f}%", 
                          country_results)
            self.log(f"✓ Geographic attack protection working", "SUCCESS")
        else:
            self.add_result("Geographic Attack Protection", False, 
                          f"Geographic filtering insufficient: China {china_block_rate:.1f}% vs US {us_block_rate:.1f}%", 
                          country_results)
            self.log(f"✗ Geographic attack protection insufficient", "WARNING")
    
    async def test_slowloris_attack(self):
        """Test Slowloris-style attack"""
        self.log("Testing Slowloris attack simulation...")
        
        # Simulate slow requests
        slow_headers = {
            "User-Agent": "Slowloris/1.0",
            "Connection": "keep-alive"
        }
        
        num_connections = 50
        responses = []
        
        async def slow_request():
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
                    async with session.get(self.target_url, headers=slow_headers) as response:
                        return {"status": response.status, "type": "slow"}
            except asyncio.TimeoutError:
                return {"status": "timeout", "type": "slow"}
            except Exception as e:
                return {"status": "error", "error": str(e), "type": "slow"}
        
        # Send slow requests concurrently
        tasks = [slow_request() for _ in range(num_connections)]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Analyze responses
        status_codes = {}
        for response in responses:
            if isinstance(response, dict):
                status = response.get("status", "error")
                status_codes[status] = status_codes.get(status, 0) + 1
        
        self.log(f"Slowloris Attack Results:")
        self.log(f"  Total connections: {num_connections}")
        self.log(f"  Status codes: {status_codes}")
        
        # Check if slow request protection is working
        blocked_requests = status_codes.get(403, 0) + status_codes.get(429, 0)
        block_rate = (blocked_requests / num_connections) * 100 if num_connections > 0 else 0
        
        if block_rate > 20:  # More than 20% blocked
            self.add_result("Slowloris Attack Protection", True, 
                          f"Slow request protection working: {block_rate:.1f}% blocked", 
                          {"block_rate": block_rate})
            self.log(f"✓ Slowloris attack protection working: {block_rate:.1f}% blocked", "SUCCESS")
        else:
            self.add_result("Slowloris Attack Protection", False, 
                          f"Slow request protection insufficient: {block_rate:.1f}% blocked", 
                          {"block_rate": block_rate})
            self.log(f"✗ Slowloris attack protection insufficient: {block_rate:.1f}% blocked", "WARNING")
    
    async def test_challenge_page(self):
        """Test challenge page functionality"""
        self.log("Testing challenge page functionality...")
        
        # Send request that should trigger challenge
        suspicious_headers = {
            "User-Agent": "SuspiciousBot/1.0",
            "X-Forwarded-For": "1.2.3.4"
        }
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(self.target_url, headers=suspicious_headers) as response:
                    content = await response.text()
                    
                    # Check if challenge page is served
                    if "challenge" in content.lower() or "javascript" in content.lower():
                        self.add_result("Challenge Page", True, "Challenge page served")
                        self.log("✓ Challenge page working", "SUCCESS")
                    else:
                        self.add_result("Challenge Page", False, "No challenge page detected")
                        self.log("✗ Challenge page not working", "WARNING")
                        
            except Exception as e:
                self.add_result("Challenge Page", False, f"Exception: {e}")
                self.log(f"✗ Challenge page test failed: {e}", "ERROR")
    
    async def test_performance_under_attack(self):
        """Test system performance under attack conditions"""
        self.log("Testing performance under attack...")
        
        # Send mixed legitimate and attack traffic
        legitimate_requests = 100
        attack_requests = 500
        
        start_time = time.time()
        
        # Legitimate requests
        legit_responses, _ = await self.send_requests(
            legitimate_requests, 
            delay=0.1, 
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        )
        
        # Attack requests
        attack_responses, _ = await self.send_requests(
            attack_requests, 
            delay=0.001, 
            headers={"User-Agent": "BadBot/1.0"}
        )
        
        total_time = time.time() - start_time
        
        # Analyze performance
        legit_success = sum(1 for r in legit_responses if r.get("status") == 200)
        attack_blocked = sum(1 for r in attack_responses if r.get("status") in [403, 429])
        
        legit_success_rate = (legit_success / legitimate_requests) * 100 if legitimate_requests > 0 else 0
        attack_block_rate = (attack_blocked / attack_requests) * 100 if attack_requests > 0 else 0
        
        self.log(f"Performance Under Attack Results:")
        self.log(f"  Legitimate requests: {legitimate_requests} ({legit_success_rate:.1f}% success)")
        self.log(f"  Attack requests: {attack_requests} ({attack_block_rate:.1f}% blocked)")
        self.log(f"  Total time: {total_time:.2f}s")
        
        # Check if system maintains performance
        if legit_success_rate > 80 and attack_block_rate > 50:
            self.add_result("Performance Under Attack", True, 
                          f"Good performance: {legit_success_rate:.1f}% legit success, {attack_block_rate:.1f}% attack blocked",
                          {"legit_success_rate": legit_success_rate, "attack_block_rate": attack_block_rate})
            self.log("✓ System maintains good performance under attack", "SUCCESS")
        else:
            self.add_result("Performance Under Attack", False, 
                          f"Poor performance: {legit_success_rate:.1f}% legit success, {attack_block_rate:.1f}% attack blocked",
                          {"legit_success_rate": legit_success_rate, "attack_block_rate": attack_block_rate})
            self.log("✗ System performance degraded under attack", "WARNING")
    
    def print_summary(self):
        """Print test summary"""
        self.log("\n" + "="*60)
        self.log("DDoS PROTECTION TEST SUMMARY")
        self.log("="*60)
        
        passed = sum(1 for result in self.test_results if result["passed"])
        total = len(self.test_results)
        
        self.log(f"Total Tests: {total}")
        self.log(f"Passed: {passed}", "SUCCESS" if passed == total else "WARNING")
        self.log(f"Failed: {total - passed}", "ERROR" if total - passed > 0 else "SUCCESS")
        
        self.log("\nDetailed Results:")
        for result in self.test_results:
            status = "SUCCESS" if result["passed"] else "ERROR"
            icon = "[PASS]" if result["passed"] else "[FAIL]"
            self.log(f"  {icon} {result['test']}: {result['message']}", status)
            
            if result["metrics"]:
                self.log(f"    Metrics: {result['metrics']}")
        
        if passed == total:
            self.log("\n[SUCCESS] All DDoS protection tests passed! System is well protected.", "SUCCESS")
        else:
            self.log(f"\n[WARNING] {total - passed} protection tests failed. Consider tuning protection settings.", "WARNING")

async def main():
    """Main test function"""
    simulator = DDoSAttackSimulator()
    
    try:
        # Check if proxy is running
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get("http://localhost:80/") as response:
                    if response.status != 200:
                        simulator.log("Proxy not responding correctly. Please start DDoS Guard first.", "ERROR")
                        return
            except Exception:
                simulator.log("Cannot connect to proxy. Please start DDoS Guard first.", "ERROR")
                return
        
        simulator.log("Starting DDoS protection tests...")
        
        # Run all attack simulations
        await simulator.test_volume_attack()
        await simulator.test_bot_attack()
        await simulator.test_geographic_attack()
        await simulator.test_slowloris_attack()
        await simulator.test_challenge_page()
        await simulator.test_performance_under_attack()
        
    except KeyboardInterrupt:
        simulator.log("Tests interrupted by user", "WARNING")
    except Exception as e:
        simulator.log(f"Unexpected error: {e}", "ERROR")
    finally:
        simulator.print_summary()

if __name__ == "__main__":
    asyncio.run(main())
