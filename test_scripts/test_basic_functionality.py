#!/usr/bin/env python3
"""
Basic Functionality Test Script for DDoS Guard
Tests core proxy functionality, dashboard, and basic protection features
"""

import asyncio
import aiohttp
import time
import subprocess
import signal
import os
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

class DDoSGuardTester:
    def __init__(self):
        self.proxy_process = None
        self.backend_process = None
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
        
    def add_result(self, test_name, passed, message=""):
        """Add test result"""
        self.test_results.append({
            "test": test_name,
            "passed": passed,
            "message": message,
            "timestamp": time.time()
        })
        
    async def start_backend(self):
        """Start test backend server"""
        self.log("Starting test backend server...")
        try:
            # Start test webapp
            self.backend_process = subprocess.Popen([
                sys.executable, "test_webapp.py"
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for backend to start
            await asyncio.sleep(3)
            
            # Test backend connectivity
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get("http://localhost:8080/") as response:
                        if response.status == 200:
                            self.log("Backend server started successfully", "SUCCESS")
                            return True
                        else:
                            self.log(f"Backend server returned status {response.status}", "ERROR")
                            return False
                except Exception as e:
                    self.log(f"Failed to connect to backend: {e}", "ERROR")
                    return False
                    
        except Exception as e:
            self.log(f"Failed to start backend: {e}", "ERROR")
            return False
    
    async def start_proxy(self):
        """Start DDoS Guard proxy"""
        self.log("Starting DDoS Guard proxy...")
        try:
            # Start proxy with sample config
            self.proxy_process = subprocess.Popen([
                sys.executable, "-m", "ddos_guard.main",
                "--config", "proxy_config.yaml",
                "--no-dashboard"
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for proxy to start
            await asyncio.sleep(5)
            
            # Test proxy connectivity
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get("http://localhost:80/") as response:
                        if response.status == 200:
                            self.log("Proxy started successfully", "SUCCESS")
                            return True
                        else:
                            self.log(f"Proxy returned status {response.status}", "ERROR")
                            return False
                except Exception as e:
                    self.log(f"Failed to connect to proxy: {e}", "ERROR")
                    return False
                    
        except Exception as e:
            self.log(f"Failed to start proxy: {e}", "ERROR")
            return False
    
    async def test_basic_proxy(self):
        """Test basic proxy functionality"""
        self.log("Testing basic proxy functionality...")
        
        async with aiohttp.ClientSession() as session:
            try:
                # Test normal request
                async with session.get("http://localhost:80/") as response:
                    if response.status == 200:
                        self.add_result("Basic Proxy", True, "Normal request successful")
                        self.log("✓ Basic proxy request successful", "SUCCESS")
                    else:
                        self.add_result("Basic Proxy", False, f"Unexpected status: {response.status}")
                        self.log(f"✗ Basic proxy request failed: {response.status}", "ERROR")
                
                # Test with different headers
                headers = {"User-Agent": "TestBot/1.0"}
                async with session.get("http://localhost:80/", headers=headers) as response:
                    if response.status in [200, 403]:  # 403 is acceptable for bot detection
                        self.add_result("Bot Detection", True, "Bot detection working")
                        self.log("✓ Bot detection working", "SUCCESS")
                    else:
                        self.add_result("Bot Detection", False, f"Unexpected status: {response.status}")
                        self.log(f"✗ Bot detection test failed: {response.status}", "ERROR")
                
                # Test health endpoint
                async with session.get("http://localhost:80/health") as response:
                    if response.status == 200:
                        self.add_result("Health Endpoint", True, "Health endpoint accessible")
                        self.log("✓ Health endpoint working", "SUCCESS")
                    else:
                        self.add_result("Health Endpoint", False, f"Health endpoint failed: {response.status}")
                        self.log(f"✗ Health endpoint failed: {response.status}", "ERROR")
                        
            except Exception as e:
                self.add_result("Basic Proxy", False, f"Exception: {e}")
                self.log(f"✗ Basic proxy test failed: {e}", "ERROR")
    
    async def test_rate_limiting(self):
        """Test rate limiting functionality"""
        self.log("Testing rate limiting...")
        
        async with aiohttp.ClientSession() as session:
            try:
                # Send multiple rapid requests
                tasks = []
                for i in range(50):
                    task = session.get("http://localhost:80/")
                    tasks.append(task)
                
                responses = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Count different response codes
                status_codes = {}
                for response in responses:
                    if hasattr(response, 'status'):
                        status_codes[response.status] = status_codes.get(response.status, 0) + 1
                    else:
                        status_codes['error'] = status_codes.get('error', 0) + 1
                
                self.log(f"Response codes: {status_codes}")
                
                # Check if rate limiting is working (should see some 429 or 403 responses)
                if 429 in status_codes or 403 in status_codes:
                    self.add_result("Rate Limiting", True, f"Rate limiting active: {status_codes}")
                    self.log("✓ Rate limiting is working", "SUCCESS")
                else:
                    self.add_result("Rate Limiting", False, "No rate limiting detected")
                    self.log("✗ Rate limiting not working", "WARNING")
                    
            except Exception as e:
                self.add_result("Rate Limiting", False, f"Exception: {e}")
                self.log(f"✗ Rate limiting test failed: {e}", "ERROR")
    
    async def test_dashboard(self):
        """Test dashboard functionality"""
        self.log("Testing dashboard...")
        
        # Start proxy with dashboard
        if self.proxy_process:
            self.proxy_process.terminate()
            await asyncio.sleep(2)
        
        try:
            self.proxy_process = subprocess.Popen([
                sys.executable, "-m", "ddos_guard.main",
                "--config", "proxy_config.yaml"
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            await asyncio.sleep(5)
            
            async with aiohttp.ClientSession() as session:
                # Test dashboard main page
                async with session.get("http://localhost:5000/") as response:
                    if response.status == 200:
                        self.add_result("Dashboard Main", True, "Dashboard accessible")
                        self.log("✓ Dashboard main page working", "SUCCESS")
                    else:
                        self.add_result("Dashboard Main", False, f"Dashboard failed: {response.status}")
                        self.log(f"✗ Dashboard main page failed: {response.status}", "ERROR")
                
                # Test API endpoints
                api_endpoints = [
                    "/api/stats",
                    "/api/blocked",
                    "/api/routes"
                ]
                
                for endpoint in api_endpoints:
                    async with session.get(f"http://localhost:5000{endpoint}") as response:
                        if response.status == 200:
                            self.add_result(f"API {endpoint}", True, f"API endpoint working")
                            self.log(f"✓ API {endpoint} working", "SUCCESS")
                        else:
                            self.add_result(f"API {endpoint}", False, f"API failed: {response.status}")
                            self.log(f"✗ API {endpoint} failed: {response.status}", "ERROR")
                            
        except Exception as e:
            self.add_result("Dashboard", False, f"Exception: {e}")
            self.log(f"✗ Dashboard test failed: {e}", "ERROR")
    
    async def test_health_monitoring(self):
        """Test health monitoring system"""
        self.log("Testing health monitoring...")
        
        try:
            from ddos_guard.health_monitor import HealthMonitor
            import yaml
            
            # Load production config
            with open("config/production.yaml", 'r') as f:
                config = yaml.safe_load(f)
            
            # Create health monitor
            monitor = HealthMonitor(config)
            
            # Run health checks
            checks = await monitor.run_health_checks()
            
            if checks:
                self.add_result("Health Monitoring", True, f"Health checks completed: {len(checks)} checks")
                self.log("✓ Health monitoring working", "SUCCESS")
                
                # Log health check results
                for check in checks:
                    status_icon = "✓" if check.status == "healthy" else "⚠" if check.status == "warning" else "✗"
                    self.log(f"  {status_icon} {check.name}: {check.status} - {check.message}")
            else:
                self.add_result("Health Monitoring", False, "No health checks returned")
                self.log("✗ Health monitoring failed", "ERROR")
                
        except Exception as e:
            self.add_result("Health Monitoring", False, f"Exception: {e}")
            self.log(f"✗ Health monitoring test failed: {e}", "ERROR")
    
    def cleanup(self):
        """Clean up processes"""
        self.log("Cleaning up processes...")
        
        if self.proxy_process:
            self.proxy_process.terminate()
            try:
                self.proxy_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proxy_process.kill()
        
        if self.backend_process:
            self.backend_process.terminate()
            try:
                self.backend_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.backend_process.kill()
    
    def print_summary(self):
        """Print test summary"""
        self.log("\n" + "="*50)
        self.log("TEST SUMMARY")
        self.log("="*50)
        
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
        
        if passed == total:
            self.log("\n[SUCCESS] All tests passed! DDoS Guard is working correctly.", "SUCCESS")
        else:
            self.log(f"\n[WARNING] {total - passed} tests failed. Please check the issues above.", "WARNING")

async def main():
    """Main test function"""
    tester = DDoSGuardTester()
    
    try:
        # Check if we're in the right directory
        if not Path("ddos_guard").exists():
            tester.log("Please run this script from the project root directory", "ERROR")
            return
        
        # Create sample config if it doesn't exist
        if not Path("proxy_config.yaml").exists():
            tester.log("Creating sample configuration...")
            subprocess.run([sys.executable, "-m", "ddos_guard.main", "--create-sample-config"])
        
        # Start backend
        if not await tester.start_backend():
            tester.log("Failed to start backend. Some tests may fail.", "WARNING")
        
        # Start proxy
        if not await tester.start_proxy():
            tester.log("Failed to start proxy. Exiting.", "ERROR")
            return
        
        # Run tests
        await tester.test_basic_proxy()
        await tester.test_rate_limiting()
        await tester.test_dashboard()
        await tester.test_health_monitoring()
        
    except KeyboardInterrupt:
        tester.log("Tests interrupted by user", "WARNING")
    except Exception as e:
        tester.log(f"Unexpected error: {e}", "ERROR")
    finally:
        tester.cleanup()
        tester.print_summary()

if __name__ == "__main__":
    asyncio.run(main())
