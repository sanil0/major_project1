#!/usr/bin/env python3
"""
Performance Test Script for DDoS Guard
Tests system performance, load handling, and resource usage
"""

import asyncio
import aiohttp
import time
import psutil
import subprocess
import sys
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

class PerformanceTester:
    def __init__(self, target_url="http://localhost:80"):
        self.target_url = target_url
        self.test_results = []
        self.baseline_metrics = {}
        self.load_metrics = {}
        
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
    
    def get_system_metrics(self):
        """Get current system metrics"""
        return {
            "cpu_percent": psutil.cpu_percent(interval=1),
            "memory_percent": psutil.virtual_memory().percent,
            "memory_used_mb": psutil.virtual_memory().used / 1024 / 1024,
            "disk_percent": psutil.disk_usage('/').percent,
            "load_average": psutil.getloadavg()[0] if hasattr(psutil, 'getloadavg') else None,
            "network_connections": len(psutil.net_connections()),
            "timestamp": time.time()
        }
    
    async def baseline_test(self):
        """Run baseline performance test"""
        self.log("Running baseline performance test...")
        
        # Get baseline system metrics
        self.baseline_metrics = self.get_system_metrics()
        
        # Send baseline requests
        num_requests = 100
        delay = 0.1  # 100ms between requests
        
        start_time = time.time()
        responses = []
        
        async with aiohttp.ClientSession() as session:
            for i in range(num_requests):
                try:
                    async with session.get(self.target_url) as response:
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
                
                await asyncio.sleep(delay)
        
        total_time = time.time() - start_time
        
        # Calculate baseline metrics
        successful_requests = sum(1 for r in responses if r.get("status") == 200)
        success_rate = (successful_requests / num_requests) * 100
        avg_response_time = sum(r.get("response_time", 0) for r in responses) / len(responses)
        rps = num_requests / total_time
        
        baseline_performance = {
            "total_requests": num_requests,
            "successful_requests": successful_requests,
            "success_rate": success_rate,
            "avg_response_time": avg_response_time,
            "rps": rps,
            "total_time": total_time
        }
        
        self.log(f"Baseline Results:")
        self.log(f"  Requests: {num_requests}")
        self.log(f"  Success rate: {success_rate:.1f}%")
        self.log(f"  Avg response time: {avg_response_time:.3f}s")
        self.log(f"  RPS: {rps:.2f}")
        
        self.add_result("Baseline Performance", True, "Baseline test completed", baseline_performance)
        return baseline_performance
    
    async def load_test(self, num_requests, concurrent_users, test_name):
        """Run load test with specified parameters"""
        self.log(f"Running {test_name}: {num_requests} requests, {concurrent_users} concurrent users...")
        
        # Get system metrics before test
        pre_metrics = self.get_system_metrics()
        
        start_time = time.time()
        responses = []
        
        async def send_requests_batch(batch_size):
            batch_responses = []
            async with aiohttp.ClientSession() as session:
                for _ in range(batch_size):
                    try:
                        request_start = time.time()
                        async with session.get(self.target_url) as response:
                            request_time = time.time() - request_start
                            batch_responses.append({
                                "status": response.status,
                                "response_time": request_time
                            })
                    except Exception as e:
                        batch_responses.append({
                            "status": "error",
                            "error": str(e),
                            "response_time": 0
                        })
            return batch_responses
        
        # Distribute requests across concurrent users
        requests_per_user = num_requests // concurrent_users
        remaining_requests = num_requests % concurrent_users
        
        tasks = []
        for i in range(concurrent_users):
            batch_size = requests_per_user + (1 if i < remaining_requests else 0)
            if batch_size > 0:
                tasks.append(send_requests_batch(batch_size))
        
        # Run all tasks concurrently
        batch_responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Flatten responses
        for batch in batch_responses:
            if isinstance(batch, list):
                responses.extend(batch)
            else:
                responses.append({"status": "error", "error": str(batch), "response_time": 0})
        
        total_time = time.time() - start_time
        
        # Get system metrics after test
        post_metrics = self.get_system_metrics()
        
        # Calculate performance metrics
        successful_requests = sum(1 for r in responses if r.get("status") == 200)
        success_rate = (successful_requests / num_requests) * 100 if num_requests > 0 else 0
        
        response_times = [r.get("response_time", 0) for r in responses if r.get("response_time", 0) > 0]
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0
        max_response_time = max(response_times) if response_times else 0
        min_response_time = min(response_times) if response_times else 0
        
        rps = num_requests / total_time if total_time > 0 else 0
        
        # Calculate resource usage
        cpu_increase = post_metrics["cpu_percent"] - pre_metrics["cpu_percent"]
        memory_increase = post_metrics["memory_used_mb"] - pre_metrics["memory_used_mb"]
        
        performance_metrics = {
            "total_requests": num_requests,
            "concurrent_users": concurrent_users,
            "successful_requests": successful_requests,
            "success_rate": success_rate,
            "avg_response_time": avg_response_time,
            "max_response_time": max_response_time,
            "min_response_time": min_response_time,
            "rps": rps,
            "total_time": total_time,
            "cpu_increase": cpu_increase,
            "memory_increase_mb": memory_increase,
            "final_cpu_percent": post_metrics["cpu_percent"],
            "final_memory_percent": post_metrics["memory_percent"]
        }
        
        self.log(f"{test_name} Results:")
        self.log(f"  Requests: {num_requests}")
        self.log(f"  Concurrent users: {concurrent_users}")
        self.log(f"  Success rate: {success_rate:.1f}%")
        self.log(f"  Avg response time: {avg_response_time:.3f}s")
        self.log(f"  Max response time: {max_response_time:.3f}s")
        self.log(f"  RPS: {rps:.2f}")
        self.log(f"  CPU increase: {cpu_increase:.1f}%")
        self.log(f"  Memory increase: {memory_increase:.1f}MB")
        
        # Determine if test passed
        passed = (
            success_rate > 95 and  # High success rate
            avg_response_time < 1.0 and  # Reasonable response time
            post_metrics["cpu_percent"] < 90 and  # CPU not maxed out
            post_metrics["memory_percent"] < 90  # Memory not maxed out
        )
        
        self.add_result(test_name, passed, f"Success rate: {success_rate:.1f}%, Avg response: {avg_response_time:.3f}s", performance_metrics)
        return performance_metrics
    
    async def stress_test(self):
        """Run stress test to find system limits"""
        self.log("Running stress test to find system limits...")
        
        # Gradually increase load until system degrades
        test_levels = [
            (100, 10, "Light Load"),
            (500, 25, "Medium Load"),
            (1000, 50, "Heavy Load"),
            (2000, 100, "Very Heavy Load"),
            (5000, 200, "Extreme Load")
        ]
        
        max_sustainable_load = None
        
        for num_requests, concurrent_users, test_name in test_levels:
            try:
                metrics = await self.load_test(num_requests, concurrent_users, test_name)
                
                if metrics["success_rate"] > 95 and metrics["avg_response_time"] < 2.0:
                    max_sustainable_load = (num_requests, concurrent_users)
                    self.log(f"✓ {test_name} passed", "SUCCESS")
                else:
                    self.log(f"✗ {test_name} failed - system degraded", "WARNING")
                    break
                    
                # Wait between tests
                await asyncio.sleep(2)
                
            except Exception as e:
                self.log(f"✗ {test_name} failed with error: {e}", "ERROR")
                break
        
        if max_sustainable_load:
            self.add_result("Stress Test", True, f"Max sustainable load: {max_sustainable_load[0]} requests, {max_sustainable_load[1]} concurrent users")
            self.log(f"✓ Max sustainable load: {max_sustainable_load[0]} requests, {max_sustainable_load[1]} concurrent users", "SUCCESS")
        else:
            self.add_result("Stress Test", False, "Could not determine max sustainable load")
            self.log("✗ Could not determine max sustainable load", "ERROR")
    
    async def memory_leak_test(self):
        """Test for memory leaks during extended operation"""
        self.log("Running memory leak test...")
        
        # Get initial memory
        initial_metrics = self.get_system_metrics()
        initial_memory = initial_metrics["memory_used_mb"]
        
        # Run extended load test
        num_cycles = 10
        requests_per_cycle = 100
        
        for cycle in range(num_cycles):
            self.log(f"  Memory leak test cycle {cycle + 1}/{num_cycles}")
            
            # Send requests
            await self.load_test(requests_per_cycle, 10, f"Memory Test Cycle {cycle + 1}")
            
            # Check memory usage
            current_metrics = self.get_system_metrics()
            current_memory = current_metrics["memory_used_mb"]
            memory_increase = current_memory - initial_memory
            
            self.log(f"    Memory increase: {memory_increase:.1f}MB")
            
            # Wait between cycles
            await asyncio.sleep(1)
        
        # Get final memory
        final_metrics = self.get_system_metrics()
        final_memory = final_metrics["memory_used_mb"]
        total_memory_increase = final_memory - initial_memory
        
        self.log(f"Memory Leak Test Results:")
        self.log(f"  Initial memory: {initial_memory:.1f}MB")
        self.log(f"  Final memory: {final_memory:.1f}MB")
        self.log(f"  Total increase: {total_memory_increase:.1f}MB")
        
        # Check for memory leak (more than 100MB increase is suspicious)
        if total_memory_increase < 100:
            self.add_result("Memory Leak Test", True, f"Memory increase within normal range: {total_memory_increase:.1f}MB")
            self.log("✓ No significant memory leak detected", "SUCCESS")
        else:
            self.add_result("Memory Leak Test", False, f"Potential memory leak: {total_memory_increase:.1f}MB increase")
            self.log("✗ Potential memory leak detected", "WARNING")
    
    async def concurrent_connection_test(self):
        """Test handling of many concurrent connections"""
        self.log("Running concurrent connection test...")
        
        num_connections = 1000
        connection_duration = 10  # seconds
        
        start_time = time.time()
        connections = []
        
        try:
            # Create many concurrent connections
            async with aiohttp.ClientSession() as session:
                tasks = []
                for i in range(num_connections):
                    task = self.hold_connection(session, connection_duration)
                    tasks.append(task)
                
                # Wait for all connections to complete
                results = await asyncio.gather(*tasks, return_exceptions=True)
                
                total_time = time.time() - start_time
                successful_connections = sum(1 for r in results if not isinstance(r, Exception))
                
                self.log(f"Concurrent Connection Test Results:")
                self.log(f"  Attempted connections: {num_connections}")
                self.log(f"  Successful connections: {successful_connections}")
                self.log(f"  Success rate: {(successful_connections/num_connections)*100:.1f}%")
                self.log(f"  Total time: {total_time:.2f}s")
                
                success_rate = (successful_connections / num_connections) * 100
                passed = success_rate > 90  # More than 90% success rate
                
                self.add_result("Concurrent Connections", passed, 
                              f"Success rate: {success_rate:.1f}%", 
                              {"success_rate": success_rate, "total_connections": num_connections})
                
                if passed:
                    self.log("✓ Concurrent connection handling working well", "SUCCESS")
                else:
                    self.log("✗ Concurrent connection handling needs improvement", "WARNING")
                    
        except Exception as e:
            self.add_result("Concurrent Connections", False, f"Test failed: {e}")
            self.log(f"✗ Concurrent connection test failed: {e}", "ERROR")
    
    async def hold_connection(self, session, duration):
        """Hold a connection for specified duration"""
        try:
            async with session.get(self.target_url) as response:
                await asyncio.sleep(duration)
                return {"status": response.status}
        except Exception as e:
            return {"error": str(e)}
    
    async def response_time_distribution_test(self):
        """Test response time distribution under load"""
        self.log("Running response time distribution test...")
        
        num_requests = 1000
        concurrent_users = 50
        
        start_time = time.time()
        responses = []
        
        async def send_request():
            async with aiohttp.ClientSession() as session:
                try:
                    request_start = time.time()
                    async with session.get(self.target_url) as response:
                        request_time = time.time() - request_start
                        return {"status": response.status, "response_time": request_time}
                except Exception as e:
                    return {"status": "error", "error": str(e), "response_time": 0}
        
        # Send requests concurrently
        tasks = [send_request() for _ in range(num_requests)]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter valid responses
        valid_responses = [r for r in responses if isinstance(r, dict) and r.get("response_time", 0) > 0]
        response_times = [r["response_time"] for r in valid_responses]
        
        if response_times:
            # Calculate percentiles
            response_times.sort()
            p50 = response_times[int(len(response_times) * 0.5)]
            p90 = response_times[int(len(response_times) * 0.9)]
            p95 = response_times[int(len(response_times) * 0.95)]
            p99 = response_times[int(len(response_times) * 0.99)]
            
            avg_response_time = sum(response_times) / len(response_times)
            max_response_time = max(response_times)
            min_response_time = min(response_times)
            
            self.log(f"Response Time Distribution Results:")
            self.log(f"  P50 (median): {p50:.3f}s")
            self.log(f"  P90: {p90:.3f}s")
            self.log(f"  P95: {p95:.3f}s")
            self.log(f"  P99: {p99:.3f}s")
            self.log(f"  Average: {avg_response_time:.3f}s")
            self.log(f"  Min: {min_response_time:.3f}s")
            self.log(f"  Max: {max_response_time:.3f}s")
            
            # Check if response times are acceptable
            passed = p95 < 1.0 and p99 < 2.0  # 95% under 1s, 99% under 2s
            
            metrics = {
                "p50": p50,
                "p90": p90,
                "p95": p95,
                "p99": p99,
                "avg": avg_response_time,
                "min": min_response_time,
                "max": max_response_time
            }
            
            self.add_result("Response Time Distribution", passed, 
                          f"P95: {p95:.3f}s, P99: {p99:.3f}s", metrics)
            
            if passed:
                self.log("✓ Response time distribution is good", "SUCCESS")
            else:
                self.log("✗ Response time distribution needs improvement", "WARNING")
        else:
            self.add_result("Response Time Distribution", False, "No valid responses received")
            self.log("✗ No valid responses received", "ERROR")
    
    def print_summary(self):
        """Print test summary"""
        self.log("\n" + "="*60)
        self.log("PERFORMANCE TEST SUMMARY")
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
                for key, value in result["metrics"].items():
                    if isinstance(value, float):
                        self.log(f"    {key}: {value:.3f}")
                    else:
                        self.log(f"    {key}: {value}")
        
        if passed == total:
            self.log("\n[SUCCESS] All performance tests passed! System is performing well.", "SUCCESS")
        else:
            self.log(f"\n[WARNING] {total - passed} performance tests failed. Consider performance optimization.", "WARNING")

async def main():
    """Main test function"""
    tester = PerformanceTester()
    
    try:
        # Check if proxy is running
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get("http://localhost:80/") as response:
                    if response.status != 200:
                        tester.log("Proxy not responding correctly. Please start DDoS Guard first.", "ERROR")
                        return
            except Exception:
                tester.log("Cannot connect to proxy. Please start DDoS Guard first.", "ERROR")
                return
        
        tester.log("Starting performance tests...")
        
        # Run all performance tests
        await tester.baseline_test()
        await tester.load_test(500, 25, "Medium Load Test")
        await tester.load_test(1000, 50, "Heavy Load Test")
        await tester.stress_test()
        await tester.memory_leak_test()
        await tester.concurrent_connection_test()
        await tester.response_time_distribution_test()
        
    except KeyboardInterrupt:
        tester.log("Tests interrupted by user", "WARNING")
    except Exception as e:
        tester.log(f"Unexpected error: {e}", "ERROR")
    finally:
        tester.print_summary()

if __name__ == "__main__":
    asyncio.run(main())
