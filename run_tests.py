#!/usr/bin/env python3
"""
DDoS Guard Test Runner
Runs all tests in the correct order and provides a comprehensive test report
"""

import asyncio
import subprocess
import sys
import time
from pathlib import Path

class TestRunner:
    def __init__(self):
        self.test_results = []
        self.start_time = time.time()
        
    def log(self, message, status="INFO"):
        """Log messages with status"""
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
        
    def add_result(self, test_suite, passed, message="", duration=0):
        """Add test suite result"""
        self.test_results.append({
            "suite": test_suite,
            "passed": passed,
            "message": message,
            "duration": duration,
            "timestamp": time.time()
        })
    
    def check_prerequisites(self):
        """Check if all prerequisites are met"""
        self.log("Checking prerequisites...")
        
        # Check Python version
        if sys.version_info < (3, 8):
            self.log("Python 3.8+ required", "ERROR")
            return False
        
        # Check if we're in the right directory
        if not Path("ddos_guard").exists():
            self.log("Please run from project root directory", "ERROR")
            return False
        
        # Check if required files exist
        required_files = [
            "requirements.txt",
            "ddos_guard/main.py",
            "test_scripts/test_basic_functionality.py",
            "test_scripts/test_ddos_protection.py",
            "test_scripts/test_performance.py"
        ]
        
        for file_path in required_files:
            if not Path(file_path).exists():
                self.log(f"Required file missing: {file_path}", "ERROR")
                return False
        
        self.log("Prerequisites check passed", "SUCCESS")
        return True
    
    def install_dependencies(self):
        """Install required dependencies"""
        self.log("Installing dependencies...")
        
        try:
            # Install basic requirements
            subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], 
                         check=True, capture_output=True)
            
            # Install additional testing dependencies
            test_deps = [
                "pytest",
                "pytest-asyncio", 
                "pytest-cov",
                "aiohttp",
                "psutil",
                "locust"
            ]
            
            for dep in test_deps:
                subprocess.run([sys.executable, "-m", "pip", "install", dep], 
                             check=True, capture_output=True)
            
            self.log("Dependencies installed successfully", "SUCCESS")
            return True
            
        except subprocess.CalledProcessError as e:
            self.log(f"Failed to install dependencies: {e}", "ERROR")
            return False
    
    def create_sample_config(self):
        """Create sample configuration if it doesn't exist"""
        if not Path("proxy_config.yaml").exists():
            self.log("Creating sample configuration...")
            try:
                subprocess.run([sys.executable, "-m", "ddos_guard.main", "--create-sample-config"], 
                             check=True, capture_output=True)
                self.log("Sample configuration created", "SUCCESS")
            except subprocess.CalledProcessError as e:
                self.log(f"Failed to create sample configuration: {e}", "ERROR")
                return False
        return True
    
    def run_test_script(self, script_path, test_name):
        """Run a test script and capture results"""
        self.log(f"Running {test_name}...")
        
        start_time = time.time()
        
        try:
            result = subprocess.run([sys.executable, script_path], 
                                  capture_output=True, text=True, timeout=300)
            
            duration = time.time() - start_time
            
            if result.returncode == 0:
                self.add_result(test_name, True, "Test completed successfully", duration)
                self.log(f"[PASS] {test_name} passed ({duration:.1f}s)", "SUCCESS")
                
                # Print test output
                if result.stdout:
                    print("Test Output:")
                    print(result.stdout)
            else:
                self.add_result(test_name, False, f"Test failed with return code {result.returncode}", duration)
                self.log(f"[FAIL] {test_name} failed ({duration:.1f}s)", "ERROR")
                
                # Print error output
                if result.stderr:
                    print("Error Output:")
                    print(result.stderr)
            
            return result.returncode == 0
            
        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            self.add_result(test_name, False, "Test timed out", duration)
            self.log(f"[FAIL] {test_name} timed out ({duration:.1f}s)", "ERROR")
            return False
            
        except Exception as e:
            duration = time.time() - start_time
            self.add_result(test_name, False, f"Test error: {e}", duration)
            self.log(f"[FAIL] {test_name} error: {e}", "ERROR")
            return False
    
    def run_all_tests(self):
        """Run all test suites"""
        self.log("Starting comprehensive test suite...")
        self.log("="*60)
        
        # Test suites to run
        test_suites = [
            ("test_scripts/test_basic_functionality.py", "Basic Functionality Tests"),
            ("test_scripts/test_ddos_protection.py", "DDoS Protection Tests"),
            ("test_scripts/test_performance.py", "Performance Tests")
        ]
        
        passed_tests = 0
        total_tests = len(test_suites)
        
        for script_path, test_name in test_suites:
            if self.run_test_script(script_path, test_name):
                passed_tests += 1
            print()  # Add spacing between tests
        
        return passed_tests, total_tests
    
    def print_final_summary(self):
        """Print final test summary"""
        total_time = time.time() - self.start_time
        
        self.log("\n" + "="*60)
        self.log("FINAL TEST SUMMARY")
        self.log("="*60)
        
        passed = sum(1 for result in self.test_results if result["passed"])
        total = len(self.test_results)
        
        self.log(f"Total Test Suites: {total}")
        self.log(f"Passed: {passed}", "SUCCESS" if passed == total else "WARNING")
        self.log(f"Failed: {total - passed}", "ERROR" if total - passed > 0 else "SUCCESS")
        self.log(f"Total Time: {total_time:.1f}s")
        
        self.log("\nDetailed Results:")
        for result in self.test_results:
            status = "SUCCESS" if result["passed"] else "ERROR"
            icon = "[PASS]" if result["passed"] else "[FAIL]"
            self.log(f"  {icon} {result['suite']}: {result['message']} ({result['duration']:.1f}s)", status)
        
        if passed == total:
            self.log("\n[SUCCESS] All tests passed! DDoS Guard is working correctly.", "SUCCESS")
            self.log("Your system is ready for production deployment!", "SUCCESS")
        else:
            self.log(f"\n[WARNING] {total - passed} test suites failed.", "WARNING")
            self.log("Please review the failed tests and fix any issues before deployment.", "WARNING")
        
        self.log("\nNext Steps:")
        if passed == total:
            self.log("1. Deploy to production using: ./deploy/production-deploy.sh", "SUCCESS")
            self.log("2. Monitor system performance and health", "SUCCESS")
            self.log("3. Configure alerts and monitoring", "SUCCESS")
        else:
            self.log("1. Fix the failed test issues", "WARNING")
            self.log("2. Re-run tests to verify fixes", "WARNING")
            self.log("3. Deploy only after all tests pass", "WARNING")

def main():
    """Main function"""
    runner = TestRunner()
    
    try:
        # Check prerequisites
        if not runner.check_prerequisites():
            sys.exit(1)
        
        # Install dependencies
        if not runner.install_dependencies():
            sys.exit(1)
        
        # Create sample config
        if not runner.create_sample_config():
            sys.exit(1)
        
        # Run all tests
        passed, total = runner.run_all_tests()
        
        # Print final summary
        runner.print_final_summary()
        
        # Exit with appropriate code
        sys.exit(0 if passed == total else 1)
        
    except KeyboardInterrupt:
        runner.log("Tests interrupted by user", "WARNING")
        sys.exit(1)
    except Exception as e:
        runner.log(f"Unexpected error: {e}", "ERROR")
        sys.exit(1)

if __name__ == "__main__":
    main()
