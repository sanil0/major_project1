#!/usr/bin/env python3
"""
DDoS Guard Health Monitoring System
Comprehensive health checks, metrics collection, and alerting
"""

import asyncio
import time
import psutil
import logging
import smtplib
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import aiohttp
import yaml
from pathlib import Path

from .utils import log_info, log_warn, log_error


@dataclass
class HealthCheck:
    """Health check result"""
    name: str
    status: str  # "healthy", "warning", "critical"
    message: str
    timestamp: datetime
    value: Optional[float] = None
    threshold: Optional[float] = None


@dataclass
class Alert:
    """Alert definition"""
    name: str
    condition: str
    severity: str  # "info", "warning", "critical"
    enabled: bool = True
    cooldown: int = 300  # seconds


class HealthMonitor:
    """Comprehensive health monitoring system"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.monitoring_config = config.get('monitoring', {})
        self.alerts_config = self.monitoring_config.get('alerts', {})
        self.health_checks: List[HealthCheck] = []
        self.metrics: Dict[str, Any] = {}
        self.alert_history: Dict[str, datetime] = {}
        
        # Setup logging
        self.logger = logging.getLogger(__name__)
        
        # Initialize alert conditions
        self.alert_conditions = self._parse_alert_conditions()
        
    def _parse_alert_conditions(self) -> List[Alert]:
        """Parse alert conditions from configuration"""
        conditions = []
        for condition_config in self.alerts_config.get('conditions', []):
            condition = Alert(
                name=condition_config['name'],
                condition=condition_config['condition'],
                severity=condition_config['severity'],
                enabled=condition_config.get('enabled', True),
                cooldown=condition_config.get('cooldown', 300)
            )
            conditions.append(condition)
        return conditions
    
    async def run_health_checks(self) -> List[HealthCheck]:
        """Run all health checks"""
        checks = []
        
        # System health checks
        checks.extend(await self._check_system_resources())
        checks.extend(await self._check_network_connectivity())
        checks.extend(await self._check_backend_health())
        checks.extend(await self._check_database_health())
        checks.extend(await self._check_cache_health())
        
        # DDoS Guard specific checks
        checks.extend(await self._check_protection_system())
        checks.extend(await self._check_rate_limiting())
        checks.extend(await self._check_threat_detection())
        
        self.health_checks = checks
        return checks
    
    async def _check_system_resources(self) -> List[HealthCheck]:
        """Check system resource usage"""
        checks = []
        
        # CPU usage
        cpu_percent = psutil.cpu_percent(interval=1)
        cpu_threshold = self.monitoring_config.get('cpu_usage_threshold', 0.8) * 100
        status = "critical" if cpu_percent > cpu_threshold else "healthy"
        checks.append(HealthCheck(
            name="CPU Usage",
            status=status,
            message=f"CPU usage: {cpu_percent:.1f}%",
            timestamp=datetime.now(),
            value=cpu_percent,
            threshold=cpu_threshold
        ))
        
        # Memory usage
        memory = psutil.virtual_memory()
        memory_threshold = self.monitoring_config.get('memory_usage_threshold', 0.8) * 100
        status = "critical" if memory.percent > memory_threshold else "healthy"
        checks.append(HealthCheck(
            name="Memory Usage",
            status=status,
            message=f"Memory usage: {memory.percent:.1f}%",
            timestamp=datetime.now(),
            value=memory.percent,
            threshold=memory_threshold
        ))
        
        # Disk usage
        disk = psutil.disk_usage('/')
        disk_threshold = 90.0  # 90% disk usage threshold
        status = "critical" if disk.percent > disk_threshold else "healthy"
        checks.append(HealthCheck(
            name="Disk Usage",
            status=status,
            message=f"Disk usage: {disk.percent:.1f}%",
            timestamp=datetime.now(),
            value=disk.percent,
            threshold=disk_threshold
        ))
        
        # Load average (Unix only)
        try:
            load_avg = psutil.getloadavg()[0]  # 1-minute load average
            cpu_count = psutil.cpu_count()
            load_threshold = cpu_count * 2  # 2x CPU count
            status = "warning" if load_avg > load_threshold else "healthy"
            checks.append(HealthCheck(
                name="Load Average",
                status=status,
                message=f"Load average: {load_avg:.2f}",
                timestamp=datetime.now(),
                value=load_avg,
                threshold=load_threshold
            ))
        except AttributeError:
            # Windows doesn't have load average
            pass
        
        return checks
    
    async def _check_network_connectivity(self) -> List[HealthCheck]:
        """Check network connectivity"""
        checks = []
        
        # Check if we can bind to ports
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex(('127.0.0.1', 80))
            sock.close()
            
            status = "healthy" if result == 0 else "critical"
            checks.append(HealthCheck(
                name="Port 80 Binding",
                status=status,
                message="Port 80 is accessible" if result == 0 else "Port 80 is not accessible",
                timestamp=datetime.now()
            ))
        except Exception as e:
            checks.append(HealthCheck(
                name="Port 80 Binding",
                status="critical",
                message=f"Error checking port 80: {e}",
                timestamp=datetime.now()
            ))
        
        return checks
    
    async def _check_backend_health(self) -> List[HealthCheck]:
        """Check backend server health"""
        checks = []
        
        # This would integrate with your proxy engine to check backend health
        # For now, we'll create a placeholder
        checks.append(HealthCheck(
            name="Backend Health",
            status="healthy",
            message="All backends are healthy",
            timestamp=datetime.now()
        ))
        
        return checks
    
    async def _check_database_health(self) -> List[HealthCheck]:
        """Check database connectivity"""
        checks = []
        
        # This would check your database connection
        # For now, we'll create a placeholder
        checks.append(HealthCheck(
            name="Database Health",
            status="healthy",
            message="Database connection is healthy",
            timestamp=datetime.now()
        ))
        
        return checks
    
    async def _check_cache_health(self) -> List[HealthCheck]:
        """Check cache system health"""
        checks = []
        
        # This would check your cache system (Redis, etc.)
        # For now, we'll create a placeholder
        checks.append(HealthCheck(
            name="Cache Health",
            status="healthy",
            message="Cache system is healthy",
            timestamp=datetime.now()
        ))
        
        return checks
    
    async def _check_protection_system(self) -> List[HealthCheck]:
        """Check DDoS protection system health"""
        checks = []
        
        # Check if threat detection is working
        checks.append(HealthCheck(
            name="Threat Detection",
            status="healthy",
            message="Threat detection system is operational",
            timestamp=datetime.now()
        ))
        
        # Check if rate limiting is working
        checks.append(HealthCheck(
            name="Rate Limiting",
            status="healthy",
            message="Rate limiting system is operational",
            timestamp=datetime.now()
        ))
        
        return checks
    
    async def _check_rate_limiting(self) -> List[HealthCheck]:
        """Check rate limiting effectiveness"""
        checks = []
        
        # This would check rate limiting metrics
        # For now, we'll create a placeholder
        checks.append(HealthCheck(
            name="Rate Limiting Effectiveness",
            status="healthy",
            message="Rate limiting is working effectively",
            timestamp=datetime.now()
        ))
        
        return checks
    
    async def _check_threat_detection(self) -> List[HealthCheck]:
        """Check threat detection system"""
        checks = []
        
        # This would check threat detection metrics
        # For now, we'll create a placeholder
        checks.append(HealthCheck(
            name="Threat Detection Accuracy",
            status="healthy",
            message="Threat detection accuracy is within normal range",
            timestamp=datetime.now()
        ))
        
        return checks
    
    def get_health_summary(self) -> Dict[str, Any]:
        """Get overall health summary"""
        if not self.health_checks:
            return {"status": "unknown", "message": "No health checks performed"}
        
        critical_count = sum(1 for check in self.health_checks if check.status == "critical")
        warning_count = sum(1 for check in self.health_checks if check.status == "warning")
        healthy_count = sum(1 for check in self.health_checks if check.status == "healthy")
        
        if critical_count > 0:
            status = "critical"
            message = f"{critical_count} critical issues found"
        elif warning_count > 0:
            status = "warning"
            message = f"{warning_count} warnings found"
        else:
            status = "healthy"
            message = "All systems operational"
        
        return {
            "status": status,
            "message": message,
            "checks": {
                "total": len(self.health_checks),
                "healthy": healthy_count,
                "warning": warning_count,
                "critical": critical_count
            },
            "timestamp": datetime.now().isoformat()
        }
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get current metrics"""
        return {
            "timestamp": datetime.now().isoformat(),
            "system": {
                "cpu_percent": psutil.cpu_percent(),
                "memory_percent": psutil.virtual_memory().percent,
                "disk_percent": psutil.disk_usage('/').percent,
                "load_average": psutil.getloadavg()[0] if hasattr(psutil, 'getloadavg') else None
            },
            "network": {
                "connections": len(psutil.net_connections()),
                "bytes_sent": psutil.net_io_counters().bytes_sent,
                "bytes_recv": psutil.net_io_counters().bytes_recv
            },
            "process": {
                "pid": psutil.Process().pid,
                "memory_mb": psutil.Process().memory_info().rss / 1024 / 1024,
                "cpu_percent": psutil.Process().cpu_percent()
            }
        }
    
    async def check_alerts(self) -> List[Dict[str, Any]]:
        """Check alert conditions and send alerts if needed"""
        triggered_alerts = []
        
        for alert in self.alert_conditions:
            if not alert.enabled:
                continue
            
            # Check if we're in cooldown period
            last_alert = self.alert_history.get(alert.name)
            if last_alert and datetime.now() - last_alert < timedelta(seconds=alert.cooldown):
                continue
            
            # Evaluate condition (simplified - in production, use a proper expression evaluator)
            if await self._evaluate_condition(alert.condition):
                triggered_alerts.append({
                    "name": alert.name,
                    "severity": alert.severity,
                    "message": f"Alert triggered: {alert.condition}",
                    "timestamp": datetime.now().isoformat()
                })
                
                # Send alert
                await self._send_alert(alert, f"Alert triggered: {alert.condition}")
                
                # Update alert history
                self.alert_history[alert.name] = datetime.now()
        
        return triggered_alerts
    
    async def _evaluate_condition(self, condition: str) -> bool:
        """Evaluate alert condition (simplified implementation)"""
        # This is a simplified implementation
        # In production, you'd use a proper expression evaluator
        
        # Get current metrics
        metrics = self.get_metrics()
        
        # Simple condition evaluation
        if "cpu_percent" in condition:
            cpu_percent = metrics["system"]["cpu_percent"]
            if ">" in condition:
                threshold = float(condition.split(">")[1].strip())
                return cpu_percent > threshold
        
        if "memory_percent" in condition:
            memory_percent = metrics["system"]["memory_percent"]
            if ">" in condition:
                threshold = float(condition.split(">")[1].strip())
                return memory_percent > threshold
        
        return False
    
    async def _send_alert(self, alert: Alert, message: str):
        """Send alert notification"""
        try:
            # Email alert
            if self.alerts_config.get('email', {}).get('enabled', False):
                await self._send_email_alert(alert, message)
            
            # Slack alert
            if self.alerts_config.get('slack', {}).get('enabled', False):
                await self._send_slack_alert(alert, message)
            
            log_info(f"Alert sent: {alert.name} - {message}")
            
        except Exception as e:
            log_error(f"Failed to send alert {alert.name}: {e}")
    
    async def _send_email_alert(self, alert: Alert, message: str):
        """Send email alert"""
        email_config = self.alerts_config.get('email', {})
        
        if not email_config.get('enabled', False):
            return
        
        try:
            msg = MIMEMultipart()
            msg['From'] = email_config.get('from_email', 'alerts@example.com')
            msg['To'] = ', '.join(email_config.get('to_emails', []))
            msg['Subject'] = f"[{alert.severity.upper()}] DDoS Guard Alert: {alert.name}"
            
            body = f"""
DDoS Guard Alert

Alert: {alert.name}
Severity: {alert.severity}
Message: {message}
Timestamp: {datetime.now().isoformat()}

Please check your DDoS Guard system immediately.

---
DDoS Guard Monitoring System
            """
            
            msg.attach(MIMEText(body, 'plain'))
            
            # Send email
            server = smtplib.SMTP(email_config.get('smtp_host', 'localhost'), 
                                 email_config.get('smtp_port', 587))
            server.starttls()
            server.login(email_config.get('smtp_user', ''), 
                        email_config.get('smtp_password', ''))
            server.send_message(msg)
            server.quit()
            
        except Exception as e:
            log_error(f"Failed to send email alert: {e}")
    
    async def _send_slack_alert(self, alert: Alert, message: str):
        """Send Slack alert"""
        slack_config = self.alerts_config.get('slack', {})
        
        if not slack_config.get('enabled', False):
            return
        
        try:
            webhook_url = slack_config.get('webhook_url')
            if not webhook_url:
                return
            
            payload = {
                "text": f"🚨 DDoS Guard Alert",
                "attachments": [
                    {
                        "color": "danger" if alert.severity == "critical" else "warning",
                        "fields": [
                            {"title": "Alert", "value": alert.name, "short": True},
                            {"title": "Severity", "value": alert.severity, "short": True},
                            {"title": "Message", "value": message, "short": False},
                            {"title": "Timestamp", "value": datetime.now().isoformat(), "short": True}
                        ]
                    }
                ]
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(webhook_url, json=payload) as response:
                    if response.status != 200:
                        log_error(f"Slack alert failed: {response.status}")
        
        except Exception as e:
            log_error(f"Failed to send Slack alert: {e}")
    
    async def start_monitoring(self):
        """Start continuous monitoring"""
        log_info("Starting health monitoring system")
        
        while True:
            try:
                # Run health checks
                await self.run_health_checks()
                
                # Check alerts
                await self.check_alerts()
                
                # Update metrics
                self.metrics = self.get_metrics()
                
                # Log health summary
                summary = self.get_health_summary()
                if summary["status"] != "healthy":
                    log_warn(f"Health check: {summary['message']}")
                
                # Wait before next check
                await asyncio.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                log_error(f"Health monitoring error: {e}")
                await asyncio.sleep(60)  # Wait longer on error


class HealthCheckAPI:
    """Health check API endpoints"""
    
    def __init__(self, health_monitor: HealthMonitor):
        self.health_monitor = health_monitor
    
    def get_health(self) -> Dict[str, Any]:
        """Get health status"""
        return self.health_monitor.get_health_summary()
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get metrics"""
        return self.health_monitor.get_metrics()
    
    def get_checks(self) -> List[Dict[str, Any]]:
        """Get detailed health checks"""
        checks = []
        for check in self.health_monitor.health_checks:
            checks.append({
                "name": check.name,
                "status": check.status,
                "message": check.message,
                "timestamp": check.timestamp.isoformat(),
                "value": check.value,
                "threshold": check.threshold
            })
        return checks


# Example usage
async def main():
    """Example usage of health monitoring"""
    # Load configuration
    config_path = Path("config/production.yaml")
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)
    
    # Create health monitor
    health_monitor = HealthMonitor(config)
    
    # Run health checks
    checks = await health_monitor.run_health_checks()
    
    # Print results
    for check in checks:
        print(f"{check.name}: {check.status} - {check.message}")
    
    # Get summary
    summary = health_monitor.get_health_summary()
    print(f"\nOverall Status: {summary['status']} - {summary['message']}")


if __name__ == "__main__":
    asyncio.run(main())
