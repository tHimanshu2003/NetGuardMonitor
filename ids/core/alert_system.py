"""
Alert Generation System
Manages alert generation, formatting, and notification for the IDS system.
"""

import json
import datetime
from typing import Dict, Any, List
from enum import Enum
from .config import IDSConfig


class AlertSeverity(Enum):
    """Alert severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Alert:
    """Represents a security alert."""
    
    def __init__(self, alert_type: str, severity: AlertSeverity, 
                 source_ip: str, details: Dict[str, Any]):
        """
        Initialize an alert.
        
        Args:
            alert_type: Type of alert (port_scan, dos, suspicious_traffic)
            severity: Severity level of the alert
            source_ip: Source IP address
            details: Additional details about the alert
        """
        self.alert_id = self._generate_alert_id()
        self.timestamp = datetime.datetime.now()
        self.alert_type = alert_type
        self.severity = severity
        self.source_ip = source_ip
        self.details = details
    
    def _generate_alert_id(self) -> str:
        """Generate a unique alert ID."""
        timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S%f")
        return f"ALERT_{timestamp}"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert alert to dictionary format."""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.isoformat(),
            "alert_type": self.alert_type,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "details": self.details
        }
    
    def to_json(self) -> str:
        """Convert alert to JSON format."""
        return json.dumps(self.to_dict(), indent=2)
    
    def __str__(self) -> str:
        """String representation of the alert."""
        return (f"[{self.severity.value}] {self.alert_type.upper()} detected from "
                f"{self.source_ip} at {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")


class AlertManager:
    """Manages alert generation and notification."""
    
    def __init__(self, config: IDSConfig):
        """
        Initialize the alert manager.
        
        Args:
            config: IDS configuration object
        """
        self.config = config
        self.alert_config = config.get_alert_config()
        self.alerts: List[Alert] = []
    
    def generate_alert(self, alert_type: str, severity: str, 
                      source_ip: str, details: Dict[str, Any]) -> Alert:
        """
        Generate a new alert.
        
        Args:
            alert_type: Type of alert
            severity: Severity level as string
            source_ip: Source IP address
            details: Additional details
            
        Returns:
            Generated Alert object
        """
        severity_enum = AlertSeverity(severity)
        alert = Alert(alert_type, severity_enum, source_ip, details)
        self.alerts.append(alert)
        
        # Log alert to file
        self._write_alert_to_file(alert)
        
        # Console notification if enabled
        if self.alert_config["enable_console_alerts"]:
            self._print_console_alert(alert)
        
        return alert
    
    def _write_alert_to_file(self, alert: Alert) -> None:
        """Write alert to the alert log file."""
        try:
            with open(self.alert_config["alert_file"], "a", encoding="utf-8") as f:
                f.write(f"{alert.to_json()}\n")
        except Exception as e:
            print(f"Error writing alert to file: {e}")
    
    def _print_console_alert(self, alert: Alert) -> None:
        """Print alert to console."""
        print(f"\n{'='*60}")
        print(f"SECURITY ALERT - {alert.alert_id}")
        print(f"{'='*60}")
        print(f"Type: {alert.alert_type.upper()}")
        print(f"Severity: {alert.severity.value}")
        print(f"Source IP: {alert.source_ip}")
        print(f"Time: {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Details: {json.dumps(alert.details, indent=2)}")
        print(f"{'='*60}\n")
    
    def get_alerts_by_severity(self, severity: str) -> List[Alert]:
        """Get alerts by severity level."""
        return [alert for alert in self.alerts if alert.severity.value == severity]
    
    def get_alerts_by_type(self, alert_type: str) -> List[Alert]:
        """Get alerts by type."""
        return [alert for alert in self.alerts if alert.alert_type == alert_type]
    
    def get_recent_alerts(self, minutes: int = 60) -> List[Alert]:
        """Get alerts from the last N minutes."""
        cutoff_time = datetime.datetime.now() - datetime.timedelta(minutes=minutes)
        return [alert for alert in self.alerts if alert.timestamp >= cutoff_time]
    
    def clear_alerts(self) -> None:
        """Clear all stored alerts."""
        self.alerts.clear()
    
    def get_alert_summary(self) -> Dict[str, int]:
        """Get a summary of alerts by severity and type."""
        summary = {
            "total_alerts": len(self.alerts),
            "by_severity": {},
            "by_type": {}
        }
        
        for alert in self.alerts:
            # Count by severity
            severity = alert.severity.value
            summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1
            
            # Count by type
            alert_type = alert.alert_type
            summary["by_type"][alert_type] = summary["by_type"].get(alert_type, 0) + 1
        
        return summary