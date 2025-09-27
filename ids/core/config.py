"""
Configuration Management System
Handles loading and parsing configuration files for the IDS system.
"""

import configparser
import os
from typing import Dict, List, Any


class IDSConfig:
    """Configuration manager for the IDS system."""
    
    def __init__(self, config_file: str = "config.ini"):
        """
        Initialize the configuration manager.
        
        Args:
            config_file: Path to the configuration file
        """
        self.config_file = config_file
        self.config = configparser.ConfigParser()
        self.load_config()
    
    def load_config(self) -> None:
        """Load configuration from the config file."""
        if not os.path.exists(self.config_file):
            raise FileNotFoundError(f"Configuration file {self.config_file} not found")
        
        self.config.read(self.config_file)
    
    def get_port_scan_config(self) -> Dict[str, Any]:
        """Get port scan detection configuration."""
        section = "PortScanDetection"
        return {
            "scan_threshold": self.config.getint(section, "scan_threshold"),
            "time_window": self.config.getint(section, "time_window"),
            "suspicious_ports": [
                int(port.strip()) for port in 
                self.config.get(section, "suspicious_ports").split(",")
            ]
        }
    
    def get_dos_config(self) -> Dict[str, Any]:
        """Get DoS detection configuration."""
        section = "DoSDetection"
        return {
            "packet_threshold": self.config.getint(section, "packet_threshold"),
            "time_window": self.config.getint(section, "time_window"),
            "connection_threshold": self.config.getint(section, "connection_threshold")
        }
    
    def get_suspicious_traffic_config(self) -> Dict[str, Any]:
        """Get suspicious traffic detection configuration."""
        section = "SuspiciousTraffic"
        return {
            "unusual_protocols": [
                int(port.strip()) for port in 
                self.config.get(section, "unusual_protocols").split(",")
            ],
            "min_packet_size": self.config.getint(section, "min_packet_size"),
            "max_packet_size": self.config.getint(section, "max_packet_size"),
            "check_fragment": self.config.getboolean(section, "check_fragment"),
            "burst_window_seconds": self.config.getint(section, "burst_window_seconds"),
            "burst_packet_threshold": self.config.getint(section, "burst_packet_threshold"),
            "min_unique_destinations": self.config.getint(section, "min_unique_destinations"),
            "min_protocol_diversity": self.config.getint(section, "min_protocol_diversity")
        }
    
    def get_logging_config(self) -> Dict[str, Any]:
        """Get logging configuration."""
        section = "Logging"
        return {
            "log_level": self.config.get(section, "log_level"),
            "log_file": self.config.get(section, "log_file"),
            "max_log_size": self.config.getint(section, "max_log_size"),
            "backup_count": self.config.getint(section, "backup_count")
        }
    
    def get_alert_config(self) -> Dict[str, Any]:
        """Get alert configuration."""
        section = "Alerts"
        return {
            "severity_levels": [
                level.strip() for level in 
                self.config.get(section, "severity_levels").split(",")
            ],
            "alert_file": self.config.get(section, "alert_file"),
            "enable_console_alerts": self.config.getboolean(section, "enable_console_alerts")
        }
    
    def reload_config(self) -> None:
        """Reload configuration from file."""
        self.load_config()