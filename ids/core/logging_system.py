"""
Comprehensive Logging System
Provides structured logging capabilities for the IDS system.
"""

import logging
import logging.handlers
import json
import datetime
from typing import Dict, Any, Optional
from .config import IDSConfig


class IDSLogger:
    """Centralized logging system for the IDS."""
    
    def __init__(self, config: IDSConfig):
        """
        Initialize the logging system.
        
        Args:
            config: IDS configuration object
        """
        self.config = config
        self.log_config = config.get_logging_config()
        self.setup_logger()
    
    def setup_logger(self) -> None:
        """Set up the logger with configured parameters."""
        self.logger = logging.getLogger("IDS")
        self.logger.setLevel(getattr(logging, self.log_config["log_level"]))
        
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # File handler with rotation
        file_handler = logging.handlers.RotatingFileHandler(
            self.log_config["log_file"],
            maxBytes=self.log_config["max_log_size"],
            backupCount=self.log_config["backup_count"]
        )
        
        # Console handler
        console_handler = logging.StreamHandler()
        
        # Formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)
    
    def log_detection(self, detection_type: str, severity: str, 
                     details: Dict[str, Any], source_ip: str = None) -> None:
        """
        Log a detection event.
        
        Args:
            detection_type: Type of detection (port_scan, dos, suspicious_traffic)
            severity: Severity level of the detection
            details: Additional details about the detection
            source_ip: Source IP address if available
        """
        log_entry = {
            "timestamp": datetime.datetime.now().isoformat(),
            "detection_type": detection_type,
            "severity": severity,
            "source_ip": source_ip,
            "details": details
        }
        
        message = f"DETECTION: {detection_type.upper()} - {severity} - {json.dumps(details)}"
        
        if severity == "CRITICAL":
            self.logger.critical(message)
        elif severity == "HIGH":
            self.logger.error(message)
        elif severity == "MEDIUM":
            self.logger.warning(message)
        else:
            self.logger.info(message)
    
    def log_packet_analysis(self, packet_count: int, analysis_time: float) -> None:
        """
        Log packet analysis statistics.
        
        Args:
            packet_count: Number of packets analyzed
            analysis_time: Time taken for analysis
        """
        self.logger.info(f"ANALYSIS: Processed {packet_count} packets in {analysis_time:.2f} seconds")
    
    def log_system_event(self, event_type: str, message: str, level: str = "INFO") -> None:
        """
        Log a system event.
        
        Args:
            event_type: Type of system event
            message: Event message
            level: Log level
        """
        formatted_message = f"SYSTEM: {event_type} - {message}"
        
        if level == "ERROR":
            self.logger.error(formatted_message)
        elif level == "WARNING":
            self.logger.warning(formatted_message)
        elif level == "DEBUG":
            self.logger.debug(formatted_message)
        else:
            self.logger.info(formatted_message)
    
    def log_error(self, error: Exception, context: str = None) -> None:
        """
        Log an error with context.
        
        Args:
            error: The exception that occurred
            context: Additional context about the error
        """
        error_message = f"ERROR: {str(error)}"
        if context:
            error_message += f" - Context: {context}"
        
        self.logger.error(error_message, exc_info=True)