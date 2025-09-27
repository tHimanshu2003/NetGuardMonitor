"""
Port Scan Detection Module
Detects port scanning activities by analyzing connection patterns and timing.
"""

import time
from collections import defaultdict, deque
from typing import Dict, List, Any, Optional
from scapy.all import IP, TCP, UDP
from ..core.config import IDSConfig
from ..core.alert_system import AlertManager


class PortScanDetector:
    """Detects port scanning activities in network traffic."""
    
    def __init__(self, config: IDSConfig, alert_manager: AlertManager):
        """
        Initialize the port scan detector.
        
        Args:
            config: IDS configuration object
            alert_manager: Alert manager for generating alerts
        """
        self.config = config
        self.alert_manager = alert_manager
        self.scan_config = config.get_port_scan_config()
        
        # Track connection attempts per source IP
        self.connection_tracker: Dict[str, deque] = defaultdict(deque)
        
        # Track unique ports per source IP with timestamps
        self.port_tracker: Dict[str, deque] = defaultdict(deque)
        
        # Track suspicious activity
        self.scan_alerts: Dict[str, float] = {}
    
    def analyze_packet(self, packet) -> Optional[Dict[str, Any]]:
        """
        Analyze a packet for port scan indicators.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Detection result if port scan detected, None otherwise
        """
        if not self._is_tcp_or_udp(packet):
            return None
        
        src_ip = packet[IP].src
        dst_port = self._get_destination_port(packet)
        current_time = time.time()
        
        # Skip if destination port cannot be determined
        if dst_port is None:
            return None
        
        # Clean old entries
        self._clean_old_entries(src_ip, current_time)
        
        # Track this connection attempt
        self.connection_tracker[src_ip].append(current_time)
        self.port_tracker[src_ip].append((dst_port, current_time))
        
        # Check for port scan patterns
        return self._check_scan_patterns(src_ip, dst_port, current_time)
    
    def _is_tcp_or_udp(self, packet) -> bool:
        """Check if packet is TCP or UDP."""
        return packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP))
    
    def _get_destination_port(self, packet) -> Optional[int]:
        """Extract destination port from packet."""
        if packet.haslayer(TCP):
            return packet[TCP].dport
        elif packet.haslayer(UDP):
            return packet[UDP].dport
        return None
    
    def _clean_old_entries(self, src_ip: str, current_time: float) -> None:
        """Remove old entries outside the time window."""
        time_window = self.scan_config["time_window"]
        cutoff_time = current_time - time_window
        
        # Remove old connection attempts
        while (self.connection_tracker[src_ip] and 
               self.connection_tracker[src_ip][0] < cutoff_time):
            self.connection_tracker[src_ip].popleft()
        
        # Remove old port tracking entries
        while (self.port_tracker[src_ip] and 
               self.port_tracker[src_ip][0][1] < cutoff_time):
            self.port_tracker[src_ip].popleft()
    
    def _check_scan_patterns(self, src_ip: str, dst_port: int, 
                           current_time: float) -> Optional[Dict[str, Any]]:
        """
        Check for port scan patterns.
        
        Args:
            src_ip: Source IP address
            dst_port: Destination port
            current_time: Current timestamp
            
        Returns:
            Detection details if scan detected
        """
        connection_count = len(self.connection_tracker[src_ip])
        unique_ports = len(set(port for port, _ in self.port_tracker[src_ip]))
        scan_threshold = self.scan_config["scan_threshold"]
        
        # Check if threshold exceeded
        if unique_ports >= scan_threshold:
            # Avoid duplicate alerts for the same IP
            if src_ip in self.scan_alerts:
                if current_time - self.scan_alerts[src_ip] < 300:  # 5 min cooldown
                    return None
            
            self.scan_alerts[src_ip] = current_time
            
            # Determine severity based on scan intensity
            severity = self._determine_scan_severity(unique_ports, connection_count)
            
            # Check if scanning suspicious ports
            suspicious_ports = self._get_suspicious_ports_scanned(src_ip)
            
            detection_details = {
                "unique_ports_scanned": unique_ports,
                "total_connections": connection_count,
                "time_window": self.scan_config["time_window"],
                "suspicious_ports": suspicious_ports,
                "latest_port": dst_port,
                "scan_type": self._classify_scan_type(unique_ports, connection_count)
            }
            
            # Generate alert
            self.alert_manager.generate_alert(
                alert_type="port_scan",
                severity=severity,
                source_ip=src_ip,
                details=detection_details
            )
            
            return detection_details
        
        return None
    
    def _determine_scan_severity(self, unique_ports: int, connection_count: int) -> str:
        """Determine the severity of the port scan."""
        if unique_ports >= 100 or connection_count >= 1000:
            return "CRITICAL"
        elif unique_ports >= 50 or connection_count >= 500:
            return "HIGH"
        elif unique_ports >= 25 or connection_count >= 100:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_suspicious_ports_scanned(self, src_ip: str) -> List[int]:
        """Get list of suspicious ports that were scanned."""
        suspicious_ports = self.scan_config["suspicious_ports"]
        scanned_ports = set(port for port, _ in self.port_tracker[src_ip])
        return [port for port in scanned_ports if port in suspicious_ports]
    
    def _classify_scan_type(self, unique_ports: int, connection_count: int) -> str:
        """Classify the type of port scan."""
        if unique_ports > connection_count * 0.8:
            return "horizontal_scan"  # Many different ports
        elif connection_count > unique_ports * 10:
            return "vertical_scan"    # Few ports, many attempts
        else:
            return "mixed_scan"       # Combination
    
    def get_scan_statistics(self) -> Dict[str, Any]:
        """Get current scan detection statistics."""
        total_ips = len(self.connection_tracker)
        total_connections = sum(len(connections) for connections in self.connection_tracker.values())
        
        return {
            "monitored_ips": total_ips,
            "total_connections": total_connections,
            "active_alerts": len(self.scan_alerts),
            "scan_threshold": self.scan_config["scan_threshold"],
            "time_window": self.scan_config["time_window"]
        }
    
    def reset_tracking(self) -> None:
        """Reset all tracking data."""
        self.connection_tracker.clear()
        self.port_tracker.clear()
        self.scan_alerts.clear()