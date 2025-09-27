"""
DoS Attack Detection Module
Detects Denial of Service attacks by analyzing traffic volume and patterns.
"""

import time
from collections import defaultdict, deque
from typing import Dict, List, Any, Optional
from scapy.all import IP, TCP, UDP, ICMP
from ..core.config import IDSConfig
from ..core.alert_system import AlertManager


class DoSDetector:
    """Detects DoS attacks in network traffic."""
    
    def __init__(self, config: IDSConfig, alert_manager: AlertManager):
        """
        Initialize the DoS detector.
        
        Args:
            config: IDS configuration object
            alert_manager: Alert manager for generating alerts
        """
        self.config = config
        self.alert_manager = alert_manager
        self.dos_config = config.get_dos_config()
        
        # Track packets per source IP
        self.packet_tracker: Dict[str, deque] = defaultdict(deque)
        
        # Track connections per source IP
        self.connection_tracker: Dict[str, deque] = defaultdict(deque)
        
        # Track packet sizes for analysis
        self.packet_size_tracker: Dict[str, List[int]] = defaultdict(list)
        
        # Track protocol distribution
        self.protocol_tracker: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        
        # Track active alerts to avoid duplicates
        self.dos_alerts: Dict[str, float] = {}
    
    def analyze_packet(self, packet) -> Optional[Dict[str, Any]]:
        """
        Analyze a packet for DoS attack indicators.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Detection result if DoS detected, None otherwise
        """
        if not packet.haslayer(IP):
            return None
        
        src_ip = packet[IP].src
        current_time = time.time()
        packet_size = len(packet)
        protocol = self._get_protocol(packet)
        
        # Clean old entries
        self._clean_old_entries(src_ip, current_time)
        
        # Track packet information
        self.packet_tracker[src_ip].append(current_time)
        self.packet_size_tracker[src_ip].append(packet_size)
        self.protocol_tracker[src_ip][protocol] += 1
        
        # Track connections (TCP SYN packets)
        if self._is_connection_attempt(packet):
            self.connection_tracker[src_ip].append(current_time)
        
        # Check for DoS patterns
        return self._check_dos_patterns(src_ip, current_time, packet_size, protocol)
    
    def _get_protocol(self, packet) -> str:
        """Determine the protocol of the packet."""
        if packet.haslayer(TCP):
            return "TCP"
        elif packet.haslayer(UDP):
            return "UDP"
        elif packet.haslayer(ICMP):
            return "ICMP"
        else:
            return "OTHER"
    
    def _is_connection_attempt(self, packet) -> bool:
        """Check if packet is a connection attempt (TCP SYN)."""
        return (packet.haslayer(TCP) and 
                packet[TCP].flags == 2)  # SYN flag
    
    def _clean_old_entries(self, src_ip: str, current_time: float) -> None:
        """Remove old entries outside the time window."""
        time_window = self.dos_config["time_window"]
        cutoff_time = current_time - time_window
        
        # Clean packet tracker
        while (self.packet_tracker[src_ip] and 
               self.packet_tracker[src_ip][0] < cutoff_time):
            self.packet_tracker[src_ip].popleft()
        
        # Clean connection tracker
        while (self.connection_tracker[src_ip] and 
               self.connection_tracker[src_ip][0] < cutoff_time):
            self.connection_tracker[src_ip].popleft()
        
        # Clean packet size tracker (keep last N entries)
        if len(self.packet_size_tracker[src_ip]) > 1000:
            self.packet_size_tracker[src_ip] = self.packet_size_tracker[src_ip][-500:]
    
    def _check_dos_patterns(self, src_ip: str, current_time: float, 
                           packet_size: int, protocol: str) -> Optional[Dict[str, Any]]:
        """
        Check for DoS attack patterns.
        
        Args:
            src_ip: Source IP address
            current_time: Current timestamp
            packet_size: Size of current packet
            protocol: Protocol of current packet
            
        Returns:
            Detection details if DoS detected
        """
        packet_count = len(self.packet_tracker[src_ip])
        connection_count = len(self.connection_tracker[src_ip])
        
        # Check thresholds
        packet_threshold = self.dos_config["packet_threshold"]
        connection_threshold = self.dos_config["connection_threshold"]
        
        dos_detected = False
        dos_type = []
        
        # High packet volume
        if packet_count >= packet_threshold:
            dos_detected = True
            dos_type.append("high_volume")
        
        # High connection rate
        if connection_count >= connection_threshold:
            dos_detected = True
            dos_type.append("connection_flood")
        
        # Additional pattern checks
        additional_patterns = self._check_additional_patterns(src_ip)
        dos_type.extend(additional_patterns)
        
        if dos_detected or additional_patterns:
            # Avoid duplicate alerts
            if src_ip in self.dos_alerts:
                if current_time - self.dos_alerts[src_ip] < 300:  # 5 min cooldown
                    return None
            
            self.dos_alerts[src_ip] = current_time
            
            # Determine severity
            severity = self._determine_dos_severity(packet_count, connection_count, dos_type)
            
            # Calculate statistics
            avg_packet_size = (sum(self.packet_size_tracker[src_ip]) / 
                             len(self.packet_size_tracker[src_ip]) if 
                             self.packet_size_tracker[src_ip] else 0)
            
            detection_details = {
                "packet_count": packet_count,
                "connection_count": connection_count,
                "time_window": self.dos_config["time_window"],
                "dos_types": dos_type,
                "avg_packet_size": round(avg_packet_size, 2),
                "protocol_distribution": dict(self.protocol_tracker[src_ip]),
                "packets_per_second": round(packet_count / self.dos_config["time_window"], 2)
            }
            
            # Generate alert
            self.alert_manager.generate_alert(
                alert_type="dos_attack",
                severity=severity,
                source_ip=src_ip,
                details=detection_details
            )
            
            return detection_details
        
        return None
    
    def _check_additional_patterns(self, src_ip: str) -> List[str]:
        """Check for additional DoS patterns."""
        patterns = []
        
        # Check for ICMP flood
        protocol_dist = self.protocol_tracker[src_ip]
        total_packets = sum(protocol_dist.values())
        
        if total_packets > 0:
            icmp_ratio = protocol_dist.get("ICMP", 0) / total_packets
            if icmp_ratio > 0.8 and total_packets > 100:
                patterns.append("icmp_flood")
        
        # Check for small packet flood
        if self.packet_size_tracker[src_ip]:
            avg_size = sum(self.packet_size_tracker[src_ip]) / len(self.packet_size_tracker[src_ip])
            if avg_size < 100 and len(self.packet_size_tracker[src_ip]) > 500:
                patterns.append("small_packet_flood")
        
        # Check for single protocol dominance
        if total_packets > 200:
            for protocol, count in protocol_dist.items():
                if count / total_packets > 0.95:
                    patterns.append(f"{protocol.lower()}_flood")
                    break
        
        return patterns
    
    def _determine_dos_severity(self, packet_count: int, connection_count: int, 
                               dos_types: List[str]) -> str:
        """Determine the severity of the DoS attack."""
        # Base severity on packet/connection volume
        if packet_count >= 5000 or connection_count >= 2000:
            base_severity = "CRITICAL"
        elif packet_count >= 2000 or connection_count >= 1000:
            base_severity = "HIGH"
        elif packet_count >= 1000 or connection_count >= 500:
            base_severity = "MEDIUM"
        else:
            base_severity = "LOW"
        
        # Increase severity for multiple attack types
        if len(dos_types) >= 3:
            if base_severity == "LOW":
                return "MEDIUM"
            elif base_severity == "MEDIUM":
                return "HIGH"
            elif base_severity == "HIGH":
                return "CRITICAL"
        
        return base_severity
    
    def get_dos_statistics(self) -> Dict[str, Any]:
        """Get current DoS detection statistics."""
        total_ips = len(self.packet_tracker)
        total_packets = sum(len(packets) for packets in self.packet_tracker.values())
        total_connections = sum(len(connections) for connections in self.connection_tracker.values())
        
        return {
            "monitored_ips": total_ips,
            "total_packets": total_packets,
            "total_connections": total_connections,
            "active_alerts": len(self.dos_alerts),
            "packet_threshold": self.dos_config["packet_threshold"],
            "connection_threshold": self.dos_config["connection_threshold"],
            "time_window": self.dos_config["time_window"]
        }
    
    def reset_tracking(self) -> None:
        """Reset all tracking data."""
        self.packet_tracker.clear()
        self.connection_tracker.clear()
        self.packet_size_tracker.clear()
        self.protocol_tracker.clear()
        self.dos_alerts.clear()