"""
Suspicious Traffic Pattern Detection Module
Detects unusual network traffic patterns and anomalies.
"""

import time
from collections import defaultdict, Counter
from typing import Dict, List, Any, Optional
from scapy.all import IP, TCP, UDP, Raw
from ..core.config import IDSConfig
from ..core.alert_system import AlertManager


class SuspiciousTrafficDetector:
    """Detects suspicious traffic patterns in network data."""
    
    def __init__(self, config: IDSConfig, alert_manager: AlertManager):
        """
        Initialize the suspicious traffic detector.
        
        Args:
            config: IDS configuration object
            alert_manager: Alert manager for generating alerts
        """
        self.config = config
        self.alert_manager = alert_manager
        self.traffic_config = config.get_suspicious_traffic_config()
        
        # Track protocol usage patterns
        self.protocol_patterns: Dict[str, Counter] = defaultdict(Counter)
        
        # Track packet size distributions
        self.size_patterns: Dict[str, List[int]] = defaultdict(list)
        
        # Track destination patterns
        self.destination_patterns: Dict[str, set] = defaultdict(set)
        
        # Track timing patterns
        self.timing_patterns: Dict[str, List[float]] = defaultdict(list)
        
        # Track payload patterns
        self.payload_patterns: Dict[str, List[str]] = defaultdict(list)
        
        # Track active alerts
        self.suspicious_alerts: Dict[str, float] = {}
    
    def analyze_packet(self, packet) -> Optional[Dict[str, Any]]:
        """
        Analyze a packet for suspicious traffic patterns.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            Detection result if suspicious traffic detected, None otherwise
        """
        if not packet.haslayer(IP):
            return None
        
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        current_time = time.time()
        packet_size = len(packet)
        
        # Update tracking data
        self._update_tracking_data(src_ip, dst_ip, packet, current_time, packet_size)
        
        # Check for suspicious patterns
        return self._check_suspicious_patterns(src_ip, dst_ip, packet, current_time)
    
    def _update_tracking_data(self, src_ip: str, dst_ip: str, packet, 
                            current_time: float, packet_size: int) -> None:
        """Update tracking data structures."""
        # Protocol patterns
        protocol = self._get_detailed_protocol(packet)
        self.protocol_patterns[src_ip][protocol] += 1
        
        # Size patterns
        self.size_patterns[src_ip].append(packet_size)
        
        # Destination patterns
        self.destination_patterns[src_ip].add(dst_ip)
        
        # Timing patterns
        self.timing_patterns[src_ip].append(current_time)
        
        # Payload patterns (if available)
        if packet.haslayer(Raw):
            payload_sample = str(packet[Raw].load)[:100]  # First 100 bytes
            self.payload_patterns[src_ip].append(payload_sample)
        
        # Clean old data periodically
        if len(self.timing_patterns[src_ip]) % 1000 == 0:
            self._clean_old_data(src_ip, current_time)
    
    def _get_detailed_protocol(self, packet) -> str:
        """Get detailed protocol information."""
        if packet.haslayer(TCP):
            port = packet[TCP].dport
            return f"TCP:{port}"
        elif packet.haslayer(UDP):
            port = packet[UDP].dport
            return f"UDP:{port}"
        else:
            return f"IP:{packet[IP].proto}"
    
    def _clean_old_data(self, src_ip: str, current_time: float) -> None:
        """Clean old tracking data to prevent memory issues."""
        # Keep only last 1000 entries for each pattern
        if len(self.size_patterns[src_ip]) > 1000:
            self.size_patterns[src_ip] = self.size_patterns[src_ip][-500:]
        
        if len(self.timing_patterns[src_ip]) > 1000:
            self.timing_patterns[src_ip] = self.timing_patterns[src_ip][-500:]
        
        if len(self.payload_patterns[src_ip]) > 1000:
            self.payload_patterns[src_ip] = self.payload_patterns[src_ip][-500:]
    
    def _check_suspicious_patterns(self, src_ip: str, dst_ip: str, packet, 
                                 current_time: float) -> Optional[Dict[str, Any]]:
        """Check for various suspicious traffic patterns."""
        suspicious_indicators = []
        
        # Check unusual protocols
        unusual_protocols = self._check_unusual_protocols(src_ip)
        if unusual_protocols:
            suspicious_indicators.extend(unusual_protocols)
        
        # Check packet size anomalies
        size_anomalies = self._check_size_anomalies(src_ip)
        if size_anomalies:
            suspicious_indicators.extend(size_anomalies)
        
        # Check fragmentation patterns
        if self.traffic_config["check_fragment"]:
            fragment_patterns = self._check_fragmentation(packet)
            if fragment_patterns:
                suspicious_indicators.extend(fragment_patterns)
        
        # Check payload anomalies
        payload_anomalies = self._check_payload_anomalies(src_ip)
        if payload_anomalies:
            suspicious_indicators.extend(payload_anomalies)
        
        # Check timing anomalies
        timing_anomalies = self._check_timing_anomalies(src_ip)
        if timing_anomalies:
            suspicious_indicators.extend(timing_anomalies)
        
        # Generate alert if suspicious patterns found
        if suspicious_indicators:
            # Avoid duplicate alerts
            if src_ip in self.suspicious_alerts:
                if current_time - self.suspicious_alerts[src_ip] < 180:  # 3 min cooldown
                    return None
            
            self.suspicious_alerts[src_ip] = current_time
            
            severity = self._determine_suspicion_severity(suspicious_indicators)
            
            detection_details = {
                "suspicious_indicators": suspicious_indicators,
                "destination_ip": dst_ip,
                "unique_destinations": len(self.destination_patterns[src_ip]),
                "protocol_diversity": len(self.protocol_patterns[src_ip]),
                "packet_count": len(self.size_patterns[src_ip]),
                "analysis_period": "last_session"
            }
            
            # Generate alert
            self.alert_manager.generate_alert(
                alert_type="suspicious_traffic",
                severity=severity,
                source_ip=src_ip,
                details=detection_details
            )
            
            return detection_details
        
        return None
    
    def _check_unusual_protocols(self, src_ip: str) -> List[str]:
        """Check for usage of unusual protocols or ports."""
        indicators = []
        unusual_ports = self.traffic_config["unusual_protocols"]
        
        for protocol_port, count in self.protocol_patterns[src_ip].items():
            if ":" in protocol_port:
                protocol, port_str = protocol_port.split(":", 1)
                try:
                    port = int(port_str)
                    if port in unusual_ports and count > 10:
                        indicators.append(f"unusual_port_{port}")
                except ValueError:
                    continue
        
        return indicators
    
    def _check_size_anomalies(self, src_ip: str) -> List[str]:
        """Check for packet size anomalies."""
        indicators = []
        sizes = self.size_patterns[src_ip]
        
        if len(sizes) < 10:
            return indicators
        
        min_size = self.traffic_config["min_packet_size"]
        max_size = self.traffic_config["max_packet_size"]
        
        # Check for unusually small packets
        small_packets = sum(1 for size in sizes if size < min_size)
        if small_packets > len(sizes) * 0.5:  # More than 50% small packets
            indicators.append("excessive_small_packets")
        
        # Check for unusually large packets
        large_packets = sum(1 for size in sizes if size > max_size)
        if large_packets > len(sizes) * 0.1:  # More than 10% large packets
            indicators.append("excessive_large_packets")
        
        # Check for uniform packet sizes (possible tunneling)
        size_counter = Counter(sizes[-100:])  # Last 100 packets
        if len(size_counter) == 1 and len(sizes) > 50:
            indicators.append("uniform_packet_sizes")
        
        return indicators
    
    def _check_fragmentation(self, packet) -> List[str]:
        """Check for suspicious fragmentation patterns."""
        indicators = []
        
        if packet.haslayer(IP):
            # Check for fragmented packets
            if packet[IP].flags & 0x1:  # More fragments flag
                indicators.append("fragmented_traffic")
            
            # Check for suspicious fragment offset
            if packet[IP].frag > 0:
                indicators.append("fragment_offset_detected")
        
        return indicators
    
    def _check_payload_anomalies(self, src_ip: str) -> List[str]:
        """Check for payload-based anomalies."""
        indicators = []
        payloads = self.payload_patterns[src_ip]
        
        if len(payloads) < 5:
            return indicators
        
        # Check for repeated payloads (possible replay attack)
        payload_counter = Counter(payloads[-50:])  # Last 50 payloads
        for payload, count in payload_counter.items():
            if count > 10:
                indicators.append("repeated_payload_pattern")
                break
        
        # Check for suspicious payload patterns
        recent_payloads = payloads[-20:]
        for payload in recent_payloads:
            # Check for common malware signatures (simplified)
            if any(pattern in payload.lower() for pattern in 
                   ["cmd.exe", "/bin/sh", "powershell", "eval(", "exec("]):
                indicators.append("suspicious_payload_content")
                break
        
        return indicators
    
    def _check_timing_anomalies(self, src_ip: str) -> List[str]:
        """Check for timing-based anomalies."""
        indicators = []
        timings = self.timing_patterns[src_ip]
        
        if len(timings) < 10:
            return indicators
        
        # Calculate intervals between packets
        intervals = [timings[i] - timings[i-1] for i in range(1, len(timings))]
        recent_intervals = intervals[-50:]  # Last 50 intervals
        
        if not recent_intervals:
            return indicators
        
        # Check for very regular timing (possible automated attack)
        # Only flag this for very large volumes with extremely low variance
        if len(recent_intervals) > 100:  # Require more data points
            avg_interval = sum(recent_intervals) / len(recent_intervals)
            variance = sum((interval - avg_interval) ** 2 for interval in recent_intervals) / len(recent_intervals)
            
            if variance < 0.0001 and len(recent_intervals) > 100:  # Much lower variance threshold
                indicators.append("highly_regular_timing")
        
        # Check for burst patterns using configurable threshold
        burst_threshold = self.traffic_config["burst_packet_threshold"]
        burst_window = self.traffic_config["burst_window_seconds"]
        
        # Only check for bursts if we have enough data and exceed threshold
        if len(recent_intervals) >= burst_threshold:
            short_intervals = sum(1 for interval in recent_intervals if interval < 0.01)
            if short_intervals > len(recent_intervals) * 0.8:
                indicators.append("burst_traffic_pattern")
        
        return indicators
    
    def _determine_suspicion_severity(self, indicators: List[str]) -> str:
        """Determine the severity based on suspicious indicators."""
        high_risk_indicators = [
            "suspicious_payload_content", "excessive_large_packets", 
            "fragmented_traffic", "repeated_payload_pattern"
        ]
        
        high_risk_count = sum(1 for indicator in indicators if indicator in high_risk_indicators)
        total_indicators = len(indicators)
        
        if high_risk_count >= 2 or total_indicators >= 5:
            return "HIGH"
        elif high_risk_count >= 1 or total_indicators >= 3:
            return "MEDIUM"
        else:
            return "LOW"
    
    def get_traffic_statistics(self) -> Dict[str, Any]:
        """Get current suspicious traffic detection statistics."""
        total_ips = len(self.protocol_patterns)
        total_protocols = sum(len(patterns) for patterns in self.protocol_patterns.values())
        
        return {
            "monitored_ips": total_ips,
            "total_protocol_patterns": total_protocols,
            "active_alerts": len(self.suspicious_alerts),
            "unusual_protocols_monitored": len(self.traffic_config["unusual_protocols"])
        }
    
    def reset_tracking(self) -> None:
        """Reset all tracking data."""
        self.protocol_patterns.clear()
        self.size_patterns.clear()
        self.destination_patterns.clear()
        self.timing_patterns.clear()
        self.payload_patterns.clear()
        self.suspicious_alerts.clear()