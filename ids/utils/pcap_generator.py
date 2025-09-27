"""
PCAP File Generator
Creates sample PCAP files for testing various attack scenarios.
"""

import random
import time
from scapy.all import *
from typing import List, Optional


class PCAPGenerator:
    """Generates sample PCAP files for testing IDS functionality."""
    
    def __init__(self):
        """Initialize the PCAP generator."""
        self.target_ips = [
            "192.168.1.100", "192.168.1.101", "192.168.1.102",
            "10.0.0.50", "10.0.0.51", "172.16.1.100"
        ]
        self.attacker_ips = [
            "203.0.113.1", "198.51.100.1", "192.0.2.1"
        ]
    
    def generate_normal_traffic(self, filename: str, packet_count: int = 1000) -> None:
        """Generate normal network traffic PCAP file."""
        packets = []
        
        for i in range(packet_count):
            src_ip = random.choice(self.target_ips)
            dst_ip = random.choice(self.target_ips)
            
            if src_ip == dst_ip:
                continue
            
            # Generate various normal traffic types
            traffic_type = random.choice(["http", "https", "dns", "ssh", "ftp"])
            
            if traffic_type == "http":
                packet = self._create_http_packet(src_ip, dst_ip)
            elif traffic_type == "https":
                packet = self._create_https_packet(src_ip, dst_ip)
            elif traffic_type == "dns":
                packet = self._create_dns_packet(src_ip, dst_ip)
            elif traffic_type == "ssh":
                packet = self._create_ssh_packet(src_ip, dst_ip)
            else:  # ftp
                packet = self._create_ftp_packet(src_ip, dst_ip)
            
            packets.append(packet)
            
            # Add some timing variation
            time.sleep(random.uniform(0.001, 0.1))
        
        wrpcap(filename, packets)
        print(f"Generated normal traffic PCAP: {filename} ({len(packets)} packets)")
    
    def generate_port_scan_traffic(self, filename: str, scan_intensity: str = "medium") -> None:
        """Generate port scan attack PCAP file."""
        packets = []
        attacker_ip = random.choice(self.attacker_ips)
        target_ip = random.choice(self.target_ips)
        
        # Define scan parameters based on intensity
        if scan_intensity == "low":
            port_range = range(20, 100)
            delay = 0.5
        elif scan_intensity == "high":
            port_range = range(1, 1024)
            delay = 0.01
        else:  # medium
            port_range = range(20, 500)
            delay = 0.1
        
        for port in port_range:
            # Create SYN packet for port scan
            packet = IP(src=attacker_ip, dst=target_ip) / TCP(dport=port, flags="S")
            packets.append(packet)
            
            # Simulate response (RST for closed ports)
            if random.random() > 0.05:  # 95% closed ports
                response = IP(src=target_ip, dst=attacker_ip) / TCP(sport=port, flags="RA")
                packets.append(response)
            
            time.sleep(delay)
        
        wrpcap(filename, packets)
        print(f"Generated port scan PCAP: {filename} ({len(packets)} packets)")
    
    def generate_dos_traffic(self, filename: str, attack_type: str = "syn_flood") -> None:
        """Generate DoS attack PCAP file."""
        packets = []
        attacker_ip = random.choice(self.attacker_ips)
        target_ip = random.choice(self.target_ips)
        
        if attack_type == "syn_flood":
            packets = self._generate_syn_flood(attacker_ip, target_ip)
        elif attack_type == "udp_flood":
            packets = self._generate_udp_flood(attacker_ip, target_ip)
        elif attack_type == "icmp_flood":
            packets = self._generate_icmp_flood(attacker_ip, target_ip)
        
        wrpcap(filename, packets)
        print(f"Generated DoS attack PCAP: {filename} ({len(packets)} packets)")
    
    def generate_suspicious_traffic(self, filename: str) -> None:
        """Generate suspicious traffic patterns PCAP file."""
        packets = []
        
        # Suspicious port usage
        attacker_ip = random.choice(self.attacker_ips)
        target_ip = random.choice(self.target_ips)
        
        # Traffic to unusual ports
        unusual_ports = [1337, 31337, 6667, 6668, 4444, 8080]
        for port in unusual_ports:
            for _ in range(50):
                packet = IP(src=attacker_ip, dst=target_ip) / TCP(dport=port, flags="S")
                packets.append(packet)
        
        # Fragmented packets
        large_payload = "A" * 2000
        fragmented = fragment(IP(src=attacker_ip, dst=target_ip) / 
                            UDP(dport=53) / Raw(load=large_payload), fragsize=8)
        packets.extend(fragmented)
        
        # Uniform packet sizes (tunneling simulation)
        for _ in range(100):
            packet = IP(src=attacker_ip, dst=target_ip) / UDP(dport=53) / Raw(load="B" * 100)
            packets.append(packet)
        
        # Repeated payload pattern
        suspicious_payload = "cmd.exe /c whoami"
        for _ in range(30):
            packet = IP(src=attacker_ip, dst=target_ip) / TCP(dport=80) / Raw(load=suspicious_payload)
            packets.append(packet)
        
        wrpcap(filename, packets)
        print(f"Generated suspicious traffic PCAP: {filename} ({len(packets)} packets)")
    
    def _create_http_packet(self, src_ip: str, dst_ip: str):
        """Create an HTTP packet."""
        return IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(1024, 65535), dport=80)
    
    def _create_https_packet(self, src_ip: str, dst_ip: str):
        """Create an HTTPS packet."""
        return IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(1024, 65535), dport=443)
    
    def _create_dns_packet(self, src_ip: str, dst_ip: str):
        """Create a DNS packet."""
        return IP(src=src_ip, dst=dst_ip) / UDP(sport=random.randint(1024, 65535), dport=53)
    
    def _create_ssh_packet(self, src_ip: str, dst_ip: str):
        """Create an SSH packet."""
        return IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(1024, 65535), dport=22)
    
    def _create_ftp_packet(self, src_ip: str, dst_ip: str):
        """Create an FTP packet."""
        return IP(src=src_ip, dst=dst_ip) / TCP(sport=random.randint(1024, 65535), dport=21)
    
    def _generate_syn_flood(self, attacker_ip: str, target_ip: str) -> List:
        """Generate SYN flood attack packets."""
        packets = []
        for _ in range(2000):
            src_port = random.randint(1024, 65535)
            packet = IP(src=attacker_ip, dst=target_ip) / TCP(sport=src_port, dport=80, flags="S")
            packets.append(packet)
        return packets
    
    def _generate_udp_flood(self, attacker_ip: str, target_ip: str) -> List:
        """Generate UDP flood attack packets."""
        packets = []
        for _ in range(1500):
            src_port = random.randint(1024, 65535)
            dst_port = random.randint(1, 1024)
            packet = IP(src=attacker_ip, dst=target_ip) / UDP(sport=src_port, dport=dst_port)
            packets.append(packet)
        return packets
    
    def _generate_icmp_flood(self, attacker_ip: str, target_ip: str) -> List:
        """Generate ICMP flood attack packets."""
        packets = []
        for _ in range(1000):
            packet = IP(src=attacker_ip, dst=target_ip) / ICMP()
            packets.append(packet)
        return packets


def generate_all_samples():
    """Generate all sample PCAP files."""
    generator = PCAPGenerator()
    
    # Create samples directory
    import os
    os.makedirs("samples", exist_ok=True)
    
    # Generate different types of traffic
    generator.generate_normal_traffic("samples/normal_traffic.pcap", 1000)
    generator.generate_port_scan_traffic("samples/port_scan_light.pcap", "low")
    generator.generate_port_scan_traffic("samples/port_scan_heavy.pcap", "high")
    generator.generate_dos_traffic("samples/syn_flood.pcap", "syn_flood")
    generator.generate_dos_traffic("samples/udp_flood.pcap", "udp_flood")
    generator.generate_dos_traffic("samples/icmp_flood.pcap", "icmp_flood")
    generator.generate_suspicious_traffic("samples/suspicious_patterns.pcap")


if __name__ == "__main__":
    generate_all_samples()