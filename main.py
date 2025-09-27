"""
Main Intrusion Detection System Application
Comprehensive network security monitoring system.
"""

import argparse
import sys
import time
import os
from typing import List, Optional
from scapy.all import rdpcap, sniff
from ids.core.config import IDSConfig
from ids.core.logging_system import IDSLogger
from ids.core.alert_system import AlertManager
from ids.detectors.port_scan_detector import PortScanDetector
from ids.detectors.dos_detector import DoSDetector
from ids.detectors.suspicious_traffic_detector import SuspiciousTrafficDetector
from ids.utils.pcap_generator import generate_all_samples


class IntrusionDetectionSystem:
    """Main IDS application class."""
    
    def __init__(self, config_file: str = "config.ini"):
        """
        Initialize the IDS system.
        
        Args:
            config_file: Path to configuration file
        """
        try:
            self.config = IDSConfig(config_file)
            self.logger = IDSLogger(self.config)
            self.alert_manager = AlertManager(self.config)
            
            # Initialize detection engines
            self.port_scan_detector = PortScanDetector(self.config, self.alert_manager)
            self.dos_detector = DoSDetector(self.config, self.alert_manager)
            self.suspicious_detector = SuspiciousTrafficDetector(self.config, self.alert_manager)
            
            self.logger.log_system_event("STARTUP", "IDS system initialized successfully")
            
        except Exception as e:
            print(f"Error initializing IDS: {e}")
            sys.exit(1)
    
    def analyze_pcap_file(self, pcap_file: str) -> None:
        """
        Analyze a PCAP file for security threats.
        
        Args:
            pcap_file: Path to PCAP file
        """
        if not os.path.exists(pcap_file):
            print(f"Error: PCAP file '{pcap_file}' not found")
            return
        
        print(f"Analyzing PCAP file: {pcap_file}")
        self.logger.log_system_event("ANALYSIS_START", f"Starting analysis of {pcap_file}")
        
        try:
            # Read packets from PCAP file
            packets = rdpcap(pcap_file)
            total_packets = len(packets)
            
            print(f"Loaded {total_packets} packets from {pcap_file}")
            
            # Analyze packets
            start_time = time.time()
            analyzed_packets = 0
            
            for i, packet in enumerate(packets):
                try:
                    # Run packet through all detectors
                    self.port_scan_detector.analyze_packet(packet)
                    self.dos_detector.analyze_packet(packet)
                    self.suspicious_detector.analyze_packet(packet)
                    
                    analyzed_packets += 1
                    
                    # Progress indicator
                    if (i + 1) % 100 == 0:
                        progress = ((i + 1) / total_packets) * 100
                        print(f"Progress: {progress:.1f}% ({i + 1}/{total_packets})")
                
                except Exception as e:
                    self.logger.log_error(e, f"Error analyzing packet {i}")
            
            analysis_time = time.time() - start_time
            
            # Log analysis results
            self.logger.log_packet_analysis(analyzed_packets, analysis_time)
            
            # Display results
            self._display_analysis_results(pcap_file, analyzed_packets, analysis_time)
            
        except Exception as e:
            self.logger.log_error(e, f"Error reading PCAP file {pcap_file}")
            print(f"Error reading PCAP file: {e}")
    
    def start_live_monitoring(self, interface: str = None) -> None:
        """
        Start live network monitoring.
        
        Args:
            interface: Network interface to monitor (None for default)
        """
        print("Starting live network monitoring...")
        print("Press Ctrl+C to stop monitoring")
        
        self.logger.log_system_event("LIVE_MONITORING", f"Starting live monitoring on interface {interface}")
        
        try:
            sniff(iface=interface, prn=self._process_live_packet, store=0)
        except KeyboardInterrupt:
            print("\nStopping live monitoring...")
            self.logger.log_system_event("LIVE_MONITORING", "Live monitoring stopped by user")
        except Exception as e:
            self.logger.log_error(e, "Error during live monitoring")
            print(f"Error during live monitoring: {e}")
    
    def _process_live_packet(self, packet) -> None:
        """Process a packet from live capture."""
        try:
            self.port_scan_detector.analyze_packet(packet)
            self.dos_detector.analyze_packet(packet)
            self.suspicious_detector.analyze_packet(packet)
        except Exception as e:
            self.logger.log_error(e, "Error processing live packet")
    
    def _display_analysis_results(self, pcap_file: str, packet_count: int, analysis_time: float) -> None:
        """Display analysis results summary."""
        print(f"\n{'='*60}")
        print(f"ANALYSIS RESULTS - {pcap_file}")
        print(f"{'='*60}")
        print(f"Packets Analyzed: {packet_count}")
        print(f"Analysis Time: {analysis_time:.2f} seconds")
        print(f"Rate: {packet_count/analysis_time:.2f} packets/second")
        
        # Get alert summary
        alert_summary = self.alert_manager.get_alert_summary()
        print(f"\nAlert Summary:")
        print(f"Total Alerts: {alert_summary['total_alerts']}")
        
        if alert_summary['by_severity']:
            print("By Severity:")
            for severity, count in alert_summary['by_severity'].items():
                print(f"  {severity}: {count}")
        
        if alert_summary['by_type']:
            print("By Type:")
            for alert_type, count in alert_summary['by_type'].items():
                print(f"  {alert_type}: {count}")
        
        # Get detector statistics
        port_scan_stats = self.port_scan_detector.get_scan_statistics()
        dos_stats = self.dos_detector.get_dos_statistics()
        traffic_stats = self.suspicious_detector.get_traffic_statistics()
        
        print(f"\nDetector Statistics:")
        print(f"Port Scan Detection:")
        print(f"  Monitored IPs: {port_scan_stats['monitored_ips']}")
        print(f"  Total Connections: {port_scan_stats['total_connections']}")
        
        print(f"DoS Detection:")
        print(f"  Monitored IPs: {dos_stats['monitored_ips']}")
        print(f"  Total Packets: {dos_stats['total_packets']}")
        
        print(f"Suspicious Traffic Detection:")
        print(f"  Monitored IPs: {traffic_stats['monitored_ips']}")
        print(f"  Protocol Patterns: {traffic_stats['total_protocol_patterns']}")
        
        print(f"{'='*60}\n")
    
    def generate_sample_files(self) -> None:
        """Generate sample PCAP files for testing."""
        print("Generating sample PCAP files...")
        try:
            generate_all_samples()
            print("Sample PCAP files generated in 'samples/' directory")
        except Exception as e:
            self.logger.log_error(e, "Error generating sample files")
            print(f"Error generating sample files: {e}")
    
    def display_help(self) -> None:
        """Display help information."""
        help_text = """
Intrusion Detection System (IDS) - Network Security Monitor

FEATURES:
- Port scan detection with configurable thresholds
- DoS attack detection (SYN flood, UDP flood, ICMP flood)
- Suspicious traffic pattern analysis
- Real-time alert generation with severity levels
- Comprehensive logging system

USAGE EXAMPLES:
1. Analyze a PCAP file:
   python main.py --pcap samples/port_scan_heavy.pcap

2. Generate sample files for testing:
   python main.py --generate-samples

3. Start live monitoring (requires root privileges):
   sudo python main.py --live

4. Display system statistics:
   python main.py --stats

CONFIGURATION:
Edit config.ini to customize detection thresholds and parameters.

ALERT FILES:
- Alerts: alerts.log (JSON format)
- System logs: ids_logs.log

For more information, check the documentation in the ids/ directory.
"""
        print(help_text)


def main():
    """Main application entry point."""
    parser = argparse.ArgumentParser(description="Intrusion Detection System")
    parser.add_argument("--pcap", "-p", help="PCAP file to analyze")
    parser.add_argument("--live", "-l", action="store_true", help="Start live monitoring")
    parser.add_argument("--interface", "-i", help="Network interface for live monitoring")
    parser.add_argument("--generate-samples", "-g", action="store_true", help="Generate sample PCAP files")
    parser.add_argument("--config", "-c", default="config.ini", help="Configuration file path")
    parser.add_argument("--help-detailed", action="store_true", help="Show detailed help")
    
    args = parser.parse_args()
    
    # Initialize IDS
    try:
        ids = IntrusionDetectionSystem(args.config)
    except Exception as e:
        print(f"Failed to initialize IDS: {e}")
        return 1
    
    # Handle different modes
    if args.help_detailed:
        ids.display_help()
    elif args.generate_samples:
        ids.generate_sample_files()
    elif args.pcap:
        ids.analyze_pcap_file(args.pcap)
    elif args.live:
        ids.start_live_monitoring(args.interface)
    else:
        # Default behavior - show help and analyze sample if available
        print("Intrusion Detection System")
        print("Use --help for options or --help-detailed for detailed information")
        print("")
        
        # Check if sample files exist
        if os.path.exists("samples/normal_traffic.pcap"):
            print("Sample files found. Analyzing normal traffic sample...")
            ids.analyze_pcap_file("samples/normal_traffic.pcap")
        else:
            print("No sample files found. Run with --generate-samples to create test data.")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())