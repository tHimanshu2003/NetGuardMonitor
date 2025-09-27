# Intrusion Detection System (IDS) Project

## Overview
A comprehensive Python-based Intrusion Detection System that analyzes network packets and detects security anomalies including port scans, DoS attacks, and suspicious traffic patterns.

## Purpose
This IDS system provides real-time network security monitoring with:
- Packet capture simulation using preloaded PCAP files
- Multiple detection engines for different attack types
- Real-time alert generation with severity levels
- Comprehensive logging and reporting

## Current State
The system includes:
- Modular architecture with separate detection engines
- Configuration management system
- Port scan detection module
- DoS attack detection module  
- Suspicious traffic pattern analysis
- Alert generation system with severity levels
- Sample PCAP file generation utilities
- CLI interface for analysis and monitoring

## Recent Changes
- 2025-09-27: Initial project setup with complete IDS implementation
- Implemented core modules: config, logging, alert system
- Created detection engines for port scans, DoS attacks, and suspicious traffic
- Added PCAP file generation utilities for testing
- Created main application with CLI interface

## Architecture
```
ids/
├── core/
│   ├── config.py           # Configuration management
│   ├── logging_system.py   # Structured logging
│   └── alert_system.py     # Alert generation
├── detectors/
│   ├── port_scan_detector.py      # Port scan detection
│   ├── dos_detector.py             # DoS attack detection
│   └── suspicious_traffic_detector.py # Traffic anomaly detection
└── utils/
    └── pcap_generator.py    # Sample PCAP generation

main.py                      # Main application entry point
config.ini                   # System configuration
```

## Key Features
1. **Port Scan Detection**: Identifies scanning activities with configurable thresholds
2. **DoS Attack Detection**: Detects various DoS patterns (SYN flood, UDP flood, ICMP flood)
3. **Suspicious Traffic Analysis**: Identifies unusual protocols, packet sizes, and timing patterns
4. **Alert Management**: Multi-level severity system with console and file logging
5. **PCAP Analysis**: Processes both live traffic and stored PCAP files
6. **Sample Generation**: Creates test scenarios for validation

## Dependencies
- Python 3.11
- scapy (packet analysis)
- pandas (data manipulation)
- Standard library modules (configparser, logging, collections, etc.)

## Usage
- `python main.py --pcap <file>`: Analyze PCAP file
- `python main.py --generate-samples`: Create test PCAP files  
- `python main.py --live`: Start live monitoring
- `python main.py --help-detailed`: Show detailed help

## Configuration
The system uses config.ini for customizable detection parameters including thresholds, time windows, and alert settings.