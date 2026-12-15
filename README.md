
# CodeAlpha Network Sniffer

Basic network packet sniffer built with Python and Scapy.

## Features
- Captures IPv4 packets (TCP, UDP, ICMP)
- Shows source/destination IP, ports, protocol, TCP flags
- Displays HTTP payload (plain text traffic)
- Saves log to sniffer_log.txt and packets to capture.pcap

## Requirements
- Python 3
- scapy (pip install scapy)
- Npcap (Windows)

## Run
Open Command Prompt as Administrator:
python sniffer.py

## Learning
HTTP traffic is readable in plain text, HTTPS is encrypted.
DNS (port 53) shows which domains a device is looking up.
