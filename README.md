Intelligent Intrusion Detection System (IDS)

Overview
The Intelligent Intrusion Detection System (IDS) is a network security project developed as part of a university course.
The system monitors network traffic and detects suspicious or malicious activity using a layered detection approach that combines:
 - Offline threat intelligence (IP blocklists)
 - Online threat intelligence (AbuseIPDB)
 - Live network packet sniffing
A web-based dashboard is provided to visualize detection results and system activity.

Key Features
 - Offline PCAP file analysis
 - Live network traffic sniffing
 - Local IP blocklist detection (CIDR-aware)
 - Online IP reputation checks using AbuseIPDB
 - Centralized dashboard for alerts and events
 - Clear database functionality for testing and demos

Technologies Used
 - Operating System: Ubuntu (VirtualBox)
 - Programming Language: Python
 - Packet Analysis: Scapy, PyShark (tshark)
 - Web Framework: Flask
 - Database: SQLite
 - Threat Intelligence: AbuseIPDB
 - Version Control: Git & GitHub

System Architecture
The IDS operates using a layered detection workflow:
 1. Network packets are captured (offline or live)
 2. Source and destination IPs are checked against a local blocklist
 3. If not flagged locally, IPs are checked using AbuseIPDB
 4. Detected events are stored and visualized in the dashboard
This approach reduces false positives and improves detection efficiency.

How to Run (High-Level)
 1. Set up the project environment on Ubuntu
 2. Install required Python dependencies
 3. Run the Flask dashboard application
 4. Use the dashboard to:
   - Run offline scans
   - Start live packet sniffing
   - View alerts and events
(Detailed setup and execution steps are explained in the project report.)

Project Team
 - Mohamed Yacoub (Leader)
 - Rami Ahmad Khatatbeh
 - Mahmoud Khaled Atiya
 - Yahya Amjad Hussein
 - Omar Berawi

Academic Note
This project was developed strictly for educational purposes to demonstrate concepts related to:
 - Network security
 - Intrusion Detection Systems (IDS)
 - Traffic analysis
 - Threat intelligence integration

License
This project is intended for academic use only.
