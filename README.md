# Shield Guardian  
## Advanced DDoS Detection and Mitigation System

Shield Guardian is an advanced **Python-based Distributed Denial-of-Service (DDoS) protection system** designed to detect, analyze, and mitigate malicious traffic in real time. The system combines traffic monitoring, rate limiting, attack detection, automated mitigation, and firewall integration into a unified security platform with a graphical dashboard.

This project demonstrates practical implementation of **network defense, anomaly detection, and automated response mechanisms**, commonly used in modern blue-team and SOC environments.

---

## Project Overview

DDoS attacks remain one of the most common and disruptive threats to networked systems. Shield Guardian is designed to simulate and defend against such attacks by continuously analyzing incoming traffic patterns, identifying abnormal behavior, and enforcing mitigation actions automatically or manually.

The system operates as an active monitoring service that:
- Observes live network traffic
- Detects volumetric and protocol-based anomalies
- Applies rate limiting and blocking policies
- Integrates with system firewalls
- Provides real-time analytics and alerts through a GUI

---

## Objectives

- To design a real-time DDoS detection and mitigation framework
- To implement traffic analysis and anomaly-based detection
- To enforce configurable rate-limiting policies
- To provide automated and manual mitigation mechanisms
- To visualize security events and traffic analytics
- To demonstrate defensive cybersecurity concepts in practice

---

## System Architecture

Shield Guardian is composed of multiple tightly integrated modules:

- Traffic Monitoring Engine
- Rate Limiting and Connection Control
- DDoS Detection Engine
- Mitigation and Firewall Manager
- Custom Rule Management
- Logging and Alerting System
- Graphical User Interface (GUI)

Each module operates independently but shares state and intelligence through controlled interfaces.

---

## Core Features

### Real-Time Traffic Monitoring
- Live monitoring of incoming TCP, UDP, ICMP, and HTTP traffic
- Packet rate, byte rate, and connection rate tracking
- Source IP tracking and traffic history maintenance
- Response time measurement and analytics

---

### Rate Limiting and Access Control
- Requests-per-minute and requests-per-hour enforcement
- Concurrent connection limits per IP
- Bandwidth and packet-rate thresholds
- Whitelist and blacklist support
- Automatic blocking on repeated violations

---

### DDoS Attack Detection
The detection engine identifies multiple attack patterns using statistical thresholds and behavioral analysis, including:
- SYN Flood attacks
- UDP Flood attacks
- HTTP Flood attacks
- ICMP Flood attacks
- Packet-rate and connection-rate spikes

Each detected event is classified with a confidence score and severity level.

---

### Automated Mitigation
- Temporary and permanent IP blocking
- Automatic mitigation based on detection confidence
- Integration with system firewalls:
  - Windows Firewall
  - Linux iptables
- Block duration management and auto-unblocking
- Manual override and intervention support

---

### Custom Protection Rules
- User-defined security rules
- Conditional triggers based on traffic behavior
- Enable/disable rules dynamically
- Persistent rule storage using JSON

---

### Logging and Alerting
- Centralized logging with timestamps
- Attack event history
- Block and unblock alerts
- Severity-based alert classification
- Exportable logs for analysis and reporting

---

### Graphical User Interface
- Dark-themed security dashboard
- Real-time metrics and threat indicators
- Traffic timeline visualization
- Tabs for:
  - Dashboard
  - Top Threat Sources
  - Analytics
  - Blocked IPs
  - Whitelist Management
  - Custom Rules
  - Attack Events
  - Alerts
  - Settings
  - System Logs

The GUI provides centralized visibility and operational control over the protection system.

---

## Technology Stack

- Programming Language: Python 3  
- GUI Framework: CustomTkinter (Tkinter-based)  
- Networking: socket, threading  
- Firewall Integration: Windows Firewall, iptables  
- Data Handling: JSON, collections  
- Visualization: matplotlib  
- Logging and Monitoring: Custom logging engine  
