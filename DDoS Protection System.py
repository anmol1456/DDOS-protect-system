import sys
import time
import random
import threading
import socket
import platform
import subprocess
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional

# ===================== CONFIGURATION =====================
class Config:
    SYSTEM_NAME = "Shield Guardian"
    TAGLINE = "Advanced DDoS Protection System"
    AUTHOR = "Anmol Soni"

    MONITOR_INTERFACE = "0.0.0.0"
    MONITOR_PORT = 8080

    RATE_LIMITS = {
        'requests_per_minute': 10,
        'requests_per_hour': 1000,
        'concurrent_connections': 100,
        'bandwidth_mbps': 100,
        'packets_per_second': 1000,
        'connections_per_ip': 10
    }

    DETECTION_THRESHOLDS = {
        # lowered thresholds for testing / simulated traffic
        'anomaly_score': 0.85,
        'packet_rate_spike': 1.5,
        'connection_rate_spike': 1.5,
        'syn_flood_ratio': 0.35,
        'udp_flood_ratio': 0.4,
        'http_flood_threshold': 5,
        'icmp_flood_threshold': 5,
        'connection_timeout': 30
    }

    MITIGATION_CONFIG = {
        'auto_block': True,
        'block_duration': 3600,
        'use_firewall': True,
        'log_all_blocks': True,
        'alert_on_attack': True
    }

    WHITELIST_IPS = ['127.0.0.1', '::1', 'localhost']
    BLACKLIST_IPS = []

    COLORS = {
        'bg_primary': '#0a0e27',
        'bg_secondary': '#131935',
        'bg_card': '#1a1f3a',
        'accent_cyan': "#004855",
        'accent_green': "#014739",
        'accent_red': "#620d1d",
        'accent_orange': '#ff9933',
        'accent_yellow': '#ffcc00',
        'text_primary': "#ffffff",
        'text_secondary': "#ebebeb",
        'border': '#2d3548'
    }

# ===================== UTILITIES =====================

class Logger:
    def __init__(self, name="System"):
        self.name = name
        self.log_file = "shield_guardian.log"
        self.log_buffer = deque(maxlen=1000)
        self.lock = threading.Lock()

    def _log(self, level, msg):
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_msg = f"[{timestamp}] {level} [{self.name}]: {msg}"
        with self.lock:
            print(log_msg)
            self.log_buffer.append(log_msg)
            try:
                with open(self.log_file, 'a', encoding='utf-8') as f:
                    f.write(log_msg + "\n")
            except Exception:
                pass

    def info(self, msg): self._log("INFO", msg)
    def warning(self, msg): self._log("WARNING", msg)
    def error(self, msg): self._log("ERROR", msg)
    def critical(self, msg): self._log("CRITICAL", msg)

    def get_recent_logs(self, count=100):
        with self.lock:
            return list(self.log_buffer)[-count:]

global_logger = Logger("ShieldGuardian")

def format_bytes(bytes_count):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.2f} TB"

# ===================== FIREWALL MANAGER =====================
class FirewallManager:
    def __init__(self):
        self.logger = global_logger
        self.platform = platform.system()
        self.blocked_ips = set()

        if self.platform == "Windows":
            self.logger.info("Windows Firewall detected")
        elif self.platform == "Linux":
            self.logger.info("iptables detected")

    def block_ip(self, ip: str) -> bool:
        if ip in self.blocked_ips:
            return True
        try:
            if self.platform == "Windows":
                rule_name = f"ShieldGuardian_Block_{ip.replace('.', '_')}"
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}'
                result = subprocess.run(cmd, shell=True, capture_output=True, timeout=5)
                if result.returncode == 0:
                    self.blocked_ips.add(ip)
                    self.logger.info(f"✓ Blocked {ip} via Windows Firewall")
                    return True
                else:
                    self.blocked_ips.add(ip)
                    self.logger.warning(f"✓ Tracked block for {ip} (Firewall: Admin required)")
                    return True
            elif self.platform == "Linux":
                cmd = f"iptables -A INPUT -s {ip} -j DROP"
                result = subprocess.run(cmd, shell=True, capture_output=True, timeout=5)
                if result.returncode == 0:
                    self.blocked_ips.add(ip)
                    self.logger.info(f"✓ Blocked {ip} via iptables")
                    return True
            self.blocked_ips.add(ip)
            return True
        except Exception as e:
            self.logger.error(f"Failed to block {ip}: {e}")
            self.blocked_ips.add(ip)
            return True

    def unblock_ip(self, ip: str) -> bool:
        if ip not in self.blocked_ips:
            return True
        try:
            if self.platform == "Windows":
                rule_name = f"ShieldGuardian_Block_{ip.replace('.', '_')}"
                cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
                subprocess.run(cmd, shell=True, capture_output=True, timeout=5)
            elif self.platform == "Linux":
                cmd = f"iptables -D INPUT -s {ip} -j DROP"
                subprocess.run(cmd, shell=True, capture_output=True, timeout=5)
            self.blocked_ips.discard(ip)
            self.logger.info(f"✓ Unblocked {ip}")
            return True
        except Exception as e:
            self.logger.error(f"Failed to unblock {ip}: {e}")
            self.blocked_ips.discard(ip)
            return True

# ===================== RATE LIMITER =====================
class RateLimiter:
    def __init__(self, mitigation=None):
        self.logger = global_logger
        self.ip_requests = defaultdict(deque)
        self.ip_bandwidth = defaultdict(int)
        self.ip_connections = defaultdict(int)
        self.ip_blocked_count = defaultdict(int)
        self.lock = threading.Lock()
        self.config = Config.RATE_LIMITS
        self.total_requests = 0
        self.blocked_requests = 0
        self.mitigation = mitigation
        self.logger.info("✓ Rate Limiter initialized")

    def check_rate_limit(self, ip: str, bytes_size: int = 0) -> Tuple[bool, str]:
        with self.lock:
            self.total_requests += 1
            current_time = time.time()

            if ip in Config.WHITELIST_IPS or ip.startswith('127.') or ip == 'localhost':
                return True, "Whitelisted"

            if ip in Config.BLACKLIST_IPS:
                self.blocked_requests += 1
                self.ip_blocked_count[ip] += 1
                if self.mitigation and Config.MITIGATION_CONFIG['auto_block']:
                    try:
                        self.mitigation.block_ip(ip, "Blacklisted")
                    except Exception as e:
                        self.logger.error(f"Error invoking mitigation for blacklisted IP {ip}: {e}")
                return False, "Blacklisted"

            if ip not in self.ip_requests:
                self.ip_requests[ip] = deque()

            cutoff = current_time - 3600
            while self.ip_requests[ip] and self.ip_requests[ip][0] < cutoff:
                self.ip_requests[ip].popleft()

            cutoff_minute = current_time - 60
            rpm = sum(1 for t in self.ip_requests[ip] if t > cutoff_minute)
            if rpm >= self.config['requests_per_minute']:
                self.blocked_requests += 1
                self.ip_blocked_count[ip] += 1
                if self.mitigation and Config.MITIGATION_CONFIG['auto_block']:
                    try:
                        self.mitigation.block_ip(ip, f"RPM exceeded: {rpm}/{self.config['requests_per_minute']}", duration=Config.MITIGATION_CONFIG['block_duration'])
                    except Exception as e:
                        self.logger.error(f"Error auto-blocking {ip}: {e}")
                return False, f"RPM exceeded: {rpm}/{self.config['requests_per_minute']}"

            rph = len(self.ip_requests[ip])
            if rph >= self.config['requests_per_hour']:
                self.blocked_requests += 1
                self.ip_blocked_count[ip] += 1
                if self.mitigation and Config.MITIGATION_CONFIG['auto_block']:
                    try:
                        self.mitigation.block_ip(ip, "RPH exceeded", duration=Config.MITIGATION_CONFIG['block_duration'])
                    except Exception as e:
                        self.logger.error(f"Error auto-blocking {ip}: {e}")
                return False, f"RPH exceeded"

            if self.ip_connections.get(ip, 0) >= self.config['connections_per_ip']:
                self.blocked_requests += 1
                self.ip_blocked_count[ip] += 1
                if self.mitigation and Config.MITIGATION_CONFIG['auto_block']:
                    try:
                        self.mitigation.block_ip(ip, "Too many connections", duration=Config.MITIGATION_CONFIG['block_duration'])
                    except Exception as e:
                        self.logger.error(f"Error auto-blocking {ip}: {e}")
                return False, f"Too many connections"

            self.ip_requests[ip].append(current_time)
            self.ip_bandwidth[ip] += bytes_size

            return True, "Allowed"

    def add_connection(self, ip: str):
        with self.lock:
            self.ip_connections[ip] += 1

    def remove_connection(self, ip: str):
        with self.lock:
            if ip in self.ip_connections:
                self.ip_connections[ip] = max(0, self.ip_connections[ip] - 1)

    def get_stats(self):
        with self.lock:
            return {
                'total_requests': self.total_requests,
                'blocked_requests': self.blocked_requests,
                'unique_ips': len(self.ip_requests)
            }

    def get_top_threat_sources(self, limit=10, include_permanent=False):
        with self.lock:
            sorted_threats = sorted(
                self.ip_blocked_count.items(),
                key=lambda x: x[1],
                reverse=True
            )
            return sorted_threats[:limit]

# ===================== DDOS DETECTOR =====================
class DDoSDetector:
    def __init__(self):
        self.logger = global_logger
        self.config = Config.DETECTION_THRESHOLDS
        self.baseline = {
            'packet_rate': 100,
            'connection_rate': 50,
            'byte_rate': 100000
        }
        self.total_scans = 0
        self.attacks_detected = 0
        self.active_threats = []
        self.threat_level = "LOW"
        self.attack_events = deque(maxlen=500)
        self.logger.info("✓ DDoS Detector initialized")

    def detect_attack(self, traffic_data: Dict) -> Tuple[bool, float, str]:
        self.total_scans += 1

        syn_ratio = traffic_data.get('syn_ratio', 0)
        if syn_ratio > self.config['syn_flood_ratio']:
            self.attacks_detected += 1
            self._add_threat("SYN Flood", 0.9, traffic_data)
            return True, 0.9, "SYN Flood"

        udp_ratio = traffic_data.get('udp_ratio', 0)
        if udp_ratio > self.config['udp_flood_ratio']:
            self.attacks_detected += 1
            self._add_threat("UDP Flood", 0.85, traffic_data)
            return True, 0.85, "UDP Flood"

        http_rate = traffic_data.get('http_rate', 0)
        if http_rate > self.config['http_flood_threshold']:
            self.attacks_detected += 1
            self._add_threat("HTTP Flood", 0.8, traffic_data)
            return True, 0.8, "HTTP Flood"

        packet_rate = traffic_data.get('packet_rate', 0)
        if packet_rate > self.baseline['packet_rate'] * self.config['packet_rate_spike']:
            self.attacks_detected += 1
            self._add_threat("Packet Flood", 0.75, traffic_data)
            return True, 0.75, "Packet Flood"

        connection_rate = traffic_data.get('connection_rate', 0)
        if connection_rate > self.baseline['connection_rate'] * self.config['connection_rate_spike']:
            self.attacks_detected += 1
            self._add_threat("Connection Flood", 0.7, traffic_data)
            return True, 0.7, "Connection Flood"

        icmp_rate = traffic_data.get('icmp_rate', 0)
        if icmp_rate > self.config['icmp_flood_threshold']:
            self.attacks_detected += 1
            self._add_threat("ICMP Flood", 0.8, traffic_data)
            return True, 0.8, "ICMP Flood"

        self._cleanup_old_threats()
        return False, 0.0, "Normal"

    def _add_threat(self, threat_type: str, confidence: float, traffic_data: Dict):
        threat_info = {
            'type': threat_type,
            'confidence': confidence,
            'time': time.time(),
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'packet_rate': traffic_data.get('packet_rate', 0),
            'source_ips': traffic_data.get('unique_src_ips', 0),
            'severity': self._get_severity(confidence)
        }
        self.active_threats.append(threat_info)
        self.attack_events.append(threat_info)
        self._update_threat_level()
        self.logger.critical(f"🚨 ATTACK DETECTED: {threat_type} (Confidence: {confidence*100:.1f}%)")

    def _get_severity(self, confidence):
        if confidence >= 0.9:
            return "CRITICAL"
        elif confidence >= 0.8:
            return "HIGH"
        elif confidence >= 0.7:
            return "MEDIUM"
        else:
            return "LOW"

    def _cleanup_old_threats(self):
        cutoff = time.time() - 600
        self.active_threats = [t for t in self.active_threats if t['time'] > cutoff]
        self._update_threat_level()

    def _update_threat_level(self):
        if len(self.active_threats) >= 5:
            self.threat_level = "CRITICAL"
        elif len(self.active_threats) >= 3:
            self.threat_level = "HIGH"
        elif len(self.active_threats) >= 1:
            self.threat_level = "MEDIUM"
        else:
            self.threat_level = "LOW"

    def get_statistics(self):
        accuracy = ((self.total_scans - self.attacks_detected) / self.total_scans * 100) if self.total_scans > 0 else 100
        return {
            'total_scans': self.total_scans,
            'attacks_detected': self.attacks_detected,
            'active_threats': len(self.active_threats),
            'threat_level': self.threat_level,
            'accuracy': accuracy
        }

    def get_attack_events(self, limit=100):
        return list(self.attack_events)[-limit:]

# ===================== TRAFFIC MONITOR =====================
class RealTrafficMonitor:
    def __init__(self, rate_limiter: RateLimiter, mitigation):
        self.logger = global_logger
        self.rate_limiter = rate_limiter
        self.mitigation = mitigation

        self.packet_count = 0
        self.byte_count = 0
        self.connection_count = 0
        self.syn_count = 0
        self.udp_count = 0
        self.tcp_count = 0
        self.icmp_count = 0
        self.http_count = 0

        self.src_ips = defaultdict(int)
        self.active_connections = {}
        self.response_times = deque(maxlen=100)
        self.traffic_history = deque(maxlen=30)

        self.hourly_stats = deque(maxlen=24)
        self.protocol_stats = defaultdict(int)

        self.monitoring = False
        self.lock = threading.Lock()
        self.window_start = time.time()
        self.server_socket = None

        self.logger.info("✓ Traffic Monitor initialized")

    def start_monitoring(self):
        self.monitoring = True
        threading.Thread(target=self._run_http_server, daemon=True).start()
        threading.Thread(target=self._simulate_traffic, daemon=True).start()
        threading.Thread(target=self._record_history, daemon=True).start()
        threading.Thread(target=self._record_analytics, daemon=True).start()
        self.logger.info("✓ Traffic monitoring started - HTTP Server on port " + str(Config.MONITOR_PORT))

    def stop_monitoring(self):
        self.monitoring = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        self.logger.info("✓ Traffic monitoring stopped")

    def _run_http_server(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((Config.MONITOR_INTERFACE, Config.MONITOR_PORT))
            self.server_socket.listen(100)
            self.server_socket.settimeout(1.0)

            self.logger.info(f"✓ HTTP Server listening on {Config.MONITOR_INTERFACE}:{Config.MONITOR_PORT}")

            while self.monitoring:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    threading.Thread(target=self._handle_client, args=(client_socket, client_address), daemon=True).start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.monitoring:
                        self.logger.error(f"Accept error: {e}")
        except Exception as e:
            self.logger.error(f"Server error: {e}")

    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        start_time = time.time()
        ip = client_address[0]

        try:
            self.rate_limiter.add_connection(ip)

            with self.lock:
                self.connection_count += 1
                self.src_ips[ip] += 1
                self.tcp_count += 1
                self.protocol_stats['TCP'] += 1

            data = client_socket.recv(4096)

            with self.lock:
                self.packet_count += 1
                self.byte_count += len(data)

            if data and (data.startswith(b'GET') or data.startswith(b'POST')):
                with self.lock:
                    self.http_count += 1
                    self.protocol_stats['HTTP'] += 1

            allowed, reason = self.rate_limiter.check_rate_limit(ip, len(data))

            if not allowed and self.mitigation and Config.MITIGATION_CONFIG['auto_block']:
                if ip not in Config.WHITELIST_IPS and not ip.startswith('127.'):
                    try:
                        self.mitigation.block_ip(ip, reason, duration=Config.MITIGATION_CONFIG['block_duration'])
                    except Exception as e:
                        self.logger.error(f"Error ensuring block for {ip}: {e}")

            if allowed:
                response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n" \
                           b"<html><body><h1>Shield Guardian Active</h1><p>Protected by Shield Guardian DDoS Protection</p><p>Your IP: " + ip.encode() + b"</p></body></html>"
                client_socket.sendall(response)
                self.logger.info(f"✓ Allowed request from {ip}")
            else:
                response = b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n" \
                           b"<html><body><h1>Rate Limit Exceeded</h1><p>Too many requests. Please try again later.</p><p>Reason: " + reason.encode() + b"</p></body></html>"
                try:
                    client_socket.sendall(response)
                except Exception:
                    pass
                self.logger.warning(f"⚠ Blocked request from {ip}: {reason}")

            response_time = time.time() - start_time
            with self.lock:
                self.response_times.append(response_time)

            with self.lock:
                if self.src_ips[ip] > 50 and self.mitigation:
                    self.mitigation.block_ip(ip, "Excessive requests (proactive)", duration=Config.MITIGATION_CONFIG['block_duration'])

        except Exception as e:
            self.logger.error(f"Client handling error: {e}")

        finally:
            client_socket.close()
            self.rate_limiter.remove_connection(ip)

    def _simulate_traffic(self):
        while self.monitoring:
            if random.random() < 0.05:
                packets = random.randint(400, 1200)
                burst = True
            else:
                packets = random.randint(30, 120)
                burst = False

            with self.lock:
                self.packet_count += packets
                self.byte_count += packets * random.randint(400, 1000)

                for _ in range(packets):
                    if burst and random.random() < 0.4:
                        src_ip = f"10.0.0.{random.randint(2, 50)}"
                    else:
                        src_ip = f"10.0.1.{random.randint(2, 200)}"
                    self.src_ips[src_ip] += 1

                    proto = random.choices(['TCP', 'UDP', 'ICMP'], weights=[70, 25, 5])[0]
                    if proto == 'TCP':
                        self.tcp_count += 1
                        self.protocol_stats['TCP'] += 1
                        if random.random() < (0.4 if burst else 0.05):
                            self.syn_count += 1
                    elif proto == 'UDP':
                        self.udp_count += 1
                        self.protocol_stats['UDP'] += 1
                    else:
                        self.icmp_count += 1
                        self.protocol_stats['ICMP'] += 1

            time.sleep(1)

    def _record_history(self):
        while self.monitoring:
            stats = self.get_current_stats()
            with self.lock:
                self.traffic_history.append({
                    'time': time.time(),
                    'packet_rate': stats['packet_rate']
                })
            time.sleep(2)

    def _record_analytics(self):
        while self.monitoring:
            stats = self.get_current_stats()
            with self.lock:
                self.hourly_stats.append({
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'total_packets': self.packet_count,
                    'total_bytes': self.byte_count,
                    'unique_ips': len(self.src_ips),
                    'avg_response': stats['avg_response_time']
                })
            time.sleep(3600)

    def get_current_stats(self) -> Dict:
        with self.lock:
            elapsed = max(time.time() - self.window_start, 1)

            packet_rate = self.packet_count / elapsed
            byte_rate = self.byte_count / elapsed
            connection_rate = self.connection_count / elapsed

            total = self.tcp_count + self.udp_count + self.icmp_count
            syn_ratio = self.syn_count / max(self.tcp_count, 1)
            udp_ratio = self.udp_count / max(total, 1)
            tcp_ratio = self.tcp_count / max(total, 1)

            http_rate = self.http_count / elapsed
            icmp_rate = self.icmp_count / elapsed

            avg_response = sum(self.response_times) / len(self.response_times) if self.response_times else 0.01

            return {
                'packet_rate': packet_rate,
                'byte_rate': byte_rate,
                'connection_rate': connection_rate,
                'syn_ratio': syn_ratio,
                'udp_ratio': udp_ratio,
                'tcp_ratio': tcp_ratio,
                'http_rate': http_rate,
                'icmp_rate': icmp_rate,
                'unique_src_ips': len(self.src_ips),
                'total_packets': self.packet_count,
                'total_bytes': self.byte_count,
                'avg_response_time': avg_response,
                'traffic_history': list(self.traffic_history)
            }

    def get_analytics_data(self):
        with self.lock:
            return {
                'hourly_stats': list(self.hourly_stats),
                'protocol_distribution': dict(self.protocol_stats),
                'top_ips': sorted(self.src_ips.items(), key=lambda x: x[1], reverse=True)[:10],
                'total_connections': self.connection_count,
                'average_response': sum(self.response_times) / len(self.response_times) if self.response_times else 0
            }

# ===================== MITIGATION =====================
class Mitigation:
    def __init__(self, firewall: FirewallManager):
        self.logger = global_logger
        self.firewall = firewall
        self.blocked_ips = {}
        self.perm_blocked_ips = set()
        self.alerts = deque(maxlen=500)
        self.lock = threading.Lock()
        self.logger.info("✓ Mitigation system initialized")

    def block_ip(self, ip: str, reason: str, duration: int = 3600):
        with self.lock:
            if ip in Config.WHITELIST_IPS or ip.startswith('127.'):
                self.logger.warning(f"⚠ Cannot block whitelisted IP: {ip}")
                return False

            already = ip in self.blocked_ips or ip in self.perm_blocked_ips

            if Config.MITIGATION_CONFIG['use_firewall']:
                try:
                    self.firewall.block_ip(ip)
                except Exception as e:
                    self.logger.error(f"Firewall block error for {ip}: {e}")

            self.blocked_ips[ip] = {
                'time': time.time(),
                'reason': reason,
                'duration': duration,
                'blocked_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }

            alert = {
                'time': time.time(),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'type': 'BLOCK',
                'severity': 'HIGH',
                'ip': ip,
                'reason': reason,
                'message': f"🛡 IP BLOCKED: {ip} - {reason}"
            }
            self.alerts.append(alert)

            if ip not in Config.BLACKLIST_IPS:
                Config.BLACKLIST_IPS.append(ip)

            self.logger.critical(f"🛡 BLOCKED IP: {ip} - Reason: {reason} (already: {already})")
            return True

    def unblock_ip(self, ip: str):
        with self.lock:
            if ip in self.blocked_ips:
                del self.blocked_ips[ip]

            if Config.MITIGATION_CONFIG['use_firewall']:
                try:
                    self.firewall.unblock_ip(ip)
                except Exception:
                    pass

            if ip in Config.BLACKLIST_IPS:
                try:
                    Config.BLACKLIST_IPS.remove(ip)
                except ValueError:
                    pass

            alert = {
                'time': time.time(),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'type': 'UNBLOCK',
                'severity': 'INFO',
                'ip': ip,
                'message': f"IP {ip} unblocked"
            }
            self.alerts.append(alert)

            self.logger.info(f"✓ Unblocked IP: {ip}")

    def get_blocked_ips_list(self):
        with self.lock:
            result = []
            current_time = time.time()

            for ip, info in list(self.blocked_ips.items()):
                elapsed = current_time - info['time']
                remaining = max(0, info['duration'] - elapsed)
                result.append({
                    'ip': ip,
                    'reason': info['reason'],
                    'blocked_at': info['blocked_at'],
                    'remaining_seconds': int(remaining),
                    'remaining_formatted': self._format_time(remaining),
                    'status': 'Active'
                })

            for ip in self.perm_blocked_ips:
                result.append({
                    'ip': ip,
                    'reason': 'Permanent Block',
                    'blocked_at': 'N/A',
                    'remaining_seconds': -1,
                    'remaining_formatted': 'Permanent',
                    'status': 'Permanent'
                })

            return result

    def _format_time(self, seconds):
        if seconds < 60:
            return f"{int(seconds)}s"
        elif seconds < 3600:
            return f"{int(seconds//60)}m {int(seconds%60)}s"
        else:
            return f"{int(seconds//3600)}h {int((seconds%3600)//60)}m"

    def get_blocked_count(self):
        with self.lock:
            return len(self.blocked_ips) + len(self.perm_blocked_ips)

    def get_alert_count(self):
        cutoff = time.time() - 600
        with self.lock:
            return len([a for a in self.alerts if a['time'] > cutoff])

    def get_alerts(self, limit=100):
        with self.lock:
            return list(self.alerts)[-limit:]

    def cleanup_expired(self):
        with self.lock:
            current_time = time.time()
            expired = []
            for ip, info in list(self.blocked_ips.items()):
                if current_time - info['time'] > info['duration']:
                    expired.append(ip)
            for ip in expired:
                self.logger.info(f"✓ Auto-unblocking expired IP: {ip}")
                self.unblock_ip(ip)

# ===================== CUSTOM RULES MANAGER =====================
class CustomRulesManager:
    def __init__(self):
        self.rules = []
        self.logger = global_logger
        self.rules_file = 'custom_rules.json'
        self.load_rules()
        self.logger.info("✓ Custom Rules Manager initialized")

    def load_rules(self):
        try:
            with open(self.rules_file, 'r') as f:
                self.rules = json.load(f)
            self.logger.info(f"✓ Loaded {len(self.rules)} custom rules")
        except FileNotFoundError:
            self.rules = []
            self.logger.info("✓ No existing rules file, starting fresh")
        except Exception as e:
            self.rules = []
            self.logger.error(f"Error loading rules: {e}")

    def save_rules(self):
        try:
            with open(self.rules_file, 'w') as f:
                json.dump(self.rules, f, indent=2)
            self.logger.info("✓ Saved custom rules")
            return True
        except Exception as e:
            self.logger.error(f"Failed to save rules: {e}")
            return False

    def add_rule(self, name, condition, action, enabled=True):
        rule = {
            'id': len(self.rules) + 1,
            'name': name,
            'condition': condition,
            'action': action,
            'enabled': enabled,
            'created': datetime.now().isoformat(),
            'triggered_count': 0
        }
        self.rules.append(rule)
        self.save_rules()
        self.logger.info(f"✓ Added custom rule: {name}")
        return rule

    def remove_rule(self, rule_id):
        self.rules = [r for r in self.rules if r['id'] != rule_id]
        self.save_rules()
        self.logger.info(f"✓ Removed rule ID: {rule_id}")

    def toggle_rule(self, rule_id):
        for rule in self.rules:
            if rule['id'] == rule_id:
                rule['enabled'] = not rule['enabled']
                self.save_rules()
                self.logger.info(f"✓ Toggled rule {rule_id}: {rule['enabled']}")
                return True
        return False

    def get_rules(self):
        return self.rules

# ===================== GUI =====================
try:
    import customtkinter as ctk
    import matplotlib
    matplotlib.use('TkAgg')
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
    GUI_AVAILABLE = True
except Exception:
    GUI_AVAILABLE = False
    print("GUI dependencies missing. GUI will be disabled.")

if GUI_AVAILABLE:
    class ShieldGuardianGUI:
        def __init__(self):
            self.firewall = FirewallManager()
            self.mitigation = Mitigation(self.firewall)
            self.rate_limiter = RateLimiter(mitigation=self.mitigation)
            self.detector = DDoSDetector()
            self.traffic_monitor = RealTrafficMonitor(self.rate_limiter, self.mitigation)
            self.custom_rules = CustomRulesManager()
            self.logger = global_logger

            self.monitoring_active = False
            self.update_running = False

            ctk.set_appearance_mode("dark")
            self.root = ctk.CTk()
            self.root.title(f"{Config.SYSTEM_NAME}")
            self.root.geometry("1500x950")
            self.root.configure(fg_color=Config.COLORS['bg_primary'])

            self._create_interface()
            self.logger.info("✓ Shield Guardian GUI initialized")

        def _create_interface(self):
            header = ctk.CTkFrame(self.root, height=100, fg_color=Config.COLORS['bg_secondary'], corner_radius=0)
            header.pack(fill="x")
            header.pack_propagate(False)
            title_frame = ctk.CTkFrame(header, fg_color="transparent")
            title_frame.pack(side="left", padx=30, pady=20)
            shield_label = ctk.CTkLabel(title_frame, text="🛡", font=ctk.CTkFont(size=40))
            shield_label.pack(side="left", padx=(0, 15))
            text_frame = ctk.CTkFrame(title_frame, fg_color="transparent")
            text_frame.pack(side="left")
            title = ctk.CTkLabel(text_frame, text=Config.SYSTEM_NAME, font=ctk.CTkFont(size=28, weight="bold"), text_color=Config.COLORS['text_primary'])
            title.pack(anchor="w")
            subtitle = ctk.CTkLabel(text_frame, text=f"{Config.TAGLINE} | Port {Config.MONITOR_PORT}", font=ctk.CTkFont(size=13), text_color=Config.COLORS['accent_cyan'])
            subtitle.pack(anchor="w")

            self.threat_badge = ctk.CTkFrame(header, fg_color=Config.COLORS['bg_card'], corner_radius=8, border_width=2, border_color=Config.COLORS['accent_green'])
            self.threat_badge.pack(side="right", padx=30, pady=25)
            threat_title = ctk.CTkLabel(self.threat_badge, text="Threat Level", font=ctk.CTkFont(size=11), text_color=Config.COLORS['text_secondary'])
            threat_title.pack(padx=20, pady=(10, 5))
            self.threat_label = ctk.CTkLabel(self.threat_badge, text="LOW", font=ctk.CTkFont(size=16, weight="bold"), text_color=Config.COLORS['accent_green'])
            self.threat_label.pack(padx=20, pady=(0, 10))

            content = ctk.CTkFrame(self.root, fg_color=Config.COLORS['bg_primary'])
            content.pack(fill="both", expand=True, padx=20, pady=(10, 20))
            self.tabview = ctk.CTkTabview(content, fg_color=Config.COLORS['bg_secondary'], segmented_button_fg_color=Config.COLORS['bg_card'], segmented_button_selected_color=Config.COLORS['accent_cyan'])
            self.tabview.pack(fill="both", expand=True)

            self.tab_dashboard = self.tabview.add("Dashboard")
            self.tab_top_threats = self.tabview.add("Top Threats")
            self.tab_analytics = self.tabview.add("Analytics")
            self.tab_blocked_ips = self.tabview.add("Blocked IPs")
            self.tab_whitelist = self.tabview.add("Whitelist")
            self.tab_custom_rules = self.tabview.add("Custom Rules")
            self.tab_attack_events = self.tabview.add("Attack Events")
            self.tab_protection_rules = self.tabview.add("Protection Rules")
            self.tab_alerts = self.tabview.add("Alerts")
            self.tab_settings = self.tabview.add("Settings")
            self.tab_logs = self.tabview.add("Logs")

            self._create_dashboard_tab()
            self._create_top_threats_tab()
            self._create_analytics_tab()
            self._create_blocked_ips_tab()
            self._create_whitelist_tab()
            self._create_custom_rules_tab()
            self._create_attack_events_tab()
            self._create_protection_rules_tab()
            self._create_alerts_tab()
            self._create_settings_tab()
            self._create_logs_tab()

        def _create_dashboard_tab(self):
            btn_frame = ctk.CTkFrame(self.tab_dashboard, fg_color="transparent")
            btn_frame.pack(fill="x", pady=(0, 15))

            self.start_btn = ctk.CTkButton(btn_frame, text="▶ Start Protection", command=self.start_protection, fg_color=Config.COLORS['accent_green'], hover_color="#00cc66", width=180, height=40, font=ctk.CTkFont(size=14, weight="bold"))
            self.start_btn.pack(side="left", padx=5)

            self.stop_btn = ctk.CTkButton(btn_frame, text="■ Stop Protection", command=self.stop_protection, fg_color=Config.COLORS['accent_red'], hover_color="#cc3344", width=180, height=40, font=ctk.CTkFont(size=14, weight="bold"), state="disabled")
            self.stop_btn.pack(side="left", padx=5)

            metrics1 = ctk.CTkFrame(self.tab_dashboard, fg_color="transparent")
            metrics1.pack(fill="x", pady=(0, 15))

            self.card_total_requests = self._create_metric_card(metrics1, "Total Requests", "0", "Last hour", "📊", Config.COLORS['accent_cyan'])
            self.card_total_requests.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_blocked_requests = self._create_metric_card(metrics1, "Blocked Requests", "0", "Threats mitigated", "🚫", Config.COLORS['accent_red'])
            self.card_blocked_requests.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_active_threats = self._create_metric_card(metrics1, "Active Threats", "0", "Last 10 minutes", "⚠️", Config.COLORS['accent_orange'])
            self.card_active_threats.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_blocked_ips = self._create_metric_card(metrics1, "Blocked IPs", "0", "In blocklist", "🔒", Config.COLORS['accent_red'])
            self.card_blocked_ips.pack(side="left", fill="both", expand=True)

            metrics2 = ctk.CTkFrame(self.tab_dashboard, fg_color="transparent")
            metrics2.pack(fill="x", pady=(0, 15))

            self.card_unique_ips = self._create_metric_card(metrics2, "Unique IPs", "0", "Last hour", "🌐", Config.COLORS['accent_cyan'])
            self.card_unique_ips.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_avg_response = self._create_metric_card(metrics2, "Avg Response", "0.000s", "Response time", "⚡", Config.COLORS['accent_green'])
            self.card_avg_response.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_rate_limit = self._create_metric_card(metrics2, "Rate Limit", "Moderate", "Current tier", "📽", Config.COLORS['accent_yellow'])
            self.card_rate_limit.pack(side="left", fill="both", expand=True, padx=(0, 15))

            self.card_alerts = self._create_metric_card(metrics2, "Alerts", "0", "Unacknowledged", "🔔", Config.COLORS['accent_orange'])
            self.card_alerts.pack(side="left", fill="both", expand=True)

            graph_frame = ctk.CTkFrame(self.tab_dashboard, fg_color=Config.COLORS['bg_card'], corner_radius=10)
            graph_frame.pack(fill="both", expand=True)
            graph_title = ctk.CTkLabel(graph_frame, text="📈 Traffic Timeline (Last 30 Minutes)", font=ctk.CTkFont(size=16, weight="bold"), text_color=Config.COLORS['text_primary'])
            graph_title.pack(pady=15)

            self.fig = Figure(figsize=(12, 4), facecolor=Config.COLORS['bg_card'])
            self.ax = self.fig.add_subplot(111)
            self.ax.set_facecolor(Config.COLORS['bg_secondary'])
            self.ax.set_xlabel('Time (seconds ago)', color=Config.COLORS['text_secondary'])
            self.ax.set_ylabel('Packets/sec', color=Config.COLORS['text_secondary'])
            self.ax.tick_params(colors=Config.COLORS['text_secondary'])
            for spine in self.ax.spines.values():
                spine.set_color(Config.COLORS['border'])
            self.ax.grid(True, alpha=0.2, color=Config.COLORS['border'])

            self.canvas = FigureCanvasTkAgg(self.fig, graph_frame)
            self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=20, pady=(0, 20))

        def _create_top_threats_tab(self):
            title_frame = ctk.CTkFrame(self.tab_top_threats, fg_color="transparent")
            title_frame.pack(fill="x", pady=15)
            title = ctk.CTkLabel(title_frame, text="Top Threat Sources", font=ctk.CTkFont(size=20, weight="bold"), text_color=Config.COLORS['text_primary'])
            title.pack(side="left")
            subtitle = ctk.CTkLabel(title_frame, text="IPs with the most blocked requests", font=ctk.CTkFont(size=13), text_color=Config.COLORS['accent_cyan'])
            subtitle.pack(side="left", padx=20)
            ctk.CTkButton(title_frame, text="🔄 Refresh", command=self._update_top_threats, width=120).pack(side="right", padx=10)
            self.threat_list_frame = ctk.CTkScrollableFrame(self.tab_top_threats, fg_color=Config.COLORS['bg_card'], corner_radius=10)
            self.threat_list_frame.pack(fill="both", expand=True, padx=10, pady=10)

        def _create_analytics_tab(self):
            title = ctk.CTkLabel(self.tab_analytics, text="📊 Traffic Analytics", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            ctk.CTkButton(self.tab_analytics, text="🔄 Refresh Analytics", command=self._update_analytics, width=150).pack(pady=10)
            self.analytics_text = ctk.CTkTextbox(self.tab_analytics, font=ctk.CTkFont(family="Consolas", size=11), fg_color=Config.COLORS['bg_card'])
            self.analytics_text.pack(fill="both", expand=True, padx=20, pady=10)

        def _create_blocked_ips_tab(self):
            title = ctk.CTkLabel(self.tab_blocked_ips, text="🔒 Blocked IP Addresses", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            controls = ctk.CTkFrame(self.tab_blocked_ips, fg_color="transparent")
            controls.pack(fill="x", padx=20, pady=10)
            ctk.CTkButton(controls, text="🔄 Refresh", command=self.refresh_blocked_ips, width=120, fg_color=Config.COLORS['accent_cyan']).pack(side="left", padx=5)
            ctk.CTkButton(controls, text="➕ Block IP", command=self.manual_block_ip, width=120, fg_color=Config.COLORS['accent_red']).pack(side="left", padx=5)
            ctk.CTkButton(controls, text="🗑️ Clear All", command=self.clear_all_blocks, width=120, fg_color=Config.COLORS['accent_orange']).pack(side="left", padx=5)
            self.blocked_ips_frame = ctk.CTkScrollableFrame(self.tab_blocked_ips, fg_color=Config.COLORS['bg_card'])
            self.blocked_ips_frame.pack(fill="both", expand=True, padx=20, pady=10)

        def _create_whitelist_tab(self):
            title = ctk.CTkLabel(self.tab_whitelist, text="✅ Whitelist Management", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            add_frame = ctk.CTkFrame(self.tab_whitelist, fg_color=Config.COLORS['bg_card'])
            add_frame.pack(fill="x", padx=20, pady=10)
            ctk.CTkLabel(add_frame, text="Add IP to Whitelist:", font=ctk.CTkFont(size=12)).pack(side="left", padx=10, pady=10)
            self.whitelist_entry = ctk.CTkEntry(add_frame, placeholder_text="192.168.1.1", width=200)
            self.whitelist_entry.pack(side="left", padx=10)
            ctk.CTkButton(add_frame, text="➕ Add", command=self.add_to_whitelist, width=100, fg_color=Config.COLORS['accent_green']).pack(side="left", padx=10)
            self.whitelist_frame = ctk.CTkScrollableFrame(self.tab_whitelist, fg_color=Config.COLORS['bg_card'])
            self.whitelist_frame.pack(fill="both", expand=True, padx=20, pady=10)
            self._refresh_whitelist_display()

        def _create_custom_rules_tab(self):
            title = ctk.CTkLabel(self.tab_custom_rules, text="⚙️ Custom Protection Rules", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            add_frame = ctk.CTkFrame(self.tab_custom_rules, fg_color=Config.COLORS['bg_card'])
            add_frame.pack(fill="x", padx=20, pady=10)
            ctk.CTkLabel(add_frame, text="Rule Name:", font=ctk.CTkFont(size=11)).grid(row=0, column=0, padx=10, pady=5, sticky="w")
            self.rule_name_entry = ctk.CTkEntry(add_frame, placeholder_text="Block suspicious IPs", width=200)
            self.rule_name_entry.grid(row=0, column=1, padx=10, pady=5)
            ctk.CTkLabel(add_frame, text="Condition:", font=ctk.CTkFont(size=11)).grid(row=1, column=0, padx=10, pady=5, sticky="w")
            self.rule_condition_entry = ctk.CTkEntry(add_frame, placeholder_text="requests_per_minute > 100", width=200)
            self.rule_condition_entry.grid(row=1, column=1, padx=10, pady=5)
            ctk.CTkLabel(add_frame, text="Action:", font=ctk.CTkFont(size=11)).grid(row=2, column=0, padx=10, pady=5, sticky="w")
            self.rule_action_entry = ctk.CTkEntry(add_frame, placeholder_text="block_ip", width=200)
            self.rule_action_entry.grid(row=2, column=1, padx=10, pady=5)
            ctk.CTkButton(add_frame, text="➕ Add Rule", command=self.add_custom_rule, width=150, fg_color=Config.COLORS['accent_green']).grid(row=3, column=0, columnspan=2, pady=10)
            self.rules_frame = ctk.CTkScrollableFrame(self.tab_custom_rules, fg_color=Config.COLORS['bg_card'])
            self.rules_frame.pack(fill="both", expand=True, padx=20, pady=10)
            self._refresh_custom_rules()

        def _create_attack_events_tab(self):
            title = ctk.CTkLabel(self.tab_attack_events, text="🚨 Attack Events Log", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            ctk.CTkButton(self.tab_attack_events, text="🔄 Refresh Events", command=self._update_attack_events, width=150).pack(pady=10)
            self.attack_events_text = ctk.CTkTextbox(self.tab_attack_events, font=ctk.CTkFont(family="Consolas", size=11), fg_color=Config.COLORS['bg_card'])
            self.attack_events_text.pack(fill="both", expand=True, padx=20, pady=10)

        def _create_protection_rules_tab(self):
            title = ctk.CTkLabel(self.tab_protection_rules, text="🛡️ Protection Rules Configuration", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            rules_scroll = ctk.CTkScrollableFrame(self.tab_protection_rules, fg_color=Config.COLORS['bg_secondary'])
            rules_scroll.pack(fill="both", expand=True, padx=20, pady=10)
            rate_frame = ctk.CTkFrame(rules_scroll, fg_color=Config.COLORS['bg_card'])
            rate_frame.pack(fill="x", pady=10, padx=10)
            ctk.CTkLabel(rate_frame, text="📊 Rate Limiting Rules", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=15)
            for key, value in Config.RATE_LIMITS.items():
                rule_row = ctk.CTkFrame(rate_frame, fg_color="transparent")
                rule_row.pack(fill="x", padx=20, pady=5)
                ctk.CTkLabel(rule_row, text=key.replace('_', ' ').title(), width=250, anchor="w").pack(side="left", padx=5)
                ctk.CTkLabel(rule_row, text=str(value), width=100, fg_color=Config.COLORS['bg_secondary'], corner_radius=5).pack(side="left", padx=5)
            detect_frame = ctk.CTkFrame(rules_scroll, fg_color=Config.COLORS['bg_card'])
            detect_frame.pack(fill="x", pady=10, padx=10)
            ctk.CTkLabel(detect_frame, text="🔍 Detection Thresholds", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=15)
            for key, value in Config.DETECTION_THRESHOLDS.items():
                rule_row = ctk.CTkFrame(detect_frame, fg_color="transparent")
                rule_row.pack(fill="x", padx=20, pady=5)
                ctk.CTkLabel(rule_row, text=key.replace('_', ' ').title(), width=250, anchor="w").pack(side="left", padx=5)
                ctk.CTkLabel(rule_row, text=str(value), width=100, fg_color=Config.COLORS['bg_secondary'], corner_radius=5).pack(side="left", padx=5)

        def _create_alerts_tab(self):
            title = ctk.CTkLabel(self.tab_alerts, text="🔔 System Alerts", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            controls = ctk.CTkFrame(self.tab_alerts, fg_color="transparent")
            controls.pack(fill="x", padx=20, pady=10)
            ctk.CTkButton(controls, text="🔄 Refresh Alerts", command=self._update_alerts, width=150).pack(side="left", padx=5)
            ctk.CTkButton(controls, text="🗑️ Clear Alerts", command=self.clear_alerts, width=150, fg_color=Config.COLORS['accent_orange']).pack(side="left", padx=5)
            self.alerts_text = ctk.CTkTextbox(self.tab_alerts, font=ctk.CTkFont(family="Consolas", size=11), fg_color=Config.COLORS['bg_card'])
            self.alerts_text.pack(fill="both", expand=True, padx=20, pady=10)

        def _create_settings_tab(self):
            scroll = ctk.CTkScrollableFrame(self.tab_settings, fg_color=Config.COLORS['bg_secondary'])
            scroll.pack(fill="both", expand=True)
            title = ctk.CTkLabel(scroll, text="⚙️ System Settings", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=20)
            setting_frame = ctk.CTkFrame(scroll, fg_color=Config.COLORS['bg_card'])
            setting_frame.pack(fill="x", padx=20, pady=10)
            ctk.CTkLabel(setting_frame, text="🛡️ Mitigation Settings", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=20, pady=10)
            self.auto_mitigation_switch = ctk.CTkSwitch(setting_frame, text="Enable Automatic IP Blocking", command=self.toggle_auto_mitigation)
            self.auto_mitigation_switch.pack(anchor="w", padx=20, pady=5)
            if Config.MITIGATION_CONFIG['auto_block']:
                self.auto_mitigation_switch.select()
            self.firewall_switch = ctk.CTkSwitch(setting_frame, text="Use System Firewall Integration", command=self.toggle_firewall)
            self.firewall_switch.pack(anchor="w", padx=20, pady=5)
            if Config.MITIGATION_CONFIG['use_firewall']:
                self.firewall_switch.select()
            self.alerts_switch = ctk.CTkSwitch(setting_frame, text="Enable Alert Notifications")
            self.alerts_switch.pack(anchor="w", padx=20, pady=5)
            if Config.MITIGATION_CONFIG['alert_on_attack']:
                self.alerts_switch.select()

        def _create_logs_tab(self):
            title = ctk.CTkLabel(self.tab_logs, text="📋 System Logs", font=ctk.CTkFont(size=20, weight="bold"))
            title.pack(pady=15)
            controls = ctk.CTkFrame(self.tab_logs, fg_color="transparent")
            controls.pack(fill="x", padx=20, pady=10)
            ctk.CTkButton(controls, text="🔄 Refresh Logs", command=self.refresh_logs, width=150).pack(side="left", padx=5)
            ctk.CTkButton(controls, text="💾 Export Logs", command=self.export_logs, width=150, fg_color=Config.COLORS['accent_cyan']).pack(side="left", padx=5)
            ctk.CTkButton(controls, text="🗑️ Clear Logs", command=self.clear_logs_file, width=150, fg_color=Config.COLORS['accent_orange']).pack(side="left", padx=5)
            self.logs_text = ctk.CTkTextbox(self.tab_logs, font=ctk.CTkFont(family="Consolas", size=10), fg_color=Config.COLORS['bg_card'])
            self.logs_text.pack(fill="both", expand=True, padx=20, pady=10)

        def _create_metric_card(self, parent, title, value, subtitle, icon, color):
            card = ctk.CTkFrame(parent, fg_color=Config.COLORS['bg_secondary'], corner_radius=10, border_width=1, border_color=Config.COLORS['border'])
            header = ctk.CTkFrame(card, fg_color="transparent")
            header.pack(fill="x", padx=20, pady=(15, 5))
            title_label = ctk.CTkLabel(header, text=title, font=ctk.CTkFont(size=12), text_color=Config.COLORS['text_secondary'])
            title_label.pack(side="left")
            icon_label = ctk.CTkLabel(header, text=icon, font=ctk.CTkFont(size=18), text_color=color)
            icon_label.pack(side="right")
            card.value_label = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=32, weight="bold"), text_color=Config.COLORS['text_primary'])
            card.value_label.pack(padx=20, pady=(0, 5))
            card.subtitle_label = ctk.CTkLabel(card, text=subtitle, font=ctk.CTkFont(size=11), text_color=Config.COLORS['text_secondary'])
            card.subtitle_label.pack(padx=20, pady=(0, 15))
            return card

        def start_protection(self):
            self.monitoring_active = True
            self.update_running = True

            self.traffic_monitor.start_monitoring()

            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")

            threading.Thread(target=self._update_dashboard, daemon=True).start()
            threading.Thread(target=self._cleanup_expired_blocks, daemon=True).start()

            self.logger.info("🛡 SHIELD GUARDIAN ACTIVATED - FULL PROTECTION ENABLED")

        def stop_protection(self):
            self.monitoring_active = False
            self.update_running = False

            self.traffic_monitor.stop_monitoring()

            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")

            self.logger.info("✓ Shield Guardian deactivated")

        def _cleanup_expired_blocks(self):
            while self.update_running:
                self.mitigation.cleanup_expired()
                time.sleep(60)

        def _update_dashboard(self):
            while self.update_running:
                try:
                    traffic = self.traffic_monitor.get_current_stats()
                    rate_stats = self.rate_limiter.get_stats()
                    det_stats = self.detector.get_statistics()

                    # Store values before updating UI
                    total_req = str(rate_stats['total_requests'])
                    blocked_req = str(rate_stats['blocked_requests'])
                    unique_ips = str(rate_stats['unique_ips'])
                    avg_resp = f"{traffic['avg_response_time']:.3f}s"
                    active_threats = str(det_stats['active_threats'])
                    threat_level = det_stats['threat_level']
                    blocked_count = str(self.mitigation.get_blocked_count())
                    alert_count = str(self.mitigation.get_alert_count())

                    # Update metric cards directly
                    self.card_total_requests.value_label.configure(text=total_req)
                    self.card_blocked_requests.value_label.configure(text=blocked_req)
                    self.card_unique_ips.value_label.configure(text=unique_ips)
                    self.card_avg_response.value_label.configure(text=avg_resp)
                    self.card_active_threats.value_label.configure(text=active_threats)
                    self.card_blocked_ips.value_label.configure(text=blocked_count)
                    self.card_alerts.value_label.configure(text=alert_count)

                    # Update threat level
                    self.threat_label.configure(text=threat_level)

                    colors_map = {
                        "CRITICAL": Config.COLORS['accent_red'],
                        "HIGH": Config.COLORS['accent_orange'],
                        "MEDIUM": Config.COLORS['accent_yellow'],
                        "LOW": Config.COLORS['accent_green']
                    }
                    color = colors_map.get(threat_level, Config.COLORS['accent_green'])
                    self.threat_badge.configure(border_color=color)
                    self.threat_label.configure(text_color=color)

                    # Attack detection
                    is_attack, confidence, attack_type = self.detector.detect_attack(traffic)
                    if is_attack and Config.MITIGATION_CONFIG['auto_block']:
                        top_ips = sorted(self.traffic_monitor.src_ips.items(), key=lambda x: x[1], reverse=True)
                        if top_ips:
                            attacker_ip = top_ips[0][0]
                            if attacker_ip not in Config.WHITELIST_IPS and not attacker_ip.startswith('127.'):
                                self.mitigation.block_ip(attacker_ip, attack_type)

                    # Update graph
                    self._update_graph(traffic['traffic_history'])

                except Exception as e:
                    self.logger.error(f"Dashboard update error: {e}")

                time.sleep(2)

        def _update_graph(self, history):
            try:
                self.ax.clear()
                if len(history) > 1:
                    times = [(h['time'] - history[-1]['time']) for h in history]
                    rates = [h['packet_rate'] for h in history]
                    self.ax.plot(times, rates, linewidth=2, color=Config.COLORS['accent_cyan'])
                    self.ax.fill_between(times, rates, alpha=0.3, color=Config.COLORS['accent_cyan'])
                self.ax.set_facecolor(Config.COLORS['bg_secondary'])
                self.ax.set_xlabel('Time (seconds ago)', color=Config.COLORS['text_secondary'])
                self.ax.set_ylabel('Packets/sec', color=Config.COLORS['text_secondary'])
                self.ax.tick_params(colors=Config.COLORS['text_secondary'])
                for spine in self.ax.spines.values():
                    spine.set_color(Config.COLORS['border'])
                self.ax.grid(True, alpha=0.2, color=Config.COLORS['border'])
                self.canvas.draw()
            except Exception:
                pass

        def _update_top_threats(self):
            try:
                rate_threats = self.rate_limiter.get_top_threat_sources(10)
                blocked_list = self.mitigation.get_blocked_ips_list()
                blocked_map = {item['ip']: "Blocked" for item in blocked_list}

                for widget in self.threat_list_frame.winfo_children():
                    widget.destroy()

                combined = []
                for ip in blocked_map:
                    combined.append((ip, blocked_map[ip]))

                if rate_threats:
                    for ip, count in rate_threats:
                        combined.append((ip, f"Rate-limited ({count})"))

                if not combined:
                    no_threats = ctk.CTkLabel(self.threat_list_frame, text="No threats detected", font=ctk.CTkFont(size=14), text_color=Config.COLORS['accent_cyan'])
                    no_threats.pack(pady=100)
                else:
                    for ip, status in combined:
                        threat_item = ctk.CTkFrame(self.threat_list_frame, fg_color=Config.COLORS['bg_secondary'], corner_radius=8, border_width=1, border_color=Config.COLORS['border'])
                        threat_item.pack(fill="x", pady=8, padx=10)
                        ip_label = ctk.CTkLabel(threat_item, text=f"🚫 IP: {ip}", font=ctk.CTkFont(size=13, weight="bold"), text_color=Config.COLORS['accent_red'])
                        ip_label.pack(side="left", padx=20, pady=15)
                        count_label = ctk.CTkLabel(threat_item, text=f"{status}", text_color=Config.COLORS['text_secondary'])
                        count_label.pack(side="left", padx=20)
                        block_btn = ctk.CTkButton(threat_item, text="🔒 Block Permanently", fg_color=Config.COLORS['accent_red'], width=150, command=lambda i=ip: [self.mitigation.block_ip(i, "Manual Permanent Block"), self._update_top_threats(), self.refresh_blocked_ips()])
                        block_btn.pack(side="right", padx=15)
            except Exception as e:
                self.logger.error(f"Error updating top threats: {e}")

        def _update_analytics(self):
            try:
                analytics = self.traffic_monitor.get_analytics_data()
                self.analytics_text.delete("1.0", "end")
                self.analytics_text.insert("end", "="*80 + "\n")
                self.analytics_text.insert("end", "TRAFFIC ANALYTICS REPORT\n")
                self.analytics_text.insert("end", "="*80 + "\n\n")
                self.analytics_text.insert("end", "📊 Protocol Distribution:\n")
                for proto, count in analytics['protocol_distribution'].items():
                    self.analytics_text.insert("end", f"  {proto}: {count} packets\n")
                self.analytics_text.insert("end", "\n🌐 Top 10 Source IPs:\n")
                for ip, count in analytics['top_ips']:
                    self.analytics_text.insert("end", f"  {ip}: {count} requests\n")
                self.analytics_text.insert("end", f"\n📈 Total Connections: {analytics['total_connections']}\n")
                self.analytics_text.insert("end", f"⚡ Average Response Time: {analytics['average_response']:.4f}s\n")
                self.analytics_text.insert("end", "\n" + "="*80 + "\n")
                self.logger.info("✓ Analytics updated")
            except Exception as e:
                self.logger.error(f"Error updating analytics: {e}")
                self.analytics_text.delete("1.0", "end")
                self.analytics_text.insert("end", "No analytics data available. Start protection to collect data.")

        def _update_attack_events(self):
            try:
                events = self.detector.get_attack_events(100)
                self.attack_events_text.delete("1.0", "end")
                if not events:
                    self.attack_events_text.insert("end", "No attack events detected yet.\n\n")
                    self.attack_events_text.insert("end", "Start protection and generate traffic to see attack events here.")
                else:
                    self.attack_events_text.insert("end", "="*80 + "\n")
                    self.attack_events_text.insert("end", "ATTACK EVENTS LOG\n")
                    self.attack_events_text.insert("end", "="*80 + "\n\n")
                    for event in reversed(events):
                        self.attack_events_text.insert("end", f"🚨 [{event['timestamp']}]\n")
                        self.attack_events_text.insert("end", f"   Attack Type: {event['type']}\n")
                        self.attack_events_text.insert("end", f"   Confidence: {event['confidence']*100:.1f}%\n")
                        self.attack_events_text.insert("end", f"   Severity: {event['severity']}\n")
                        self.attack_events_text.insert("end", f"   Packet Rate: {event['packet_rate']:.2f} pps\n")
                        self.attack_events_text.insert("end", f"   Source IPs: {event['source_ips']}\n")
                        self.attack_events_text.insert("end", "\n" + "-"*80 + "\n\n")
                self.logger.info("✓ Attack events updated")
            except Exception as e:
                self.logger.error(f"Error updating attack events: {e}")

        def _update_alerts(self):
            try:
                alerts = self.mitigation.get_alerts(100)
                self.alerts_text.delete("1.0", "end")
                if not alerts:
                    self.alerts_text.insert("end", "No alerts to display.\n\n")
                    self.alerts_text.insert("end", "Alerts will appear here when protection events occur.")
                else:
                    self.alerts_text.insert("end", "="*80 + "\n")
                    self.alerts_text.insert("end", "SYSTEM ALERTS\n")
                    self.alerts_text.insert("end", "="*80 + "\n\n")
                    for alert in reversed(alerts):
                        icon = "🔴" if alert['severity'] == 'HIGH' else "🟡" if alert['severity'] == 'MEDIUM' else "🔵"
                        self.alerts_text.insert("end", f"{icon} [{alert['timestamp']}] {alert['severity']}\n")
                        self.alerts_text.insert("end", f"   Type: {alert['type']}\n")
                        self.alerts_text.insert("end", f"   Message: {alert['message']}\n")
                        if 'ip' in alert:
                            self.alerts_text.insert("end", f"   IP: {alert['ip']}\n")
                        self.alerts_text.insert("end", "\n")
                self.logger.info("✓ Alerts updated")
            except Exception as e:
                self.logger.error(f"Error updating alerts: {e}")

        def refresh_blocked_ips(self):
            try:
                for widget in self.blocked_ips_frame.winfo_children():
                    widget.destroy()
                blocked_list = self.mitigation.get_blocked_ips_list()
                if not blocked_list:
                    no_blocked = ctk.CTkLabel(self.blocked_ips_frame, text="No blocked IPs", text_color=Config.COLORS['accent_cyan'], font=ctk.CTkFont(size=14))
                    no_blocked.pack(pady=50)
                else:
                    for item in blocked_list:
                        ip_frame = ctk.CTkFrame(self.blocked_ips_frame, fg_color=Config.COLORS['bg_secondary'], corner_radius=8, border_width=1, border_color=Config.COLORS['border'])
                        ip_frame.pack(fill="x", pady=8, padx=10)
                        ip_label = ctk.CTkLabel(ip_frame, text=f"🔒 {item['ip']}", font=ctk.CTkFont(size=13, weight="bold"), text_color=Config.COLORS['accent_red'])
                        ip_label.pack(side="left", padx=20, pady=15)
                        reason_label = ctk.CTkLabel(ip_frame, text=f"Reason: {item['reason']}", text_color=Config.COLORS['text_secondary'])
                        reason_label.pack(side="left", padx=10)
                        time_label = ctk.CTkLabel(ip_frame, text=f"Remaining: {item['remaining_formatted']}", text_color=Config.COLORS['accent_orange'])
                        time_label.pack(side="left", padx=10)
                        unblock_btn = ctk.CTkButton(ip_frame, text="🔓 Unblock", command=lambda i=item['ip']: [self.mitigation.unblock_ip(i), self.refresh_blocked_ips()], width=100, fg_color=Config.COLORS['accent_green'])
                        unblock_btn.pack(side="right", padx=15)
                self.logger.info("✓ Blocked IPs refreshed")
            except Exception as e:
                self.logger.error(f"Error refreshing blocked IPs: {e}")

        def manual_block_ip(self):
            dialog = ctk.CTkInputDialog(text="Enter IP address to block:", title="Block IP Address")
            ip = dialog.get_input()
            if ip:
                self.mitigation.block_ip(ip, "Manual Block via GUI")
                self.refresh_blocked_ips()
                self.logger.info(f"✓ Manually blocked IP: {ip}")

        def clear_all_blocks(self):
            response = ctk.CTkInputDialog(text='Type "CONFIRM" to clear all blocked IPs:', title="Confirm Clear All")
            if response.get_input() == "CONFIRM":
                for ip in list(self.mitigation.blocked_ips.keys()):
                    self.mitigation.unblock_ip(ip)
                self.refresh_blocked_ips()
                self.logger.warning("⚠ Cleared all blocked IPs")

        def add_to_whitelist(self):
            ip = self.whitelist_entry.get()
            if ip and ip not in Config.WHITELIST_IPS:
                Config.WHITELIST_IPS.append(ip)
                self.logger.info(f"✓ Added {ip} to whitelist")
                self.whitelist_entry.delete(0, 'end')
                self._refresh_whitelist_display()

        def _refresh_whitelist_display(self):
            for widget in self.whitelist_frame.winfo_children():
                widget.destroy()
            for ip in Config.WHITELIST_IPS:
                ip_frame = ctk.CTkFrame(self.whitelist_frame, fg_color=Config.COLORS['bg_secondary'], corner_radius=5)
                ip_frame.pack(fill="x", pady=5, padx=10)
                ctk.CTkLabel(ip_frame, text=f"✅ {ip}", font=ctk.CTkFont(size=12), text_color=Config.COLORS['accent_green']).pack(side="left", padx=20, pady=10)
                if ip not in ['127.0.0.1', '::1', 'localhost']:
                    remove_btn = ctk.CTkButton(ip_frame, text="Remove", command=lambda i=ip: self._remove_from_whitelist(i), width=80, fg_color=Config.COLORS['accent_red'])
                    remove_btn.pack(side="right", padx=10)

        def _remove_from_whitelist(self, ip):
            if ip in Config.WHITELIST_IPS:
                Config.WHITELIST_IPS.remove(ip)
                self.logger.info(f"✓ Removed {ip} from whitelist")
                self._refresh_whitelist_display()

        def add_custom_rule(self):
            name = self.rule_name_entry.get()
            condition = self.rule_condition_entry.get()
            action = self.rule_action_entry.get()
            if name and condition and action:
                self.custom_rules.add_rule(name, condition, action)
                self.rule_name_entry.delete(0, 'end')
                self.rule_condition_entry.delete(0, 'end')
                self.rule_action_entry.delete(0, 'end')
                self._refresh_custom_rules()
                self.logger.info(f"✓ Added custom rule: {name}")

        def _refresh_custom_rules(self):
            for widget in self.rules_frame.winfo_children():
                widget.destroy()
            rules = self.custom_rules.get_rules()
            if not rules:
                no_rules = ctk.CTkLabel(self.rules_frame, text="No custom rules defined", text_color=Config.COLORS['text_secondary'])
                no_rules.pack(pady=50)
            else:
                for rule in rules:
                    rule_frame = ctk.CTkFrame(self.rules_frame, fg_color=Config.COLORS['bg_secondary'], corner_radius=8, border_width=1, border_color=Config.COLORS['border'])
                    rule_frame.pack(fill="x", pady=8, padx=10)
                    status_icon = "✅" if rule['enabled'] else "⏸️"
                    name_label = ctk.CTkLabel(rule_frame, text=f"{status_icon} {rule['name']}", font=ctk.CTkFont(size=13, weight="bold"))
                    name_label.pack(side="left", padx=20, pady=15)
                    cond_label = ctk.CTkLabel(rule_frame, text=f"If: {rule['condition']}", text_color=Config.COLORS['text_secondary'], font=ctk.CTkFont(size=11))
                    cond_label.pack(side="left", padx=10)
                    action_label = ctk.CTkLabel(rule_frame, text=f"Then: {rule['action']}", text_color=Config.COLORS['accent_cyan'], font=ctk.CTkFont(size=11))
                    action_label.pack(side="left", padx=10)
                    toggle_btn = ctk.CTkButton(rule_frame, text="Toggle", command=lambda r=rule['id']: [self.custom_rules.toggle_rule(r), self._refresh_custom_rules()], width=80)
                    toggle_btn.pack(side="right", padx=5, pady=5)
                    delete_btn = ctk.CTkButton(rule_frame, text="Delete", command=lambda r=rule['id']: [self.custom_rules.remove_rule(r), self._refresh_custom_rules()], width=80, fg_color=Config.COLORS['accent_red'])
                    delete_btn.pack(side="right", padx=5, pady=5)

        def clear_alerts(self):
            self.mitigation.alerts.clear()
            self._update_alerts()
            self.logger.info("✓ Cleared all alerts")

        def toggle_auto_mitigation(self):
            Config.MITIGATION_CONFIG['auto_block'] = self.auto_mitigation_switch.get()
            status = "enabled" if Config.MITIGATION_CONFIG['auto_block'] else "disabled"
            self.logger.info(f"✓ Auto-mitigation {status}")

        def toggle_firewall(self):
            Config.MITIGATION_CONFIG['use_firewall'] = self.firewall_switch.get()
            status = "enabled" if Config.MITIGATION_CONFIG['use_firewall'] else "disabled"
            self.logger.info(f"✓ Firewall integration {status}")

        def refresh_logs(self):
            try:
                logs = self.logger.get_recent_logs(200)
                self.logs_text.delete("1.0", "end")
                if not logs:
                    self.logs_text.insert("end", "No logs available.\n\nLogs will appear here as the system operates.")
                else:
                    for log in logs:
                        self.logs_text.insert("end", log + "\n")
                    self.logs_text.see("end")
                self.logger.info("✓ Logs refreshed")
            except Exception as e:
                self.logger.error(f"Error refreshing logs: {e}")

        def export_logs(self):
            try:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                filename = f"shield_guardian_logs_{timestamp}.txt"
                with open(filename, 'w', encoding='utf-8') as f:
                    logs = self.logger.get_recent_logs(1000)
                    for log in logs:
                        f.write(log + "\n")
                self.logger.info(f"✓ Logs exported to {filename}")
            except Exception as e:
                self.logger.error(f"Error exporting logs: {e}")

        def clear_logs_file(self):
            response = ctk.CTkInputDialog(text='Type "CONFIRM" to clear log file:', title="Confirm Clear Logs")
            if response.get_input() == "CONFIRM":
                try:
                    open('shield_guardian.log', 'w').close()
                    self.logger.log_buffer.clear()
                    self.refresh_logs()
                    self.logger.warning("⚠ Log file cleared")
                except Exception as e:
                    self.logger.error(f"Error clearing log file: {e}")

        def run(self):
            self.root.mainloop()

def run_headless_demo(duration_seconds: int = 30):
    fw = FirewallManager()
    mitigation = Mitigation(fw)
    rate_limiter = RateLimiter(mitigation=mitigation)
    detector = DDoSDetector()
    monitor = RealTrafficMonitor(rate_limiter, mitigation)

    monitor.start_monitoring()
    start = time.time()
    try:
        while time.time() - start < duration_seconds:
            stats = monitor.get_current_stats()
            allowed, reason = rate_limiter.check_rate_limit("10.0.0.5", 100)
            is_attack, confidence, attack_type = detector.detect_attack(stats)
            if is_attack and Config.MITIGATION_CONFIG['auto_block']:
                top_ips = sorted(monitor.src_ips.items(), key=lambda x: x[1], reverse=True)
                if top_ips:
                    attacker_ip = top_ips[0][0]
                    mitigation.block_ip(attacker_ip, attack_type)
            time.sleep(1)
    finally:
        monitor.stop_monitoring()

if __name__ == "__main__":
    if GUI_AVAILABLE:
        gui = ShieldGuardianGUI()
        gui.run()
    else:
        print("GUI not available – running headless demo for 30s.")
        run_headless_demo(30)