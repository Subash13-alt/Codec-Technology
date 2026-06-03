#!/usr/bin/env python3
"""
Project 3: Intrusion Detection System (IDS) with Machine Learning
Detects malicious network activity using ML-based anomaly detection
"""

import numpy as np
import json
from datetime import datetime
from collections import defaultdict
import random

class NetworkTrafficAnalyzer:
    """Analyze network traffic patterns for anomalies"""
    
    def __init__(self):
        self.traffic_data = []
        self.baseline_stats = {}
        self.anomalies = []
        self.threat_scores = defaultdict(float)
    
    def extract_features(self, packet):
        """Extract features from network packet"""
        features = {
            'src_ip': packet['src_ip'],
            'dest_ip': packet['dest_ip'],
            'src_port': packet['src_port'],
            'dest_port': packet['dest_port'],
            'protocol': packet['protocol'],
            'packet_size': packet['packet_size'],
            'flags': packet.get('flags', ''),
            'duration': packet.get('duration', 0),
            'data_bytes': packet.get('data_bytes', 0),
        }
        return features

class AnomalyDetector:
    """Simple machine learning-based anomaly detector"""
    
    def __init__(self):
        self.normal_traffic_profile = {
            'avg_packet_size': 500,
            'packet_size_std': 200,
            'avg_duration': 5,
            'avg_data_bytes': 1000,
            'normal_ports': [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443],
            'normal_protocols': ['TCP', 'UDP', 'ICMP'],
        }
        self.trained = False
        self.model_weights = {}
    
    def train_on_baseline(self, clean_traffic):
        """Train model on known good traffic"""
        print("[*] Training IDS model on baseline traffic...")
        
        packet_sizes = []
        durations = []
        data_bytes_list = []
        
        for packet in clean_traffic:
            packet_sizes.append(packet['packet_size'])
            durations.append(packet.get('duration', 0))
            data_bytes_list.append(packet.get('data_bytes', 0))
        
        self.normal_traffic_profile['avg_packet_size'] = np.mean(packet_sizes)
        self.normal_traffic_profile['packet_size_std'] = np.std(packet_sizes)
        self.normal_traffic_profile['avg_duration'] = np.mean(durations)
        self.normal_traffic_profile['avg_data_bytes'] = np.mean(data_bytes_list)
        
        self.trained = True
        print("[+] IDS model trained successfully")
    
    def calculate_anomaly_score(self, packet):
        """Calculate anomaly score using statistical methods"""
        score = 0
        reasons = []
        
        # Check packet size anomaly
        packet_size = packet['packet_size']
        avg_size = self.normal_traffic_profile['avg_packet_size']
        std_size = self.normal_traffic_profile['packet_size_std']
        
        if std_size > 0:
            z_score = abs((packet_size - avg_size) / std_size)
            if z_score > 3:
                score += 0.3
                reasons.append(f"Unusual packet size (z-score: {z_score:.2f})")
        
        # Check port anomaly
        dest_port = packet['dest_port']
        if dest_port not in self.normal_traffic_profile['normal_ports']:
            if dest_port < 1024:  # Privileged port
                score += 0.25
                reasons.append(f"Uncommon privileged port ({dest_port})")
            elif dest_port in [1433, 3389, 5432, 9200, 27017]:  # Database ports
                score += 0.3
                reasons.append(f"Suspicious database port ({dest_port})")
        
        # Check protocol anomaly
        protocol = packet['protocol']
        if protocol not in self.normal_traffic_profile['normal_protocols']:
            score += 0.2
            reasons.append(f"Uncommon protocol ({protocol})")
        
        # Check for rapid connections (possible port scan)
        if packet.get('connection_rate', 0) > 10:
            score += 0.4
            reasons.append("High connection rate (possible port scan)")
        
        # Check for large data transfer
        data_bytes = packet.get('data_bytes', 0)
        if data_bytes > 1000000:  # 1MB
            score += 0.2
            reasons.append("Large data transfer detected")
        
        # Check for suspicious flag combinations
        flags = packet.get('flags', '')
        if 'SYN' in flags and 'RST' in flags:
            score += 0.3
            reasons.append("Suspicious flag combination (SYN-RST)")
        
        return min(score, 1.0), reasons
    
    def detect_attack_patterns(self, packets):
        """Detect known attack patterns"""
        attacks_found = []
        
        ip_connection_count = defaultdict(int)
        ip_port_attempts = defaultdict(set)
        
        for packet in packets:
            src_ip = packet['src_ip']
            dest_port = packet['dest_port']
            
            ip_connection_count[src_ip] += 1
            ip_port_attempts[src_ip].add(dest_port)
        
        # Detect port scanning
        for src_ip, ports in ip_port_attempts.items():
            if len(ports) > 10:
                attacks_found.append({
                    'type': 'Port Scan',
                    'source': src_ip,
                    'ports_scanned': len(ports),
                    'severity': 'High'
                })
        
        # Detect brute force attempts
        for src_ip, count in ip_connection_count.items():
            if count > 50:
                attacks_found.append({
                    'type': 'Brute Force',
                    'source': src_ip,
                    'connection_attempts': count,
                    'severity': 'Critical'
                })
        
        return attacks_found

class IntrusionDetectionSystem:
    """Complete IDS with ML and pattern detection"""
    
    def __init__(self):
        self.analyzer = NetworkTrafficAnalyzer()
        self.detector = AnomalyDetector()
        self.alerts = []
        self.blocked_ips = set()
        self.threat_level = 'Low'
    
    def generate_baseline_traffic(self, num_packets=50):
        """Generate baseline clean traffic for training"""
        baseline = []
        
        for i in range(num_packets):
            packet = {
                'src_ip': f'192.168.1.{random.randint(10, 254)}',
                'dest_ip': '8.8.8.8',
                'src_port': random.randint(49152, 65535),
                'dest_port': random.choice([80, 443, 53, 22]),
                'protocol': random.choice(['TCP', 'UDP']),
                'packet_size': np.random.normal(500, 100),
                'duration': np.random.exponential(5),
                'data_bytes': np.random.normal(1000, 300),
                'flags': 'SYN,ACK',
                'timestamp': datetime.now().isoformat()
            }
            baseline.append(packet)
        
        return baseline
    
    def generate_attack_traffic(self, num_packets=20):
        """Generate simulated attack traffic"""
        attacks = []
        
        # Port scan simulation
        attacker_ip = '203.0.113.50'
        for port in range(1, 21):
            packet = {
                'src_ip': attacker_ip,
                'dest_ip': '192.168.1.1',
                'src_port': random.randint(49152, 65535),
                'dest_port': port,
                'protocol': 'TCP',
                'packet_size': random.randint(40, 60),
                'duration': 0.1,
                'data_bytes': 0,
                'flags': 'SYN',
                'connection_rate': 20,
                'timestamp': datetime.now().isoformat()
            }
            attacks.append(packet)
        
        # Brute force simulation
        for i in range(10):
            packet = {
                'src_ip': '203.0.113.51',
                'dest_ip': '192.168.1.5',
                'src_port': random.randint(49152, 65535),
                'dest_port': 22,
                'protocol': 'TCP',
                'packet_size': random.randint(100, 500),
                'duration': 2,
                'data_bytes': random.randint(100, 1000),
                'flags': 'SYN,ACK',
                'connection_rate': 15,
                'timestamp': datetime.now().isoformat()
            }
            attacks.append(packet)
        
        # Suspicious large transfer
        packet = {
            'src_ip': '203.0.113.52',
            'dest_ip': '192.168.1.10',
            'src_port': random.randint(49152, 65535),
            'dest_port': 3306,
            'protocol': 'TCP',
            'packet_size': 5000,
            'duration': 10,
            'data_bytes': 10000000,
            'flags': 'SYN,RST',
            'timestamp': datetime.now().isoformat()
        }
        attacks.append(packet)
        
        return attacks
    
    def analyze_traffic(self, packets):
        """Analyze traffic and generate alerts"""
        print("[*] Analyzing network traffic...")
        
        # Detect pattern-based attacks
        attack_patterns = self.detector.detect_attack_patterns(packets)
        
        for attack in attack_patterns:
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': attack['type'],
                'source_ip': attack['source'],
                'severity': attack['severity'],
                'details': attack
            }
            self.alerts.append(alert)
            print(f"[!] ALERT: {attack['type']} from {attack['source']} - Severity: {attack['severity']}")
        
        # Analyze individual packets
        suspicious_packets = []
        
        for packet in packets:
            anomaly_score, reasons = self.detector.calculate_anomaly_score(packet)
            
            if anomaly_score > 0.5:
                suspicious_packets.append({
                    'packet': packet,
                    'score': anomaly_score,
                    'reasons': reasons
                })
                
                if anomaly_score > 0.7:
                    alert = {
                        'timestamp': datetime.now().isoformat(),
                        'type': 'Anomalous Traffic',
                        'source_ip': packet['src_ip'],
                        'severity': 'Medium' if anomaly_score < 0.8 else 'High',
                        'anomaly_score': anomaly_score,
                        'reasons': reasons
                    }
                    self.alerts.append(alert)
                    print(f"[!] ALERT: Anomalous traffic from {packet['src_ip']} "
                          f"(Score: {anomaly_score:.2f}) - {', '.join(reasons)}")
        
        return suspicious_packets, attack_patterns
    
    def generate_ids_report(self):
        """Generate comprehensive IDS report"""
        print("\n" + "="*80)
        print("INTRUSION DETECTION SYSTEM (IDS) REPORT")
        print("="*80)
        print(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        print(f"\nTotal Alerts: {len(self.alerts)}")
        
        if self.alerts:
            severity_count = defaultdict(int)
            for alert in self.alerts:
                severity_count[alert['severity']] += 1
            
            print("\nAlerts by Severity:")
            for severity in ['Critical', 'High', 'Medium', 'Low']:
                if severity in severity_count:
                    print(f"  - {severity}: {severity_count[severity]}")
            
            print("\nTop 10 Alerts:")
            for idx, alert in enumerate(self.alerts[:10], 1):
                print(f"\n  {idx}. [{alert['severity']}] {alert['type']}")
                print(f"     Source IP: {alert['source_ip']}")
                print(f"     Timestamp: {alert['timestamp']}")
                if 'anomaly_score' in alert:
                    print(f"     Anomaly Score: {alert['anomaly_score']:.2f}")
                if 'reasons' in alert:
                    for reason in alert['reasons']:
                        print(f"     - {reason}")
        
        # Overall threat level
        if len(self.alerts) > 5:
            critical_count = sum(1 for a in self.alerts if a['severity'] == 'Critical')
            if critical_count > 0:
                self.threat_level = 'Critical'
            else:
                self.threat_level = 'High'
        elif len(self.alerts) > 0:
            self.threat_level = 'Medium'
        else:
            self.threat_level = 'Low'
        
        print(f"\nOverall Threat Level: {self.threat_level}")
        
        print("\nRecommendations:")
        print("  1. Investigate and block suspicious IPs")
        print("  2. Review firewall rules")
        print("  3. Update intrusion signatures")
        print("  4. Monitor affected systems closely")
        print("="*80)

def main():
    print("[*] Intrusion Detection System (IDS) with Machine Learning")
    print("[*] Initializing IDS...\n")
    
    ids = IntrusionDetectionSystem()
    
    # Generate baseline clean traffic
    print("[*] Generating baseline clean traffic...")
    baseline_traffic = ids.generate_baseline_traffic(50)
    print(f"[+] Generated {len(baseline_traffic)} baseline packets\n")
    
    # Train the model
    ids.detector.train_on_baseline(baseline_traffic)
    
    # Generate attack traffic
    print("[*] Generating simulated attack traffic...")
    attack_traffic = ids.generate_attack_traffic(20)
    print(f"[+] Generated {len(attack_traffic)} attack packets\n")
    
    # Combine and analyze
    all_traffic = baseline_traffic + attack_traffic
    print(f"[*] Total traffic to analyze: {len(all_traffic)} packets\n")
    
    # Analyze traffic
    suspicious_packets, attack_patterns = ids.analyze_traffic(all_traffic)
    
    # Generate report
    ids.generate_ids_report()
    
    print("\n[+] IDS analysis complete")

if __name__ == "__main__":
    main()