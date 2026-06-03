#!/usr/bin/env python3
"""
Project 07: Honeypot with Threat Intelligence Dashboard
Simulates vulnerable services and captures attack data with real-time dashboard
"""

from flask import Flask, render_template_string, jsonify, request
from datetime import datetime, timedelta
import socket
import threading
import random
import json
from collections import defaultdict
from typing import List, Dict
import uuid

app = Flask(__name__)

# Honeypot Configuration
HONEYPOT_PORTS = {
    22: 'SSH',
    21: 'FTP',
    80: 'HTTP',
    23: 'Telnet',
    445: 'SMB',
    3306: 'MySQL',
    5432: 'PostgreSQL',
    8080: 'HTTP-Alt'
}

# Simulated attack data storage
class HoneypotDataStore:
    """Store honeypot events and threat intelligence"""
    
    def __init__(self):
        self.attacks = []
        self.auth_attempts = []
        self.port_scans = defaultdict(list)
        self.unique_ips = set()
        self.payload_count = defaultdict(int)
        self.credentials_used = []
        self.http_exploits = []
    
    def add_attack(self, attack_data: Dict):
        """Record attack event"""
        attack_data['id'] = str(uuid.uuid4())[:8]
        attack_data['timestamp'] = datetime.now().isoformat()
        self.attacks.append(attack_data)
        self.unique_ips.add(attack_data.get('source_ip', ''))
    
    def add_auth_attempt(self, ip: str, username: str, password: str, service: str, success: bool):
        """Record authentication attempt"""
        self.auth_attempts.append({
            'id': str(uuid.uuid4())[:8],
            'timestamp': datetime.now().isoformat(),
            'source_ip': ip,
            'username': username,
            'password': password,
            'service': service,
            'success': success
        })
        self.credentials_used.append((username, password))
    
    def add_port_scan(self, ip: str, ports: List[int]):
        """Record port scan"""
        self.port_scans[ip].extend(ports)
    
    def add_http_exploit(self, ip: str, path: str, payload: str, vulnerability: str):
        """Record HTTP exploit attempt"""
        self.http_exploits.append({
            'id': str(uuid.uuid4())[:8],
            'timestamp': datetime.now().isoformat(),
            'source_ip': ip,
            'path': path,
            'payload': payload,
            'vulnerability': vulnerability
        })
    
    def get_stats(self) -> Dict:
        """Get threat intelligence statistics"""
        return {
            'total_attacks': len(self.attacks),
            'unique_attackers': len(self.unique_ips),
            'auth_attempts': len(self.auth_attempts),
            'port_scans': len(self.port_scans),
            'http_exploits': len(self.http_exploits),
            'failed_auth': sum(1 for a in self.auth_attempts if not a['success']),
            'successful_auth': sum(1 for a in self.auth_attempts if a['success']),
            'top_payload_count': len(set(self.credentials_used))
        }

# Initialize data store
data_store = HoneypotDataStore()

class HoneypotService:
    """Simulated honeypot service"""
    
    def __init__(self, service_type: str, port: int):
        self.service_type = service_type
        self.port = port
        self.banner = self._get_banner()
        self.is_running = False
    
    def _get_banner(self) -> str:
        """Get service banner"""
        banners = {
            'SSH': 'SSH-2.0-OpenSSH_7.2',
            'FTP': '220 ProFTPD Server',
            'HTTP': 'Apache/2.4.6 (Ubuntu)',
            'Telnet': 'Welcome to Telnet Server',
            'SMB': 'Samba 3.6.6',
            'MySQL': 'MySQL 5.5.50-0ubuntu0.14.04.1',
            'PostgreSQL': 'PostgreSQL 9.4.1',
            'HTTP-Alt': 'nginx/1.10.1'
        }
        return banners.get(self.service_type, 'Unknown Service')
    
    def handle_connection(self, client_ip: str) -> Dict:
        """Simulate service handling connection"""
        attack_data = {
            'source_ip': client_ip,
            'target_port': self.port,
            'service': self.service_type,
            'banner': self.banner,
            'attack_type': 'Connection',
            'details': f'Connection received from {client_ip}'
        }
        
        return attack_data

class HoneypotSimulator:
    """Simulate honeypot activity and attacks"""
    
    def __init__(self):
        self.data_store = data_store
        self.services = {}
        self._initialize_services()
    
    def _initialize_services(self):
        """Initialize honeypot services"""
        for port, service_type in HONEYPOT_PORTS.items():
            self.services[port] = HoneypotService(service_type, port)
    
    def simulate_port_scan(self):
        """Simulate port scanning activity"""
        attacker_ips = [
            f"203.0.113.{random.randint(1, 255)}",
            f"198.51.100.{random.randint(1, 255)}",
            f"192.0.2.{random.randint(1, 255)}"
        ]
        
        for attacker_ip in attacker_ips:
            # Simulate scanning different port ranges
            ports = list(HONEYPOT_PORTS.keys())
            random.shuffle(ports)
            scanned_ports = ports[:random.randint(3, 8)]
            
            self.data_store.add_port_scan(attacker_ip, scanned_ports)
            
            for port in scanned_ports:
                attack_data = {
                    'source_ip': attacker_ip,
                    'target_port': port,
                    'service': HONEYPOT_PORTS.get(port, 'Unknown'),
                    'attack_type': 'Port Scan',
                    'details': f'Port scan probe on {HONEYPOT_PORTS.get(port, "Unknown")}'
                }
                self.data_store.add_attack(attack_data)
    
    def simulate_ssh_attacks(self):
        """Simulate SSH brute force attacks"""
        ssh_ips = [
            '203.0.113.45',
            '198.51.100.78',
            '192.0.2.123'
        ]
        
        common_credentials = [
            ('admin', 'admin'),
            ('root', '123456'),
            ('test', 'test'),
            ('admin', 'password'),
            ('root', 'root'),
            ('administrator', '123456'),
        ]
        
        for ip in ssh_ips:
            for username, password in common_credentials:
                success = random.random() < 0.1  # 10% success rate
                self.data_store.add_auth_attempt(ip, username, password, 'SSH', success)
                
                attack_data = {
                    'source_ip': ip,
                    'target_port': 22,
                    'service': 'SSH',
                    'attack_type': 'Brute Force',
                    'details': f'SSH login attempt: {username}/{password}',
                    'success': success
                }
                self.data_store.add_attack(attack_data)
    
    def simulate_http_attacks(self):
        """Simulate HTTP exploit attempts"""
        http_exploits = [
            {
                'path': '/admin.php',
                'payload': "' OR '1'='1",
                'vulnerability': 'SQL Injection'
            },
            {
                'path': '/search.php?q=test',
                'payload': '<script>alert("XSS")</script>',
                'vulnerability': 'XSS'
            },
            {
                'path': '/../../../etc/passwd',
                'payload': 'Directory Traversal Attempt',
                'vulnerability': 'Path Traversal'
            },
            {
                'path': '/wp-admin/install.php',
                'payload': 'WordPress Installation',
                'vulnerability': 'Known Vulnerable App'
            },
            {
                'path': '/shell.php',
                'payload': 'Webshell Upload Attempt',
                'vulnerability': 'File Upload'
            }
        ]
        
        http_ips = ['203.0.113.101', '198.51.100.202', '192.0.2.56']
        
        for ip in http_ips:
            for exploit in http_exploits:
                self.data_store.add_http_exploit(
                    ip,
                    exploit['path'],
                    exploit['payload'],
                    exploit['vulnerability']
                )
                
                attack_data = {
                    'source_ip': ip,
                    'target_port': 80,
                    'service': 'HTTP',
                    'attack_type': 'Exploit',
                    'details': f"{exploit['vulnerability']}: {exploit['path']}",
                    'vulnerability': exploit['vulnerability']
                }
                self.data_store.add_attack(attack_data)
    
    def simulate_ftp_attacks(self):
        """Simulate FTP attacks"""
        ftp_ip = '203.0.113.55'
        
        ftp_credentials = [
            ('anonymous', 'anonymous'),
            ('admin', 'admin'),
            ('ftp', 'ftp'),
        ]
        
        for username, password in ftp_credentials:
            success = random.random() < 0.15
            self.data_store.add_auth_attempt(ftp_ip, username, password, 'FTP', success)
            
            attack_data = {
                'source_ip': ftp_ip,
                'target_port': 21,
                'service': 'FTP',
                'attack_type': 'Brute Force',
                'details': f'FTP login: {username}/{password}',
                'success': success
            }
            self.data_store.add_attack(attack_data)
    
    def simulate_telnet_attacks(self):
        """Simulate Telnet attacks"""
        telnet_ip = '203.0.113.88'
        
        telnet_credentials = [
            ('root', '123456'),
            ('admin', 'admin'),
        ]
        
        for username, password in telnet_credentials:
            self.data_store.add_auth_attempt(telnet_ip, username, password, 'Telnet', False)
            
            attack_data = {
                'source_ip': telnet_ip,
                'target_port': 23,
                'service': 'Telnet',
                'attack_type': 'Brute Force',
                'details': f'Telnet login attempt: {username}',
                'success': False
            }
            self.data_store.add_attack(attack_data)
    
    def generate_all_attacks(self):
        """Generate all simulated attacks"""
        print("[*] Simulating honeypot attacks...")
        self.simulate_port_scan()
        self.simulate_ssh_attacks()
        self.simulate_http_attacks()
        self.simulate_ftp_attacks()
        self.simulate_telnet_attacks()
        print("[+] Attack simulation complete")

# Initialize simulator
simulator = HoneypotSimulator()
simulator.generate_all_attacks()

# Flask Routes
@app.route('/')
def index():
    """Main dashboard"""
    return render_template_string(DASHBOARD_HTML)

@app.route('/api/stats')
def get_stats():
    """Get threat statistics"""
    stats = data_store.get_stats()
    stats['last_updated'] = datetime.now().isoformat()
    return jsonify(stats)

@app.route('/api/attacks')
def get_attacks():
    """Get recent attacks"""
    limit = request.args.get('limit', 50, type=int)
    attacks = sorted(data_store.attacks, key=lambda x: x['timestamp'], reverse=True)[:limit]
    return jsonify(attacks)

@app.route('/api/auth-attempts')
def get_auth_attempts():
    """Get authentication attempts"""
    limit = request.args.get('limit', 50, type=int)
    attempts = sorted(data_store.auth_attempts, key=lambda x: x['timestamp'], reverse=True)[:limit]
    return jsonify(attempts)

@app.route('/api/http-exploits')
def get_http_exploits():
    """Get HTTP exploit attempts"""
    limit = request.args.get('limit', 50, type=int)
    exploits = sorted(data_store.http_exploits, key=lambda x: x['timestamp'], reverse=True)[:limit]
    return jsonify(exploits)

@app.route('/api/top-ips')
def get_top_ips():
    """Get top attacking IPs"""
    ip_counts = {}
    for attack in data_store.attacks:
        ip = attack.get('source_ip', 'Unknown')
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    return jsonify([{'ip': ip, 'count': count} for ip, count in top_ips])

@app.route('/api/top-credentials')
def get_top_credentials():
    """Get most commonly used credentials"""
    cred_counts = defaultdict(int)
    for attempt in data_store.auth_attempts:
        key = f"{attempt['username']}:{attempt['password']}"
        cred_counts[key] += 1
    
    top_creds = sorted(cred_counts.items(), key=lambda x: x[1], reverse=True)[:10]
    return jsonify([{'credential': cred, 'count': count} for cred, count in top_creds])

@app.route('/api/threat-report')
def get_threat_report():
    """Generate threat intelligence report"""
    report = {
        'generated_at': datetime.now().isoformat(),
        'summary': data_store.get_stats(),
        'top_attackers': [{'ip': ip, 'count': count} for ip, count in 
                         sorted([(ip, len(ports)) for ip, ports in data_store.port_scans.items()],
                               key=lambda x: x[1], reverse=True)[:5]],
        'vulnerabilities_exploited': list(set(e['vulnerability'] for e in data_store.http_exploits)),
        'services_targeted': list(HONEYPOT_PORTS.values()),
        'attack_timeline': {
            'port_scans': len(data_store.port_scans),
            'auth_attacks': len(data_store.auth_attempts),
            'http_exploits': len(data_store.http_exploits)
        }
    }
    return jsonify(report)

# HTML Dashboard Template
DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🍯 Honeypot - Threat Intelligence Dashboard</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%);
            color: #fff;
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1400px;
            margin: 0 auto;
        }
        
        header {
            background: rgba(0, 0, 0, 0.3);
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            border-left: 4px solid #ff6b6b;
            backdrop-filter: blur(10px);
        }
        
        h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .subtitle {
            color: #aaa;
            font-size: 1em;
        }
        
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        
        .stat-card {
            background: rgba(0, 0, 0, 0.4);
            padding: 20px;
            border-radius: 10px;
            border-left: 4px solid #ff6b6b;
            backdrop-filter: blur(10px);
            transition: transform 0.3s, border-color 0.3s;
        }
        
        .stat-card:hover {
            transform: translateY(-5px);
            border-color: #4ecdc4;
        }
        
        .stat-value {
            font-size: 2.5em;
            font-weight: bold;
            color: #4ecdc4;
            margin: 10px 0;
        }
        
        .stat-label {
            color: #aaa;
            font-size: 0.9em;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        .tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            border-bottom: 2px solid rgba(255, 255, 255, 0.1);
            overflow-x: auto;
        }
        
        .tab-button {
            padding: 12px 20px;
            background: transparent;
            color: #aaa;
            border: none;
            cursor: pointer;
            font-size: 1em;
            border-bottom: 2px solid transparent;
            transition: all 0.3s;
        }
        
        .tab-button.active {
            color: #4ecdc4;
            border-bottom-color: #4ecdc4;
        }
        
        .tab-button:hover {
            color: #fff;
        }
        
        .tab-content {
            display: none;
        }
        
        .tab-content.active {
            display: block;
        }
        
        .table-container {
            background: rgba(0, 0, 0, 0.4);
            border-radius: 10px;
            overflow: hidden;
            backdrop-filter: blur(10px);
            max-height: 500px;
            overflow-y: auto;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
        }
        
        th {
            background: rgba(0, 0, 0, 0.5);
            padding: 15px;
            text-align: left;
            color: #4ecdc4;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.85em;
            letter-spacing: 1px;
            position: sticky;
            top: 0;
        }
        
        td {
            padding: 12px 15px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }
        
        tr:hover {
            background: rgba(78, 205, 196, 0.1);
        }
        
        .ip-address {
            font-family: 'Courier New', monospace;
            color: #ff6b6b;
        }
        
        .badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.75em;
            font-weight: 600;
        }
        
        .badge.success {
            background: rgba(76, 175, 80, 0.2);
            color: #4caf50;
        }
        
        .badge.failed {
            background: rgba(244, 67, 54, 0.2);
            color: #f44336;
        }
        
        .badge.critical {
            background: rgba(255, 107, 107, 0.2);
            color: #ff6b6b;
        }
        
        .badge.medium {
            background: rgba(255, 193, 7, 0.2);
            color: #ffc107;
        }
        
        .chart-container {
            background: rgba(0, 0, 0, 0.4);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 20px;
            backdrop-filter: blur(10px);
        }
        
        .chart-bar {
            display: flex;
            align-items: center;
            margin: 15px 0;
        }
        
        .chart-label {
            width: 150px;
            color: #aaa;
            font-size: 0.9em;
        }
        
        .chart-bar-fill {
            flex: 1;
            height: 30px;
            background: linear-gradient(90deg, #ff6b6b, #ff8787);
            border-radius: 5px;
            margin: 0 15px;
            position: relative;
        }
        
        .chart-value {
            width: 50px;
            text-align: right;
            color: #4ecdc4;
            font-weight: bold;
        }
        
        .update-time {
            color: #aaa;
            font-size: 0.85em;
            margin-top: 15px;
        }
        
        .footer {
            background: rgba(0, 0, 0, 0.3);
            padding: 20px;
            border-radius: 10px;
            margin-top: 40px;
            text-align: center;
            color: #aaa;
            border-top: 1px solid rgba(255, 255, 255, 0.1);
        }
        
        .alert {
            background: rgba(255, 107, 107, 0.2);
            border-left: 4px solid #ff6b6b;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            color: #ff8787;
        }
        
        .loading {
            text-align: center;
            color: #aaa;
            padding: 20px;
        }
        
        .spinner {
            border: 3px solid rgba(255, 255, 255, 0.1);
            border-top: 3px solid #4ecdc4;
            border-radius: 50%;
            width: 30px;
            height: 30px;
            animation: spin 1s linear infinite;
            margin: 0 auto 10px;
        }
        
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        
        @media (max-width: 768px) {
            h1 {
                font-size: 1.8em;
            }
            
            .stats-grid {
                grid-template-columns: 1fr;
            }
            
            .table-container {
                max-height: 300px;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🍯 Honeypot Threat Intelligence Dashboard</h1>
            <p class="subtitle">Real-time attack monitoring and threat analysis</p>
        </header>
        
        <div class="alert">
            ⚠️ <strong>Active Threat Detection:</strong> Honeypot is actively monitoring and recording all unauthorized access attempts.
        </div>
        
        <div class="stats-grid" id="statsContainer">
            <div class="loading">
                <div class="spinner"></div>
                Loading threat intelligence...
            </div>
        </div>
        
        <div class="tabs">
            <button class="tab-button active" onclick="switchTab('attacks')">🔴 Recent Attacks</button>
            <button class="tab-button" onclick="switchTab('auth')">🔐 Auth Attempts</button>
            <button class="tab-button" onclick="switchTab('http')">🌐 HTTP Exploits</button>
            <button class="tab-button" onclick="switchTab('ips')">📊 Top Attackers</button>
            <button class="tab-button" onclick="switchTab('credentials')">🔑 Used Credentials</button>
            <button class="tab-button" onclick="switchTab('report')">📋 Threat Report</button>
        </div>
        
        <div id="attacks" class="tab-content active">
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>Source IP</th>
                            <th>Service</th>
                            <th>Port</th>
                            <th>Attack Type</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody id="attacksTable"></tbody>
                </table>
            </div>
            <div class="update-time">Last updated: <span id="attacksTime">--:--:--</span></div>
        </div>
        
        <div id="auth" class="tab-content">
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>Source IP</th>
                            <th>Service</th>
                            <th>Username</th>
                            <th>Password</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody id="authTable"></tbody>
                </table>
            </div>
            <div class="update-time">Last updated: <span id="authTime">--:--:--</span></div>
        </div>
        
        <div id="http" class="tab-content">
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>Source IP</th>
                            <th>Path</th>
                            <th>Vulnerability</th>
                            <th>Payload</th>
                        </tr>
                    </thead>
                    <tbody id="httpTable"></tbody>
                </table>
            </div>
            <div class="update-time">Last updated: <span id="httpTime">--:--:--</span></div>
        </div>
        
        <div id="ips" class="tab-content">
            <div class="chart-container" id="ipsChart"></div>
            <div class="update-time">Last updated: <span id="ipsTime">--:--:--</span></div>
        </div>
        
        <div id="credentials" class="tab-content">
            <div class="chart-container" id="credentialsChart"></div>
            <div class="update-time">Last updated: <span id="credsTime">--:--:--</span></div>
        </div>
        
        <div id="report" class="tab-content">
            <div id="reportContainer" style="color: #aaa;"></div>
            <div class="update-time">Last updated: <span id="reportTime">--:--:--</span></div>
        </div>
    </div>
    
    <footer class="footer">
        <p>🔒 Honeypot Security System | Monitoring and Defense</p>
        <p>Real-time threat intelligence capturing attack patterns and techniques</p>
    </footer>
    
    <script>
        const API_BASE = '/api';
        
        function switchTab(tabName) {
            // Hide all tabs
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            document.querySelectorAll('.tab-button').forEach(btn => {
                btn.classList.remove('active');
            });
            
            // Show selected tab
            document.getElementById(tabName).classList.add('active');
            event.target.classList.add('active');
            
            // Load data for selected tab
            loadTabData(tabName);
        }
        
        async function loadStats() {
            try {
                const response = await fetch(`${API_BASE}/stats`);
                const stats = await response.json();
                
                const statsHTML = `
                    <div class="stat-card">
                        <div class="stat-label">Total Attacks</div>
                        <div class="stat-value">${stats.total_attacks}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Unique Attackers</div>
                        <div class="stat-value">${stats.unique_attackers}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Auth Attempts</div>
                        <div class="stat-value">${stats.auth_attempts}</div>
                        <div style="color: #888; font-size: 0.8em; margin-top: 10px;">
                            ✓ ${stats.successful_auth} | ✗ ${stats.failed_auth}
                        </div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">HTTP Exploits</div>
                        <div class="stat-value">${stats.http_exploits}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Port Scans</div>
                        <div class="stat-value">${stats.port_scans}</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-label">Unique Credentials</div>
                        <div class="stat-value">${stats.top_payload_count}</div>
                    </div>
                `;
                
                document.getElementById('statsContainer').innerHTML = statsHTML;
            } catch (error) {
                console.error('Error loading stats:', error);
            }
        }
        
        async function loadTabData(tabName) {
            switch(tabName) {
                case 'attacks':
                    await loadAttacks();
                    break;
                case 'auth':
                    await loadAuthAttempts();
                    break;
                case 'http':
                    await loadHTTPExploits();
                    break;
                case 'ips':
                    await loadTopIPs();
                    break;
                case 'credentials':
                    await loadTopCredentials();
                    break;
                case 'report':
                    await loadThreatReport();
                    break;
            }
        }
        
        async function loadAttacks() {
            try {
                const response = await fetch(`${API_BASE}/attacks?limit=50`);
                const attacks = await response.json();
                
                let html = '';
                attacks.forEach(attack => {
                    const time = new Date(attack.timestamp).toLocaleTimeString();
                    html += `
                        <tr>
                            <td>${time}</td>
                            <td class="ip-address">${attack.source_ip}</td>
                            <td>${attack.service}</td>
                            <td>${attack.target_port}</td>
                            <td><span class="badge critical">${attack.attack_type}</span></td>
                            <td>${attack.details}</td>
                        </tr>
                    `;
                });
                
                document.getElementById('attacksTable').innerHTML = html;
                document.getElementById('attacksTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading attacks:', error);
            }
        }
        
        async function loadAuthAttempts() {
            try {
                const response = await fetch(`${API_BASE}/auth-attempts?limit=50`);
                const attempts = await response.json();
                
                let html = '';
                attempts.forEach(attempt => {
                    const time = new Date(attempt.timestamp).toLocaleTimeString();
                    const badge = attempt.success ? 'success' : 'failed';
                    const status = attempt.success ? '✓ Success' : '✗ Failed';
                    html += `
                        <tr>
                            <td>${time}</td>
                            <td class="ip-address">${attempt.source_ip}</td>
                            <td>${attempt.service}</td>
                            <td>${attempt.username}</td>
                            <td><code>${attempt.password}</code></td>
                            <td><span class="badge ${badge}">${status}</span></td>
                        </tr>
                    `;
                });
                
                document.getElementById('authTable').innerHTML = html;
                document.getElementById('authTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading auth attempts:', error);
            }
        }
        
        async function loadHTTPExploits() {
            try {
                const response = await fetch(`${API_BASE}/http-exploits?limit=50`);
                const exploits = await response.json();
                
                let html = '';
                exploits.forEach(exploit => {
                    const time = new Date(exploit.timestamp).toLocaleTimeString();
                    html += `
                        <tr>
                            <td>${time}</td>
                            <td class="ip-address">${exploit.source_ip}</td>
                            <td><code>${exploit.path}</code></td>
                            <td><span class="badge medium">${exploit.vulnerability}</span></td>
                            <td>${exploit.payload.substring(0, 50)}...</td>
                        </tr>
                    `;
                });
                
                document.getElementById('httpTable').innerHTML = html;
                document.getElementById('httpTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading HTTP exploits:', error);
            }
        }
        
        async function loadTopIPs() {
            try {
                const response = await fetch(`${API_BASE}/top-ips`);
                const ips = await response.json();
                
                const maxCount = Math.max(...ips.map(ip => ip.count));
                let html = '<h3 style="margin-bottom: 20px; color: #4ecdc4;">Attack Distribution by IP</h3>';
                
                ips.forEach(item => {
                    const percentage = (item.count / maxCount) * 100;
                    html += `
                        <div class="chart-bar">
                            <div class="chart-label">${item.ip}</div>
                            <div class="chart-bar-fill" style="width: ${percentage}%;"></div>
                            <div class="chart-value">${item.count}</div>
                        </div>
                    `;
                });
                
                document.getElementById('ipsChart').innerHTML = html;
                document.getElementById('ipsTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading IPs:', error);
            }
        }
        
        async function loadTopCredentials() {
            try {
                const response = await fetch(`${API_BASE}/top-credentials`);
                const credentials = await response.json();
                
                const maxCount = Math.max(...credentials.map(c => c.count));
                let html = '<h3 style="margin-bottom: 20px; color: #4ecdc4;">Most Used Credentials</h3>';
                
                credentials.forEach(item => {
                    const percentage = (item.count / maxCount) * 100;
                    html += `
                        <div class="chart-bar">
                            <div class="chart-label">${item.credential}</div>
                            <div class="chart-bar-fill" style="width: ${percentage}%;"></div>
                            <div class="chart-value">${item.count}</div>
                        </div>
                    `;
                });
                
                document.getElementById('credentialsChart').innerHTML = html;
                document.getElementById('credsTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading credentials:', error);
            }
        }
        
        async function loadThreatReport() {
            try {
                const response = await fetch(`${API_BASE}/threat-report`);
                const report = await response.json();
                
                const summary = report.summary;
                const topAttackers = report.top_attackers;
                const vulnerabilities = report.vulnerabilities_exploited;
                
                let html = `
                    <div style="background: rgba(0, 0, 0, 0.4); padding: 20px; border-radius: 10px; backdrop-filter: blur(10px);">
                        <h3 style="color: #4ecdc4; margin-bottom: 15px;">📊 Threat Intelligence Report</h3>
                        
                        <h4 style="color: #aaa; margin-top: 20px; margin-bottom: 10px;">Summary Metrics</h4>
                        <ul style="list-style: none;">
                            <li>✓ Total Attacks: <strong>${summary.total_attacks}</strong></li>
                            <li>✓ Unique Attackers: <strong>${summary.unique_attackers}</strong></li>
                            <li>✓ Auth Attempts: <strong>${summary.auth_attempts}</strong></li>
                            <li>✓ HTTP Exploits: <strong>${summary.http_exploits}</strong></li>
                            <li>✓ Port Scans: <strong>${summary.port_scans}</strong></li>
                        </ul>
                        
                        <h4 style="color: #aaa; margin-top: 20px; margin-bottom: 10px;">Top Attacking IPs</h4>
                        <ul style="list-style: none;">
                            ${topAttackers.map(ip => `
                                <li>• <span class="ip-address">${ip.ip}</span> (${ip.count} attacks)</li>
                            `).join('')}
                        </ul>
                        
                        <h4 style="color: #aaa; margin-top: 20px; margin-bottom: 10px;">Vulnerabilities Exploited</h4>
                        <div>
                            ${vulnerabilities.map(vuln => `
                                <span class="badge medium" style="margin: 5px 5px 5px 0;">${vuln}</span>
                            `).join('')}
                        </div>
                        
                        <h4 style="color: #aaa; margin-top: 20px; margin-bottom: 10px;">Attack Timeline</h4>
                        <ul style="list-style: none;">
                            <li>• Port Scans: ${report.attack_timeline.port_scans}</li>
                            <li>• Auth Attacks: ${report.attack_timeline.auth_attacks}</li>
                            <li>• HTTP Exploits: ${report.attack_timeline.http_exploits}</li>
                        </ul>
                    </div>
                `;
                
                document.getElementById('reportContainer').innerHTML = html;
                document.getElementById('reportTime').textContent = new Date().toLocaleTimeString();
            } catch (error) {
                console.error('Error loading report:', error);
            }
        }
        
        // Auto-refresh every 10 seconds
        setInterval(loadStats, 10000);
        
        // Initial load
        loadStats();
        loadAttacks();
    </script>
</body>
</html>
'''

if __name__ == '__main__':
    print("\n" + "="*80)
    print("HONEYPOT THREAT INTELLIGENCE DASHBOARD")
    print("="*80)
    print("[*] Starting honeypot service...")
    print("[*] Web dashboard: http://localhost:5000")
    print("[*] Simulated services: " + ", ".join(HONEYPOT_PORTS.values()))
    print("[*] Monitoring for attacks...")
    print("="*80 + "\n")
    
    app.run(debug=False, host='127.0.0.1', port=5000)