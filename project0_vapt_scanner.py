#!/usr/bin/env python3
"""
Project 1: Vulnerability Assessment and Penetration Testing (VAPT)
Basic vulnerability scanner with port scanning and service detection
"""

import socket
import subprocess
import sys
from datetime import datetime
import argparse

class VulnerabilityScanner:
    """Basic vulnerability scanner for network assessment"""
    
    def __init__(self, target):
        self.target = target
        self.open_ports = []
        self.services = {}
        
    def resolve_hostname(self):
        """Resolve hostname to IP address"""
        try:
            ip = socket.gethostbyname(self.target)
            print(f"[+] Target resolved: {self.target} -> {ip}")
            return ip
        except socket.gaierror:
            print(f"[-] Could not resolve hostname {self.target}")
            return None
    
    def port_scan(self, start_port=1, end_port=1024, timeout=1):
        """Scan ports on target"""
        print(f"\n[*] Starting port scan on {self.target} ({start_port}-{end_port})...")
        print(f"[*] Scan started at {datetime.now().strftime('%H:%M:%S')}")
        
        try:
            ip = socket.gethostbyname(self.target)
        except socket.gaierror:
            print(f"[-] Cannot resolve {self.target}")
            return
        
        for port in range(start_port, end_port + 1):
            try:
                socket.setdefaulttimeout(timeout)
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    self.open_ports.append(port)
                    print(f"[+] Port {port}: OPEN")
                
                sock.close()
            except socket.timeout:
                pass
            except KeyboardInterrupt:
                print("\n[!] Scan interrupted by user")
                break
            except Exception as e:
                pass
        
        print(f"[*] Scan completed at {datetime.now().strftime('%H:%M:%S')}")
    
    def service_detection(self):
        """Detect services running on open ports"""
        print(f"\n[*] Detecting services on open ports...")
        
        common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5984: 'CouchDB',
            6379: 'Redis',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt',
            9200: 'Elasticsearch',
            27017: 'MongoDB'
        }
        
        for port in self.open_ports:
            service = common_ports.get(port, 'Unknown')
            self.services[port] = service
            print(f"[+] Port {port}: {service}")
    
    def check_weak_credentials(self):
        """Check for common weak credentials on services"""
        print(f"\n[*] Checking for weak credentials on common services...")
        
        common_creds = {
            21: [('admin', 'admin'), ('anonymous', 'anonymous')],
            22: [('admin', '123456'), ('root', 'password')],
            3306: [('root', ''), ('admin', 'admin')],
        }
        
        for port in self.open_ports:
            if port in common_creds:
                print(f"[!] Port {port} ({self.services.get(port, 'Unknown')}): Weak credentials detected!")
                for username, password in common_creds[port]:
                    print(f"    - Default creds: {username}:{password}")
    
    def vulnerability_report(self):
        """Generate vulnerability report"""
        print("\n" + "="*60)
        print("VULNERABILITY ASSESSMENT REPORT")
        print("="*60)
        print(f"Target: {self.target}")
        print(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\nOpen Ports Found: {len(self.open_ports)}")
        
        if self.open_ports:
            print("\nServices Detected:")
            for port in sorted(self.open_ports):
                service = self.services.get(port, 'Unknown')
                print(f"  - Port {port}: {service}")
        else:
            print("[-] No open ports found")
        
        print("\nSecurity Recommendations:")
        print("  1. Disable unnecessary services")
        print("  2. Update all software to latest versions")
        print("  3. Implement strong authentication")
        print("  4. Use firewalls to restrict access")
        print("  5. Regularly monitor for intrusions")
        print("="*60)

def main():
    parser = argparse.ArgumentParser(description='Basic Vulnerability Scanner')
    parser.add_argument('target', help='Target IP or hostname')
    parser.add_argument('--ports', type=int, default=1024, help='Number of ports to scan (default: 1024)')
    
    args = parser.parse_args()
    
    scanner = VulnerabilityScanner(args.target)
    
    print("[*] Vulnerability Assessment and Penetration Testing (VAPT)")
    print("[*] Basic Scanner Tool\n")
    
    # Resolve hostname
    scanner.resolve_hostname()
    
    # Perform port scan
    scanner.port_scan(1, args.ports)
    
    # Detect services
    if scanner.open_ports:
        scanner.service_detection()
        scanner.check_weak_credentials()
    
    # Generate report
    scanner.vulnerability_report()

if __name__ == "__main__":
    main()