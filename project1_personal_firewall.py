#!/usr/bin/env python3
"""
Project 2: Building a Personal Firewall
Basic firewall that monitors and filters network traffic
"""

import socket
import struct
import textwrap
import sys
from collections import defaultdict
from datetime import datetime

class IPPacket:
    """Parse and analyze IP packets"""
    
    def __init__(self, data):
        self.version_header_length = data[0]
        self.version = self.version_header_length >> 4
        self.header_length = (self.version_header_length & 15) * 4
        self.ttl, self.proto, self.src, self.target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        self.src = self.format_ipv4_address(self.src)
        self.target = self.format_ipv4_address(self.target)
    
    @staticmethod
    def format_ipv4_address(bytes_addr):
        return '.'.join(map(str, bytes_addr))

class TCPSegment:
    """Parse TCP segments"""
    
    def __init__(self, data):
        (self.src_port, self.dest_port, self.sequence, self.acknowledgment,
         offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
        self.offset = (offset_reserved_flags >> 12) * 4
        self.flag_urg = (offset_reserved_flags & 32) != 0
        self.flag_ack = (offset_reserved_flags & 16) != 0
        self.flag_psh = (offset_reserved_flags & 8) != 0
        self.flag_rst = (offset_reserved_flags & 4) != 0
        self.flag_syn = (offset_reserved_flags & 2) != 0
        self.flag_fin = (offset_reserved_flags & 1) != 0

class UDPSegment:
    """Parse UDP segments"""
    
    def __init__(self, data):
        self.src_port, self.dest_port, self.size = struct.unpack('! H H 2x H', data[:8])

class PersonalFirewall:
    """Basic personal firewall with traffic filtering"""
    
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_ports = set()
        self.allowed_ips = set()
        self.traffic_log = []
        self.connection_count = defaultdict(int)
        
        # Default blocked ports (common dangerous ports)
        self.blocked_ports = {23, 69, 135, 139, 445, 1433, 3389}
        
        # Whitelist essential ports
        self.allowed_ports = {22, 53, 80, 443, 8080}
    
    def add_blocked_ip(self, ip):
        """Block traffic from specific IP"""
        self.blocked_ips.add(ip)
        print(f"[+] Blocked IP added: {ip}")
    
    def add_allowed_ip(self, ip):
        """Allow traffic from specific IP"""
        self.allowed_ips.add(ip)
        print(f"[+] Allowed IP added: {ip}")
    
    def is_traffic_allowed(self, src_ip, dest_port, protocol):
        """Check if traffic should be allowed"""
        
        # Check if IP is blacklisted
        if src_ip in self.blocked_ips:
            return False, "IP Blacklisted"
        
        # Check if IP is whitelisted
        if src_ip in self.allowed_ips:
            return True, "IP Whitelisted"
        
        # Check if port is blocked
        if dest_port in self.blocked_ports:
            return False, "Port Blocked"
        
        # Allow whitelisted ports
        if dest_port in self.allowed_ports:
            return True, "Port Allowed"
        
        # Default: block unknown traffic
        return False, "Not in Whitelist"
    
    def log_packet(self, src_ip, dest_ip, src_port, dest_port, protocol, action, reason):
        """Log packet information"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        log_entry = {
            'timestamp': timestamp,
            'src_ip': src_ip,
            'dest_ip': dest_ip,
            'src_port': src_port,
            'dest_port': dest_port,
            'protocol': protocol,
            'action': action,
            'reason': reason
        }
        self.traffic_log.append(log_entry)
        
        # Track connection attempts
        key = f"{src_ip}:{dest_port}"
        self.connection_count[key] += 1
        
        # Detect port scanning (multiple port attempts)
        if self.connection_count[key] > 5:
            print(f"[!] ALERT: Possible port scan from {src_ip}")
    
    def process_ipv4(self, data):
        """Process IPv4 packets"""
        packet = IPPacket(data)
        
        if packet.proto == 6:  # TCP
            self.process_tcp(packet, data[packet.header_length:])
        elif packet.proto == 17:  # UDP
            self.process_udp(packet, data[packet.header_length:])
    
    def process_tcp(self, packet, data):
        """Process TCP packets"""
        segment = TCPSegment(data)
        
        allowed, reason = self.is_traffic_allowed(
            packet.src, segment.dest_port, 'TCP'
        )
        
        action = "ALLOW" if allowed else "BLOCK"
        
        self.log_packet(
            packet.src, packet.target,
            segment.src_port, segment.dest_port,
            'TCP', action, reason
        )
        
        flags = []
        if segment.flag_syn:
            flags.append('SYN')
        if segment.flag_ack:
            flags.append('ACK')
        if segment.flag_fin:
            flags.append('FIN')
        if segment.flag_rst:
            flags.append('RST')
        
        flag_str = ','.join(flags) if flags else 'None'
        
        if not allowed:
            print(f"[BLOCKED] TCP: {packet.src}:{segment.src_port} -> "
                  f"{packet.target}:{segment.dest_port} | Flags: {flag_str} | Reason: {reason}")
    
    def process_udp(self, packet, data):
        """Process UDP packets"""
        segment = UDPSegment(data)
        
        allowed, reason = self.is_traffic_allowed(
            packet.src, segment.dest_port, 'UDP'
        )
        
        action = "ALLOW" if allowed else "BLOCK"
        
        self.log_packet(
            packet.src, packet.target,
            segment.src_port, segment.dest_port,
            'UDP', action, reason
        )
        
        if not allowed:
            print(f"[BLOCKED] UDP: {packet.src}:{segment.src_port} -> "
                  f"{packet.target}:{segment.dest_port} | Reason: {reason}")
    
    def display_firewall_status(self):
        """Display firewall configuration and statistics"""
        print("\n" + "="*70)
        print("PERSONAL FIREWALL STATUS")
        print("="*70)
        
        print("\n[BLOCKED PORTS]")
        for port in sorted(self.blocked_ports):
            print(f"  - Port {port}")
        
        print("\n[ALLOWED PORTS]")
        for port in sorted(self.allowed_ports):
            print(f"  - Port {port}")
        
        print("\n[BLOCKED IPs]")
        if self.blocked_ips:
            for ip in self.blocked_ips:
                print(f"  - {ip}")
        else:
            print("  - None")
        
        print("\n[ALLOWED IPs]")
        if self.allowed_ips:
            for ip in self.allowed_ips:
                print(f"  - {ip}")
        else:
            print("  - None")
        
        print("\n[TRAFFIC STATISTICS]")
        print(f"  - Total packets logged: {len(self.traffic_log)}")
        
        if self.traffic_log:
            blocked = sum(1 for log in self.traffic_log if log['action'] == 'BLOCK')
            allowed = sum(1 for log in self.traffic_log if log['action'] == 'ALLOW')
            print(f"  - Blocked: {blocked}")
            print(f"  - Allowed: {allowed}")
        
        print("="*70)
    
    def display_recent_logs(self, count=10):
        """Display recent firewall logs"""
        print("\n" + "="*70)
        print(f"RECENT FIREWALL LOGS (Last {count})")
        print("="*70)
        
        recent_logs = self.traffic_log[-count:]
        for log in recent_logs:
            print(f"{log['timestamp']} | {log['action']:6} | {log['src_ip']:15} "
                  f":{log['src_port']:5} -> {log['dest_port']:5} | {log['reason']}")
        print("="*70)

def simulate_firewall():
    """Simulate firewall with test packets"""
    firewall = PersonalFirewall()
    
    print("[*] Personal Firewall - Simulation Mode")
    print("[*] Processing simulated network packets...\n")
    
    # Simulate some test packets
    test_packets = [
        ('192.168.1.100', 8080, 443, 'TCP', 'Normal HTTPS traffic'),
        ('192.168.1.101', 12345, 80, 'TCP', 'HTTP request'),
        ('192.168.1.102', 54321, 23, 'TCP', 'Telnet attempt (blocked)'),
        ('192.168.1.103', 23456, 3389, 'TCP', 'RDP attempt (blocked)'),
        ('192.168.1.104', 34567, 22, 'TCP', 'SSH connection'),
        ('192.168.1.105', 45678, 445, 'TCP', 'SMB attempt (blocked)'),
        ('10.0.0.50', 5000, 53, 'UDP', 'DNS query'),
    ]
    
    for src_ip, src_port, dest_port, protocol, description in test_packets:
        print(f"[*] Processing: {description}")
        
        allowed, reason = firewall.is_traffic_allowed(src_ip, dest_port, protocol)
        action = "ALLOW" if allowed else "BLOCK"
        
        firewall.log_packet(src_ip, '192.168.1.1', src_port, dest_port, protocol, action, reason)
        
        if allowed:
            print(f"    [ALLOWED] {protocol}: {src_ip}:{src_port} -> 192.168.1.1:{dest_port}\n")
        else:
            print(f"    [BLOCKED] {protocol}: {src_ip}:{src_port} -> 192.168.1.1:{dest_port} ({reason})\n")
    
    # Add custom rules
    firewall.add_blocked_ip('192.168.1.200')
    firewall.add_allowed_ip('10.0.0.0')
    
    # Display firewall status
    firewall.display_firewall_status()
    firewall.display_recent_logs(15)

if __name__ == "__main__":
    simulate_firewall()