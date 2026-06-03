"""
=============================================================
  PROJECT 3: Network Traffic Analysis
  Tools: Python stdlib (socket, struct, threading, logging)
  Covers: Raw packet parsing, port scanning, anomaly detection,
          protocol identification, traffic statistics
=============================================================
NOTE: Raw socket capture requires root/admin privileges.
      The demo mode simulates realistic packet data without
      requiring elevated permissions.
=============================================================
"""

import socket
import struct
import threading
import time
import random
import ipaddress
import logging
import json
import datetime
import collections
import sys
from dataclasses import dataclass, field, asdict
from typing import Optional


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("NetAnalyzer")


# ─────────────────────────────────────────────
#  DATA STRUCTURES
# ─────────────────────────────────────────────

@dataclass
class Packet:
    timestamp:   float
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    protocol:    str          # TCP / UDP / ICMP / OTHER
    size:        int          # bytes
    flags:       str = ""     # TCP flags: SYN, ACK, FIN, RST, etc.
    payload_hex: str = ""

    @property
    def service(self) -> str:
        """Guess service from well-known ports."""
        port_map = {
            20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
            25: "SMTP",  53: "DNS",  67: "DHCP", 68: "DHCP",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
            445: "SMB",  993: "IMAPS", 995: "POP3S",
            3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
            27017: "MongoDB", 3389: "RDP", 8080: "HTTP-ALT",
        }
        return port_map.get(self.dst_port, port_map.get(self.src_port, "UNKNOWN"))


@dataclass
class TrafficStats:
    total_packets: int = 0
    total_bytes: int = 0
    protocol_counts: dict = field(default_factory=dict)
    src_ip_counts:   dict = field(default_factory=dict)
    dst_port_counts: dict = field(default_factory=dict)
    service_counts:  dict = field(default_factory=dict)
    flags_counts:    dict = field(default_factory=dict)
    start_time:      float = field(default_factory=time.time)

    def update(self, pkt: Packet):
        self.total_packets += 1
        self.total_bytes   += pkt.size
        self.protocol_counts[pkt.protocol] = self.protocol_counts.get(pkt.protocol, 0) + 1
        self.src_ip_counts[pkt.src_ip]     = self.src_ip_counts.get(pkt.src_ip, 0) + 1
        self.dst_port_counts[pkt.dst_port] = self.dst_port_counts.get(pkt.dst_port, 0) + 1
        svc = pkt.service
        self.service_counts[svc] = self.service_counts.get(svc, 0) + 1
        if pkt.flags:
            self.flags_counts[pkt.flags] = self.flags_counts.get(pkt.flags, 0) + 1

    @property
    def duration(self) -> float:
        return time.time() - self.start_time

    @property
    def pps(self) -> float:
        d = self.duration
        return self.total_packets / d if d > 0 else 0

    def top_n(self, d: dict, n: int = 5) -> list:
        return sorted(d.items(), key=lambda x: x[1], reverse=True)[:n]


# ─────────────────────────────────────────────
#  PACKET GENERATOR (Simulation)
# ─────────────────────────────────────────────

class SimulatedPacketGenerator:
    """
    Generates realistic simulated packets including normal
    traffic and injected attack patterns.
    """

    NORMAL_SERVICES = [
        (80,  "HTTP",  "TCP", "ACK"),
        (443, "HTTPS", "TCP", "ACK"),
        (53,  "DNS",   "UDP", ""),
        (22,  "SSH",   "TCP", "ACK"),
        (25,  "SMTP",  "TCP", "ACK"),
    ]

    ATTACK_PATTERNS = [
        "port_scan",
        "syn_flood",
        "dns_amplification",
        "brute_force_ssh",
    ]

    def __init__(self):
        self.running = False
        self.packets: list[Packet] = []
        self._lock = threading.Lock()
        self._attack_scheduled: list[str] = []

    def _random_ip(self, private: bool = True) -> str:
        if private:
            subnets = ["192.168.1.", "10.0.0.", "172.16.0."]
            return random.choice(subnets) + str(random.randint(1, 254))
        octets = [str(random.randint(1, 254)) for _ in range(4)]
        return ".".join(octets)

    def _make_normal_packet(self) -> Packet:
        src = self._random_ip(private=True)
        dst = self._random_ip(private=random.random() > 0.3)
        port, _, proto, flags = random.choice(self.NORMAL_SERVICES)
        src_port = random.randint(1024, 65535)
        return Packet(
            timestamp=time.time(), src_ip=src, dst_ip=dst,
            src_port=src_port, dst_port=port, protocol=proto,
            size=random.randint(64, 1500), flags=flags,
            payload_hex="%08x" % random.randint(0, 0xFFFFFFFF),
        )

    def inject_attack(self, attack_type: str):
        with self._lock:
            self._attack_scheduled.append(attack_type)

    def _make_attack_packets(self, attack_type: str) -> list[Packet]:
        pkts = []
        attacker_ip = self._random_ip(private=False)
        victim_ip   = "192.168.1.100"
        now = time.time()

        if attack_type == "port_scan":
            # Sequential port sweep
            for port in range(20, 100):
                pkts.append(Packet(
                    timestamp=now, src_ip=attacker_ip, dst_ip=victim_ip,
                    src_port=random.randint(1024, 65535), dst_port=port,
                    protocol="TCP", size=60, flags="SYN",
                ))

        elif attack_type == "syn_flood":
            # Massive SYN flood on port 80
            for _ in range(200):
                pkts.append(Packet(
                    timestamp=now,
                    src_ip=self._random_ip(private=False),   # spoofed IPs
                    dst_ip=victim_ip,
                    src_port=random.randint(1024, 65535), dst_port=80,
                    protocol="TCP", size=60, flags="SYN",
                ))

        elif attack_type == "dns_amplification":
            for _ in range(50):
                pkts.append(Packet(
                    timestamp=now,
                    src_ip=self._random_ip(private=False),
                    dst_ip=victim_ip,
                    src_port=53, dst_port=random.randint(1024, 65535),
                    protocol="UDP", size=random.randint(512, 4096), flags="",
                ))

        elif attack_type == "brute_force_ssh":
            for _ in range(30):
                pkts.append(Packet(
                    timestamp=now,
                    src_ip=attacker_ip, dst_ip=victim_ip,
                    src_port=random.randint(1024, 65535), dst_port=22,
                    protocol="TCP", size=random.randint(64, 256), flags="ACK",
                ))
        return pkts

    def generate(self, count: int = 5) -> list[Packet]:
        batch = [self._make_normal_packet() for _ in range(count)]
        with self._lock:
            if self._attack_scheduled:
                attack = self._attack_scheduled.pop(0)
                batch.extend(self._make_attack_packets(attack))
        return batch


# ─────────────────────────────────────────────
#  ANOMALY DETECTOR
# ─────────────────────────────────────────────

class AnomalyDetector:
    """
    Rule-based intrusion detection inspired by Snort rules.
    Detects: port scans, SYN floods, DNS amplification, SSH brute-force.
    """

    def __init__(self):
        self.alerts: list[dict] = []
        # Sliding window counters (ip → deque of timestamps)
        self._syn_tracker:   dict[str, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=500))
        self._port_tracker:  dict[str, set] = collections.defaultdict(set)
        self._ssh_tracker:   dict[str, collections.deque] = collections.defaultdict(lambda: collections.deque(maxlen=100))
        self._dns_tracker:   dict[str, int] = collections.defaultdict(int)
        self._window = 10.0   # seconds

    def _alert(self, severity: str, rule: str, src: str, detail: str):
        a = {
            "time":     datetime.datetime.now().isoformat(timespec="seconds"),
            "severity": severity,
            "rule":     rule,
            "src_ip":   src,
            "detail":   detail,
        }
        self.alerts.append(a)
        icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
        log.warning(f"{icon} [{severity}] {rule} | src={src} | {detail}")

    def analyze(self, pkt: Packet):
        now = pkt.timestamp

        # Rule 1: SYN Flood — > 100 SYN packets from same IP in 10s
        if pkt.protocol == "TCP" and pkt.flags == "SYN":
            dq = self._syn_tracker[pkt.src_ip]
            dq.append(now)
            # Prune old entries
            while dq and now - dq[0] > self._window:
                dq.popleft()
            if len(dq) > 100:
                self._alert("HIGH", "SYN_FLOOD",
                            pkt.src_ip,
                            f"{len(dq)} SYN packets in {self._window}s → port {pkt.dst_port}")

        # Rule 2: Port Scan — same src hitting > 20 distinct ports
        if pkt.protocol == "TCP" and pkt.flags == "SYN":
            self._port_tracker[pkt.src_ip].add(pkt.dst_port)
            if len(self._port_tracker[pkt.src_ip]) > 20:
                self._alert("HIGH", "PORT_SCAN",
                            pkt.src_ip,
                            f"Scanning {len(self._port_tracker[pkt.src_ip])} ports")

        # Rule 3: SSH Brute-Force — > 10 SSH attempts in 10s
        if pkt.dst_port == 22:
            dq = self._ssh_tracker[pkt.src_ip]
            dq.append(now)
            while dq and now - dq[0] > self._window:
                dq.popleft()
            if len(dq) > 10:
                self._alert("HIGH", "SSH_BRUTE_FORCE",
                            pkt.src_ip,
                            f"{len(dq)} SSH attempts in {self._window}s")

        # Rule 4: DNS Amplification — large UDP from port 53
        if pkt.protocol == "UDP" and pkt.src_port == 53 and pkt.size > 512:
            self._dns_tracker[pkt.dst_ip] += 1
            if self._dns_tracker[pkt.dst_ip] > 20:
                self._alert("MEDIUM", "DNS_AMPLIFICATION",
                            pkt.src_ip,
                            f"Large DNS response ({pkt.size}B) to {pkt.dst_ip}")

        # Rule 5: Cleartext sensitive protocol
        if pkt.dst_port in (23, 21, 110):
            svc = {23: "TELNET", 21: "FTP", 110: "POP3"}.get(pkt.dst_port)
            self._alert("LOW", "CLEARTEXT_PROTOCOL",
                        pkt.src_ip,
                        f"{svc} used (unencrypted protocol)")


# ─────────────────────────────────────────────
#  REAL SNIFFER (requires root)
# ─────────────────────────────────────────────

class RealSniffer:
    """
    Actual raw socket packet sniffer.
    Parses Ethernet/IP/TCP/UDP headers from raw bytes.
    Requires root/admin on Linux/macOS.
    """

    @staticmethod
    def parse_ip_header(raw: bytes) -> Optional[dict]:
        if len(raw) < 20:
            return None
        ihl = (raw[0] & 0x0F) * 4
        proto_num = raw[9]
        src_ip = socket.inet_ntoa(raw[12:16])
        dst_ip = socket.inet_ntoa(raw[16:20])
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        return {
            "ihl": ihl,
            "protocol": proto_map.get(proto_num, f"OTHER({proto_num})"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "payload": raw[ihl:],
        }

    @staticmethod
    def parse_tcp_header(raw: bytes) -> Optional[dict]:
        if len(raw) < 20:
            return None
        src_port, dst_port = struct.unpack("!HH", raw[0:4])
        flags_byte = raw[13]
        flags = ""
        if flags_byte & 0x02: flags += "SYN "
        if flags_byte & 0x10: flags += "ACK "
        if flags_byte & 0x01: flags += "FIN "
        if flags_byte & 0x04: flags += "RST "
        if flags_byte & 0x08: flags += "PSH "
        return {"src_port": src_port, "dst_port": dst_port, "flags": flags.strip()}

    @staticmethod
    def parse_udp_header(raw: bytes) -> Optional[dict]:
        if len(raw) < 8:
            return None
        src_port, dst_port, length, _ = struct.unpack("!HHHH", raw[:8])
        return {"src_port": src_port, "dst_port": dst_port, "length": length}

    @classmethod
    def sniff(cls, packet_limit: int = 20, detector: AnomalyDetector = None):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        except PermissionError:
            print("  ⚠  Raw socket requires root privileges.")
            print("     Run with: sudo python3 project3_network_analyzer.py")
            return

        print(f"  Sniffing {packet_limit} packets on all interfaces...")
        count = 0
        while count < packet_limit:
            raw, addr = s.recvfrom(65535)
            ip = cls.parse_ip_header(raw)
            if not ip:
                continue
            src_port, dst_port, flags = 0, 0, ""
            if ip["protocol"] == "TCP":
                tcp = cls.parse_tcp_header(ip["payload"])
                if tcp:
                    src_port, dst_port, flags = tcp["src_port"], tcp["dst_port"], tcp["flags"]
            elif ip["protocol"] == "UDP":
                udp = cls.parse_udp_header(ip["payload"])
                if udp:
                    src_port, dst_port = udp["src_port"], udp["dst_port"]

            pkt = Packet(
                timestamp=time.time(), src_ip=ip["src_ip"], dst_ip=ip["dst_ip"],
                src_port=src_port, dst_port=dst_port, protocol=ip["protocol"],
                size=len(raw), flags=flags,
            )
            print(f"  [{pkt.protocol:4}] {pkt.src_ip}:{pkt.src_port} → "
                  f"{pkt.dst_ip}:{pkt.dst_port}  flags={pkt.flags or '-'}  {pkt.size}B  [{pkt.service}]")
            if detector:
                detector.analyze(pkt)
            count += 1
        s.close()


# ─────────────────────────────────────────────
#  ANALYZER (orchestrator)
# ─────────────────────────────────────────────

class NetworkAnalyzer:

    def __init__(self):
        self.stats    = TrafficStats()
        self.detector = AnomalyDetector()
        self.packets: list[Packet] = []

    def process(self, pkt: Packet):
        self.packets.append(pkt)
        self.stats.update(pkt)
        self.detector.analyze(pkt)

    def print_report(self):
        s = self.stats
        print("\n" + "=" * 60)
        print("  TRAFFIC ANALYSIS REPORT")
        print("=" * 60)
        print(f"  Duration      : {s.duration:.1f}s")
        print(f"  Total packets : {s.total_packets}")
        print(f"  Total bytes   : {s.total_bytes:,}")
        print(f"  Packets/sec   : {s.pps:.1f}")

        print("\n  Protocol breakdown:")
        for proto, cnt in s.top_n(s.protocol_counts):
            pct = cnt / s.total_packets * 100
            bar = "█" * int(pct / 2)
            print(f"    {proto:8} {cnt:5}  {pct:5.1f}%  {bar}")

        print("\n  Top source IPs:")
        for ip, cnt in s.top_n(s.src_ip_counts):
            print(f"    {ip:20} {cnt:5} packets")

        print("\n  Top destination ports / services:")
        for port, cnt in s.top_n(s.dst_port_counts):
            svc = {80:"HTTP",443:"HTTPS",53:"DNS",22:"SSH",25:"SMTP"}.get(port,"?")
            print(f"    {port:6} ({svc:8}) {cnt:5} packets")

        print(f"\n  Alerts generated: {len(self.detector.alerts)}")
        if self.detector.alerts:
            print("\n  Recent alerts:")
            for a in self.detector.alerts[-10:]:
                icon = {"HIGH":"🔴","MEDIUM":"🟡","LOW":"🟢"}.get(a["severity"],"⚪")
                print(f"    {icon} [{a['severity']:6}] {a['rule']:25} {a['src_ip']}")


# ─────────────────────────────────────────────
#  PORT SCANNER
# ─────────────────────────────────────────────

class PortScanner:
    """TCP connect scanner — educational only."""

    @staticmethod
    def scan(host: str, ports: list[int], timeout: float = 0.5) -> dict[int, bool]:
        results = {}
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    results[port] = True
            except (ConnectionRefusedError, OSError, TimeoutError):
                results[port] = False
        return results

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  PORT SCANNER (localhost)")
        print("=" * 60)
        common_ports = [21, 22, 25, 53, 80, 110, 143, 443, 3306, 5432, 8080, 8443]
        print(f"  Scanning localhost on {len(common_ports)} common ports...")
        results = PortScanner.scan("127.0.0.1", common_ports, timeout=0.3)
        open_ports = [p for p, s in results.items() if s]
        closed_ports = [p for p, s in results.items() if not s]
        print(f"  Open  : {open_ports if open_ports else 'none'}")
        print(f"  Closed: {len(closed_ports)} ports")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    print("╔══════════════════════════════════════════════════════════╗")
    print("║         PROJECT 3 — NETWORK TRAFFIC ANALYZER            ║")
    print("╚══════════════════════════════════════════════════════════╝")

    analyzer = NetworkAnalyzer()
    generator = SimulatedPacketGenerator()

    print("\n[Phase 1] Simulating normal traffic (200 packets)...")
    for _ in range(40):
        for pkt in generator.generate(5):
            analyzer.process(pkt)
        time.sleep(0.02)

    print("\n[Phase 2] Injecting attack traffic...")
    for attack in ["port_scan", "syn_flood", "dns_amplification", "brute_force_ssh"]:
        print(f"  → Injecting: {attack}")
        generator.inject_attack(attack)
        for pkt in generator.generate(3):
            analyzer.process(pkt)
        for pkt in generator.generate(50):
            analyzer.process(pkt)
        time.sleep(0.05)

    print("\n[Phase 3] More normal traffic (100 packets)...")
    for _ in range(20):
        for pkt in generator.generate(5):
            analyzer.process(pkt)
        time.sleep(0.01)

    analyzer.print_report()

    PortScanner.demonstrate()

    print("\n" + "=" * 60)
    print("  INTERACTIVE MODE")
    print("=" * 60)
    print("Options:")
    print("  1. Scan localhost ports")
    print("  2. Generate + analyze more packets")
    print("  3. Start real sniffer (requires root)")
    print("  4. Exit")

    while True:
        choice = input("\nChoice [1/2/3/4]: ").strip()
        if choice == "1":
            host = input("Host to scan [127.0.0.1]: ").strip() or "127.0.0.1"
            ports = list(range(1, 1025))
            print(f"Scanning {host} (ports 1-1024)...")
            results = PortScanner.scan(host, ports, timeout=0.3)
            open_ports = [p for p, s in results.items() if s]
            print(f"Open ports: {open_ports if open_ports else 'none found'}")
        elif choice == "2":
            for attack in ["syn_flood", "port_scan"]:
                generator.inject_attack(attack)
            for _ in range(10):
                for pkt in generator.generate(10):
                    analyzer.process(pkt)
            analyzer.print_report()
        elif choice == "3":
            RealSniffer.sniff(packet_limit=20, detector=analyzer.detector)
        elif choice == "4":
            print("Bye!")
            break


if __name__ == "__main__":
    main()