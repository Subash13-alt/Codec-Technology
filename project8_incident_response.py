#!/usr/bin/env python3
"""
Project 06: Incident Response Playbook
Create and track security incidents with severity ratings and automated response playbooks
"""

import json
from datetime import datetime, timedelta
from enum import Enum
from typing import List, Dict, Optional
import uuid

# Severity and Status Enums
class Severity(Enum):
    """Incident severity levels"""
    P4 = 4  # Low
    P3 = 3  # Medium
    P2 = 2  # High
    P1 = 1  # Critical

class Status(Enum):
    """Incident status"""
    NEW = "New"
    ACKNOWLEDGED = "Acknowledged"
    IN_PROGRESS = "In Progress"
    CONTAINED = "Contained"
    ERADICATED = "Eradicated"
    RECOVERED = "Recovered"
    CLOSED = "Closed"

class IncidentType(Enum):
    """Types of security incidents"""
    MALWARE = "Malware"
    DATA_BREACH = "Data Breach"
    DDOS = "DDoS Attack"
    RANSOMWARE = "Ransomware"
    UNAUTHORIZED_ACCESS = "Unauthorized Access"
    DATA_EXFILTRATION = "Data Exfiltration"
    PRIVILEGE_ESCALATION = "Privilege Escalation"

# Playbook Procedures
class PlaybookProcedure:
    """Base class for incident response playbooks"""
    
    def __init__(self, incident_type: str):
        self.incident_type = incident_type
        self.steps = []
        self.containment_steps = []
        self.eradication_steps = []
        self.recovery_steps = []
        self.communication_template = ""
    
    def get_next_step(self, current_status: str) -> Optional[Dict]:
        """Get next recommended action based on status"""
        pass

class MalwarePlaybook(PlaybookProcedure):
    """Malware incident response playbook"""
    
    def __init__(self):
        super().__init__(IncidentType.MALWARE.value)
        self.containment_steps = [
            {
                "step": 1,
                "phase": "Containment",
                "action": "Isolate affected systems from network",
                "details": "Disconnect infected machines from network immediately to prevent spread",
                "tools": ["Network isolation", "Firewall rules"],
                "priority": "Critical",
                "estimated_time": "15 minutes"
            },
            {
                "step": 2,
                "phase": "Containment",
                "action": "Preserve evidence and logs",
                "details": "Capture memory dumps, disk images, and system logs before cleanup",
                "tools": ["WinDbg", "dd", "FTK Imager"],
                "priority": "Critical",
                "estimated_time": "30 minutes"
            },
            {
                "step": 3,
                "phase": "Containment",
                "action": "Block malware signatures",
                "details": "Update antivirus signatures and block known IoCs in firewalls",
                "tools": ["Antivirus", "IDS/IPS", "Firewall"],
                "priority": "High",
                "estimated_time": "20 minutes"
            },
            {
                "step": 4,
                "phase": "Containment",
                "action": "Block C&C communications",
                "details": "Block malware command and control servers at firewall",
                "tools": ["Firewall", "DNS filtering"],
                "priority": "High",
                "estimated_time": "15 minutes"
            }
        ]
        
        self.eradication_steps = [
            {
                "step": 1,
                "phase": "Eradication",
                "action": "Scan all systems for malware",
                "details": "Run comprehensive malware scans on all endpoints using updated definitions",
                "tools": ["Antivirus", "Malwarebytes", "YARA"],
                "priority": "Critical",
                "estimated_time": "2-4 hours"
            },
            {
                "step": 2,
                "phase": "Eradication",
                "action": "Remove malware files and registry entries",
                "details": "Delete malware files and clean registry/system configurations",
                "tools": ["Antivirus", "Manual removal", "Registry cleaner"],
                "priority": "Critical",
                "estimated_time": "1-2 hours"
            },
            {
                "step": 3,
                "phase": "Eradication",
                "action": "Patch vulnerabilities",
                "details": "Apply security patches to address exploited vulnerabilities",
                "tools": ["Patch management", "WSUS"],
                "priority": "High",
                "estimated_time": "1 hour"
            },
            {
                "step": 4,
                "phase": "Eradication",
                "action": "Reset credentials",
                "details": "Reset all passwords for potentially compromised accounts",
                "tools": ["Active Directory", "IAM"],
                "priority": "High",
                "estimated_time": "30 minutes"
            }
        ]
        
        self.recovery_steps = [
            {
                "step": 1,
                "phase": "Recovery",
                "action": "Verify malware removal",
                "details": "Perform clean scans to confirm malware has been completely removed",
                "tools": ["Antivirus", "EDR", "YARA"],
                "priority": "Critical",
                "estimated_time": "2 hours"
            },
            {
                "step": 2,
                "phase": "Recovery",
                "action": "Restore systems from clean backups",
                "details": "Restore from verified clean backup if in-place cleaning unsuccessful",
                "tools": ["Backup restore", "Imaging"],
                "priority": "High",
                "estimated_time": "2-4 hours"
            },
            {
                "step": 3,
                "phase": "Recovery",
                "action": "Reconnect systems to network",
                "details": "Gradually bring systems back online after verification",
                "tools": ["Network management"],
                "priority": "High",
                "estimated_time": "30 minutes"
            },
            {
                "step": 4,
                "phase": "Recovery",
                "action": "Monitor for re-infection",
                "details": "Monitor systems closely for signs of re-infection",
                "tools": ["EDR", "IDS", "SIEM"],
                "priority": "High",
                "estimated_time": "Ongoing"
            }
        ]
        
        self.communication_template = """
MALWARE INCIDENT NOTIFICATION
==============================
Incident ID: {incident_id}
Severity: {severity}
Time Detected: {time_detected}
Affected Systems: {affected_count}

IMMEDIATE ACTIONS TAKEN:
- Isolated affected systems
- Preserved forensic evidence
- Updated security signatures

NEXT STEPS:
- Comprehensive malware scanning
- Malware removal/system restoration
- Credential reset
- Security updates

Estimated Timeline: 4-6 hours for containment
"""

class DataBreachPlaybook(PlaybookProcedure):
    """Data breach incident response playbook"""
    
    def __init__(self):
        super().__init__(IncidentType.DATA_BREACH.value)
        self.containment_steps = [
            {
                "step": 1,
                "phase": "Containment",
                "action": "Stop data exfiltration",
                "details": "Block suspicious network connections and disable unauthorized access",
                "tools": ["Firewall", "Endpoint isolation"],
                "priority": "Critical",
                "estimated_time": "10 minutes"
            },
            {
                "step": 2,
                "phase": "Containment",
                "action": "Identify compromised accounts",
                "details": "Identify which user accounts were used to access data",
                "tools": ["SIEM", "Log analysis"],
                "priority": "Critical",
                "estimated_time": "30 minutes"
            },
            {
                "step": 3,
                "phase": "Containment",
                "action": "Disable compromised accounts",
                "details": "Immediately disable accounts used in breach",
                "tools": ["Active Directory", "IAM"],
                "priority": "Critical",
                "estimated_time": "15 minutes"
            },
            {
                "step": 4,
                "phase": "Containment",
                "action": "Identify data accessed",
                "details": "Determine what specific data was accessed or exfiltrated",
                "tools": ["Database audit logs", "DLP", "Log analysis"],
                "priority": "High",
                "estimated_time": "1-2 hours"
            }
        ]
        
        self.eradication_steps = [
            {
                "step": 1,
                "phase": "Eradication",
                "action": "Find unauthorized access method",
                "details": "Identify how attacker gained access (vulnerability, credentials, insider)",
                "tools": ["Forensics", "Log analysis", "Penetration testing"],
                "priority": "Critical",
                "estimated_time": "2-4 hours"
            },
            {
                "step": 2,
                "phase": "Eradication",
                "action": "Close access vector",
                "details": "Patch vulnerability, revoke credentials, or implement controls",
                "tools": ["Patch management", "IAM", "Firewall"],
                "priority": "Critical",
                "estimated_time": "1 hour"
            },
            {
                "step": 3,
                "phase": "Eradication",
                "action": "Verify all unauthorized access removed",
                "details": "Ensure all attacker access points are completely eliminated",
                "tools": ["Log analysis", "Access review"],
                "priority": "High",
                "estimated_time": "2 hours"
            },
            {
                "step": 4,
                "phase": "Eradication",
                "action": "Reset sensitive credentials",
                "details": "Reset passwords for all administrative and sensitive accounts",
                "tools": ["Active Directory", "IAM"],
                "priority": "High",
                "estimated_time": "1 hour"
            }
        ]
        
        self.recovery_steps = [
            {
                "step": 1,
                "phase": "Recovery",
                "action": "Notify affected individuals",
                "details": "Send breach notification to individuals whose data was exposed",
                "tools": ["Email system", "Legal", "Communications"],
                "priority": "Critical",
                "estimated_time": "2 hours"
            },
            {
                "step": 2,
                "phase": "Recovery",
                "action": "Notify regulatory authorities",
                "details": "File required reports with relevant regulatory agencies",
                "tools": ["Legal", "Compliance"],
                "priority": "Critical",
                "estimated_time": "24 hours"
            },
            {
                "step": 3,
                "phase": "Recovery",
                "action": "Re-enable access for authorized users",
                "details": "Restore access for legitimate users after verification",
                "tools": ["Active Directory", "IAM"],
                "priority": "High",
                "estimated_time": "1 hour"
            },
            {
                "step": 4,
                "phase": "Recovery",
                "action": "Offer credit monitoring",
                "details": "Provide credit monitoring and identity theft protection services",
                "tools": ["Third-party services"],
                "priority": "High",
                "estimated_time": "Ongoing"
            }
        ]

class DDoSPlaybook(PlaybookProcedure):
    """DDoS attack incident response playbook"""
    
    def __init__(self):
        super().__init__(IncidentType.DDOS.value)
        self.containment_steps = [
            {
                "step": 1,
                "phase": "Containment",
                "action": "Activate DDoS mitigation",
                "details": "Enable DDoS protection services and rate limiting",
                "tools": ["DDoS mitigation", "CDN", "WAF"],
                "priority": "Critical",
                "estimated_time": "5 minutes"
            },
            {
                "step": 2,
                "phase": "Containment",
                "action": "Identify attack vectors",
                "details": "Determine attack type (volumetric, protocol, application)",
                "tools": ["NetFlow", "Traffic analysis", "IDS"],
                "priority": "Critical",
                "estimated_time": "15 minutes"
            },
            {
                "step": 3,
                "phase": "Containment",
                "action": "Block malicious traffic sources",
                "details": "Implement firewall rules to block attack traffic",
                "tools": ["Firewall", "BGP filtering"],
                "priority": "High",
                "estimated_time": "20 minutes"
            },
            {
                "step": 4,
                "phase": "Containment",
                "action": "Scale infrastructure",
                "details": "Increase bandwidth and server capacity to handle load",
                "tools": ["Cloud scaling", "Load balancing"],
                "priority": "High",
                "estimated_time": "10-30 minutes"
            }
        ]
        
        self.eradication_steps = [
            {
                "step": 1,
                "phase": "Eradication",
                "action": "Analyze attack patterns",
                "details": "Identify attack signatures and source patterns",
                "tools": ["Traffic analysis", "Threat intelligence"],
                "priority": "High",
                "estimated_time": "1 hour"
            },
            {
                "step": 2,
                "phase": "Eradication",
                "action": "Track attacker infrastructure",
                "details": "Identify botnets or command infrastructure used",
                "tools": ["Threat intelligence", "Passive DNS"],
                "priority": "Medium",
                "estimated_time": "2-4 hours"
            },
            {
                "step": 3,
                "phase": "Eradication",
                "action": "Harden DDoS defenses",
                "details": "Implement permanent DDoS protection improvements",
                "tools": ["Firewall", "IDS", "WAF"],
                "priority": "High",
                "estimated_time": "1-2 hours"
            }
        ]
        
        self.recovery_steps = [
            {
                "step": 1,
                "phase": "Recovery",
                "action": "Gradual traffic restoration",
                "details": "Slowly return traffic to normal levels while monitoring",
                "tools": ["Load balancing", "Traffic management"],
                "priority": "High",
                "estimated_time": "30 minutes"
            },
            {
                "step": 2,
                "phase": "Recovery",
                "action": "Verify service availability",
                "details": "Ensure all services are responding normally",
                "tools": ["Monitoring", "Health checks"],
                "priority": "High",
                "estimated_time": "30 minutes"
            },
            {
                "step": 3,
                "phase": "Recovery",
                "action": "Document lessons learned",
                "details": "Capture insights for future DDoS prevention",
                "tools": ["Documentation", "Post-incident review"],
                "priority": "Medium",
                "estimated_time": "1 hour"
            }
        ]

class RansomwarePlaybook(PlaybookProcedure):
    """Ransomware incident response playbook"""
    
    def __init__(self):
        super().__init__(IncidentType.RANSOMWARE.value)
        self.containment_steps = [
            {
                "step": 1,
                "phase": "Containment",
                "action": "Isolate all infected systems immediately",
                "details": "Disconnect all infected machines from network to prevent spread",
                "tools": ["Network isolation", "Firewall"],
                "priority": "Critical",
                "estimated_time": "10 minutes"
            },
            {
                "step": 2,
                "phase": "Containment",
                "action": "Identify ransomware family",
                "details": "Determine which ransomware variant is involved",
                "tools": ["File analysis", "Threat intelligence", "YARA"],
                "priority": "Critical",
                "estimated_time": "30 minutes"
            },
            {
                "step": 3,
                "phase": "Containment",
                "action": "Stop encryption process",
                "details": "Kill ransomware processes to prevent further file encryption",
                "tools": ["Task Manager", "Endpoint protection"],
                "priority": "Critical",
                "estimated_time": "15 minutes"
            },
            {
                "step": 4,
                "phase": "Containment",
                "action": "Check for backup integrity",
                "details": "Verify that backups were not encrypted or corrupted",
                "tools": ["Backup systems", "Storage verification"],
                "priority": "Critical",
                "estimated_time": "30 minutes"
            }
        ]
        
        self.eradication_steps = [
            {
                "step": 1,
                "phase": "Eradication",
                "action": "Preserve encrypted files as evidence",
                "details": "Create forensic copies before recovery",
                "tools": ["Imaging", "Evidence handling"],
                "priority": "High",
                "estimated_time": "1 hour"
            },
            {
                "step": 2,
                "phase": "Eradication",
                "action": "Remove ransomware from all systems",
                "details": "Complete malware removal and remediation",
                "tools": ["Antivirus", "Manual removal"],
                "priority": "Critical",
                "estimated_time": "2-4 hours"
            },
            {
                "step": 3,
                "phase": "Eradication",
                "action": "Close entry vector",
                "details": "Patch vulnerability or revoke credentials used for access",
                "tools": ["Patch management", "IAM"],
                "priority": "Critical",
                "estimated_time": "1 hour"
            },
            {
                "step": 4,
                "phase": "Eradication",
                "action": "Search for lateral movement",
                "details": "Verify ransomware didn't spread to other systems",
                "tools": ["Log analysis", "EDR", "Network monitoring"],
                "priority": "High",
                "estimated_time": "2-4 hours"
            }
        ]
        
        self.recovery_steps = [
            {
                "step": 1,
                "phase": "Recovery",
                "action": "Check for decryption keys",
                "details": "Research if decryption keys are available from authorities or security firms",
                "tools": ["Ransomware database", "Threat intelligence"],
                "priority": "High",
                "estimated_time": "1 hour"
            },
            {
                "step": 2,
                "phase": "Recovery",
                "action": "Restore from clean backups",
                "details": "Restore systems and data from verified clean backups",
                "tools": ["Backup restoration", "Imaging"],
                "priority": "Critical",
                "estimated_time": "4-8 hours"
            },
            {
                "step": 3,
                "phase": "Recovery",
                "action": "Verify restored data integrity",
                "details": "Test recovered systems and data to ensure functionality",
                "tools": ["Integrity checking", "Testing"],
                "priority": "High",
                "estimated_time": "2 hours"
            },
            {
                "step": 4,
                "phase": "Recovery",
                "action": "Gradually return to operations",
                "details": "Bring systems back online in controlled manner",
                "tools": ["Change management"],
                "priority": "High",
                "estimated_time": "2 hours"
            }
        ]

class SecurityIncident:
    """Individual security incident"""
    
    def __init__(self, title: str, incident_type: IncidentType, severity: Severity):
        self.id = str(uuid.uuid4())[:8]
        self.title = title
        self.type = incident_type
        self.severity = severity
        self.status = Status.NEW
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.affected_systems = []
        self.affected_users = []
        self.affected_data = []
        self.description = ""
        self.timeline = []
        self.actions_taken = []
        self.assigned_to = ""
        self.playbook = None
        self.current_phase = "Containment"
        self.estimated_resolution = None
        
        # Select playbook based on incident type
        self._assign_playbook()
    
    def _assign_playbook(self):
        """Assign appropriate playbook based on incident type"""
        playbooks = {
            IncidentType.MALWARE: MalwarePlaybook(),
            IncidentType.DATA_BREACH: DataBreachPlaybook(),
            IncidentType.DDOS: DDoSPlaybook(),
            IncidentType.RANSOMWARE: RansomwarePlaybook()
        }
        self.playbook = playbooks.get(self.type)
    
    def add_affected_system(self, system: str):
        """Add affected system"""
        if system not in self.affected_systems:
            self.affected_systems.append(system)
            self.log_activity(f"Added affected system: {system}")
    
    def add_affected_user(self, user: str):
        """Add affected user"""
        if user not in self.affected_users:
            self.affected_users.append(user)
            self.log_activity(f"Added affected user: {user}")
    
    def add_affected_data(self, data: str):
        """Add affected data"""
        if data not in self.affected_data:
            self.affected_data.append(data)
            self.log_activity(f"Added affected data: {data}")
    
    def log_activity(self, activity: str):
        """Log timeline activity"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'activity': activity,
            'status': self.status.value
        }
        self.timeline.append(entry)
        self.updated_at = datetime.now()
    
    def update_status(self, new_status: Status):
        """Update incident status"""
        self.status = new_status
        self.log_activity(f"Status updated to: {new_status.value}")
    
    def add_action(self, action: str):
        """Log action taken"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'action': action
        }
        self.actions_taken.append(entry)
        self.log_activity(f"Action taken: {action}")
    
    def assign_to(self, team_member: str):
        """Assign incident to team member"""
        self.assigned_to = team_member
        self.log_activity(f"Assigned to: {team_member}")
    
    def get_next_steps(self) -> List[Dict]:
        """Get next recommended steps based on current phase"""
        if not self.playbook:
            return []
        
        phase_map = {
            "Containment": self.playbook.containment_steps,
            "Eradication": self.playbook.eradication_steps,
            "Recovery": self.playbook.recovery_steps
        }
        
        return phase_map.get(self.current_phase, [])
    
    def move_to_next_phase(self):
        """Move to next phase of response"""
        phases = ["Containment", "Eradication", "Recovery"]
        current_index = phases.index(self.current_phase)
        
        if current_index < len(phases) - 1:
            self.current_phase = phases[current_index + 1]
            self.log_activity(f"Moved to {self.current_phase} phase")
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            'id': self.id,
            'title': self.title,
            'type': self.type.value,
            'severity': self.severity.name,
            'status': self.status.value,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'affected_systems': self.affected_systems,
            'affected_users': self.affected_users,
            'affected_data': self.affected_data,
            'description': self.description,
            'assigned_to': self.assigned_to,
            'current_phase': self.current_phase,
            'actions_taken_count': len(self.actions_taken),
            'timeline_entries': len(self.timeline)
        }

class IncidentResponseManager:
    """Manage security incidents and responses"""
    
    def __init__(self):
        self.incidents = {}
        self.incident_counter = 0
    
    def create_incident(self, title: str, incident_type: IncidentType, 
                       severity: Severity, description: str = "") -> SecurityIncident:
        """Create new incident"""
        incident = SecurityIncident(title, incident_type, severity)
        incident.description = description
        self.incidents[incident.id] = incident
        
        print(f"[+] New incident created: {incident.id}")
        print(f"    Title: {title}")
        print(f"    Type: {incident_type.value}")
        print(f"    Severity: {severity.name}")
        
        return incident
    
    def get_incident(self, incident_id: str) -> Optional[SecurityIncident]:
        """Retrieve incident by ID"""
        return self.incidents.get(incident_id)
    
    def get_incidents_by_severity(self, severity: Severity) -> List[SecurityIncident]:
        """Get all incidents of specific severity"""
        return [inc for inc in self.incidents.values() if inc.severity == severity]
    
    def get_incidents_by_status(self, status: Status) -> List[SecurityIncident]:
        """Get all incidents with specific status"""
        return [inc for inc in self.incidents.values() if inc.status == status]
    
    def get_incidents_by_type(self, incident_type: IncidentType) -> List[SecurityIncident]:
        """Get all incidents of specific type"""
        return [inc for inc in self.incidents.values() if inc.type == incident_type]
    
    def get_critical_incidents(self) -> List[SecurityIncident]:
        """Get all critical incidents (P1 and P2)"""
        critical = self.get_incidents_by_severity(Severity.P1)
        critical.extend(self.get_incidents_by_severity(Severity.P2))
        return critical
    
    def generate_incident_report(self, incident_id: str) -> Dict:
        """Generate comprehensive incident report"""
        incident = self.get_incident(incident_id)
        if not incident:
            return {}
        
        report = {
            'incident_id': incident.id,
            'title': incident.title,
            'type': incident.type.value,
            'severity': incident.severity.name,
            'status': incident.status.value,
            'created_at': incident.created_at.isoformat(),
            'updated_at': incident.updated_at.isoformat(),
            'duration': str(incident.updated_at - incident.created_at),
            'assigned_to': incident.assigned_to,
            'description': incident.description,
            'affected_systems': incident.affected_systems,
            'affected_users': incident.affected_users,
            'affected_data': incident.affected_data,
            'current_phase': incident.current_phase,
            'next_steps': incident.get_next_steps(),
            'actions_taken': incident.actions_taken,
            'timeline': incident.timeline,
            'playbook': incident.type.value
        }
        
        return report
    
    def generate_dashboard(self) -> Dict:
        """Generate incident dashboard"""
        return {
            'total_incidents': len(self.incidents),
            'by_severity': {
                'P1_Critical': len(self.get_incidents_by_severity(Severity.P1)),
                'P2_High': len(self.get_incidents_by_severity(Severity.P2)),
                'P3_Medium': len(self.get_incidents_by_severity(Severity.P3)),
                'P4_Low': len(self.get_incidents_by_severity(Severity.P4))
            },
            'by_status': {
                'New': len(self.get_incidents_by_status(Status.NEW)),
                'Acknowledged': len(self.get_incidents_by_status(Status.ACKNOWLEDGED)),
                'In_Progress': len(self.get_incidents_by_status(Status.IN_PROGRESS)),
                'Contained': len(self.get_incidents_by_status(Status.CONTAINED)),
                'Eradicated': len(self.get_incidents_by_status(Status.ERADICATED)),
                'Recovered': len(self.get_incidents_by_status(Status.RECOVERED)),
                'Closed': len(self.get_incidents_by_status(Status.CLOSED))
            },
            'by_type': {
                'Malware': len(self.get_incidents_by_type(IncidentType.MALWARE)),
                'Data_Breach': len(self.get_incidents_by_type(IncidentType.DATA_BREACH)),
                'DDoS': len(self.get_incidents_by_type(IncidentType.DDOS)),
                'Ransomware': len(self.get_incidents_by_type(IncidentType.RANSOMWARE))
            },
            'critical_incidents': len(self.get_critical_incidents()),
            'open_incidents': len([i for i in self.incidents.values() 
                                  if i.status not in [Status.CLOSED, Status.RECOVERED]])
        }
    
    def print_dashboard(self):
        """Print incident dashboard"""
        dashboard = self.generate_dashboard()
        
        print("\n" + "="*80)
        print("INCIDENT RESPONSE DASHBOARD")
        print("="*80)
        print(f"\nTotal Incidents: {dashboard['total_incidents']}")
        print(f"Critical Incidents (P1/P2): {dashboard['critical_incidents']}")
        print(f"Open Incidents: {dashboard['open_incidents']}")
        
        print("\n[BY SEVERITY]")
        for severity, count in dashboard['by_severity'].items():
            print(f"  {severity}: {count}")
        
        print("\n[BY STATUS]")
        for status, count in dashboard['by_status'].items():
            if count > 0:
                print(f"  {status}: {count}")
        
        print("\n[BY TYPE]")
        for incident_type, count in dashboard['by_type'].items():
            if count > 0:
                print(f"  {incident_type}: {count}")
        
        print("="*80)
    
    def print_incident_details(self, incident_id: str):
        """Print detailed incident information"""
        incident = self.get_incident(incident_id)
        if not incident:
            print(f"[-] Incident {incident_id} not found")
            return
        
        print("\n" + "="*80)
        print(f"INCIDENT DETAILS - {incident.id}")
        print("="*80)
        
        print(f"\nTitle: {incident.title}")
        print(f"Type: {incident.type.value}")
        print(f"Severity: {incident.severity.name}")
        print(f"Status: {incident.status.value}")
        print(f"Created: {incident.created_at.isoformat()}")
        print(f"Updated: {incident.updated_at.isoformat()}")
        print(f"Assigned To: {incident.assigned_to or 'Unassigned'}")
        
        print(f"\nDescription:\n{incident.description}")
        
        if incident.affected_systems:
            print(f"\nAffected Systems ({len(incident.affected_systems)}):")
            for system in incident.affected_systems:
                print(f"  - {system}")
        
        if incident.affected_users:
            print(f"\nAffected Users ({len(incident.affected_users)}):")
            for user in incident.affected_users:
                print(f"  - {user}")
        
        if incident.affected_data:
            print(f"\nAffected Data ({len(incident.affected_data)}):")
            for data in incident.affected_data:
                print(f"  - {data}")
        
        print(f"\nCurrent Phase: {incident.current_phase}")
        
        next_steps = incident.get_next_steps()
        if next_steps:
            print(f"\nNext Steps ({len(next_steps)}):")
            for step in next_steps[:3]:  # Show first 3 steps
                print(f"  {step['step']}. {step['action']}")
                print(f"     {step['details']}")
                print(f"     Priority: {step['priority']}")
                print(f"     ETA: {step['estimated_time']}")
        
        if incident.actions_taken:
            print(f"\nActions Taken ({len(incident.actions_taken)}):")
            for action in incident.actions_taken[-5:]:  # Show last 5
                print(f"  - [{action['timestamp']}] {action['action']}")
        
        print("="*80)

def simulate_incident_response():
    """Simulate incident response workflow"""
    manager = IncidentResponseManager()
    
    print("[*] Incident Response Playbook System")
    print("[*] Initializing...\n")
    
    # Create sample incidents
    incidents_data = [
        {
            'title': 'Ransomware detected on file server',
            'type': IncidentType.RANSOMWARE,
            'severity': Severity.P1,
            'description': 'Ransomware detected encrypting files on central file server. Multiple file extensions being encrypted.'
        },
        {
            'title': 'Unauthorized data access',
            'type': IncidentType.DATA_BREACH,
            'severity': Severity.P2,
            'description': 'Former employee account used to access customer database. Investigating extent of data exposure.'
        },
        {
            'title': 'DDoS attack on web services',
            'type': IncidentType.DDOS,
            'severity': Severity.P2,
            'description': 'Volumetric DDoS attack targeting public web servers. Services degraded but not completely down.'
        },
        {
            'title': 'Malware on workstation',
            'type': IncidentType.MALWARE,
            'severity': Severity.P3,
            'description': 'Antivirus detected trojan malware on employee workstation. User reports unusual behavior.'
        }
    ]
    
    # Create incidents
    created_incidents = []
    for data in incidents_data:
        incident = manager.create_incident(
            data['title'],
            data['type'],
            data['severity'],
            data['description']
        )
        created_incidents.append(incident)
    
    # Simulate incident handling
    print("\n[*] Simulating incident response workflow...\n")
    
    # Handle ransomware incident
    ransomware_incident = created_incidents[0]
    ransomware_incident.add_affected_system("FileServer-01")
    ransomware_incident.add_affected_system("FileServer-02")
    ransomware_incident.add_affected_data("Customer Records")
    ransomware_incident.add_affected_data("Financial Data")
    ransomware_incident.assign_to("Security Team A")
    
    ransomware_incident.update_status(Status.ACKNOWLEDGED)
    ransomware_incident.add_action("Isolated affected file servers from network")
    ransomware_incident.add_action("Initiated forensic image capture")
    ransomware_incident.add_action("Verified backup integrity")
    
    ransomware_incident.update_status(Status.IN_PROGRESS)
    ransomware_incident.add_action("Removed ransomware from systems")
    ransomware_incident.add_action("Identified entry vector through phishing email")
    ransomware_incident.add_action("Patched vulnerability on email gateway")
    
    ransomware_incident.move_to_next_phase()
    
    # Handle data breach
    breach_incident = created_incidents[1]
    breach_incident.add_affected_data("Customer Personal Information (10,000 records)")
    breach_incident.add_affected_user("former_employee@company.com")
    breach_incident.assign_to("Security Team B")
    
    breach_incident.update_status(Status.ACKNOWLEDGED)
    breach_incident.add_action("Disabled compromised user account")
    breach_incident.add_action("Initiated database audit")
    
    breach_incident.update_status(Status.IN_PROGRESS)
    breach_incident.add_action("Identified scope of data access")
    breach_incident.add_action("Notified legal and compliance teams")
    
    # Print dashboards
    manager.print_dashboard()
    
    # Print detailed incident reports
    for incident in created_incidents[:2]:
        manager.print_incident_details(incident.id)

if __name__ == "__main__":
    simulate_incident_response()