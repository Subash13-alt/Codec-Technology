#!/usr/bin/env python3
"""
Project 4: Phishing Attack Simulation and Detection
Simulates phishing attacks and implements detection mechanisms
"""

import re
import json
from datetime import datetime
from collections import defaultdict
import hashlib

class EmailAnalyzer:
    """Analyze emails for phishing indicators"""
    
    def __init__(self):
        self.phishing_indicators = []
        self.risk_score = 0
        self.suspicious_patterns = {
            'urgency_keywords': ['urgent', 'immediately', 'verify', 'confirm', 'update', 
                                'act now', 'click here', 'expire', 'account', 'suspended'],
            'suspicious_domains': ['paypa1.com', 'amaz0n.com', 'goog1e.com', 'banked.com',
                                  'secure-login.com', 'verify-account.net'],
            'suspicious_files': ['.exe', '.scr', '.vbs', '.bat', '.cmd', '.zip', '.rar'],
        }
    
    def extract_email_features(self, email):
        """Extract features from email"""
        return {
            'sender': email.get('from', ''),
            'recipient': email.get('to', ''),
            'subject': email.get('subject', ''),
            'body': email.get('body', ''),
            'links': email.get('links', []),
            'attachments': email.get('attachments', []),
            'headers': email.get('headers', {}),
        }
    
    def check_sender_authentication(self, sender):
        """Check if sender email is authenticated"""
        issues = []
        
        # Check for spoofed addresses
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', sender):
            issues.append("Invalid email format")
        
        # Check for suspicious domain patterns
        domain = sender.split('@')[1] if '@' in sender else ''
        
        # Look for misspellings
        legitimate_domains = ['gmail.com', 'yahoo.com', 'outlook.com', 'facebook.com', 
                            'apple.com', 'amazon.com', 'google.com', 'microsoft.com']
        
        for legit_domain in legitimate_domains:
            if domain.replace('0', 'o').replace('1', 'l') == legit_domain:
                issues.append(f"Domain similar to {legit_domain} (possible typosquatting)")
        
        return issues
    
    def analyze_subject_line(self, subject):
        """Analyze email subject line for phishing indicators"""
        indicators = []
        
        # Check for urgency keywords
        for keyword in self.suspicious_patterns['urgency_keywords']:
            if keyword.lower() in subject.lower():
                indicators.append(f"Urgency keyword: '{keyword}'")
        
        # Check for ALL CAPS
        if subject.isupper() and len(subject) > 5:
            indicators.append("Excessive use of capitals")
        
        # Check for suspicious punctuation
        if subject.count('!') > 2:
            indicators.append("Multiple exclamation marks")
        
        return indicators
    
    def analyze_body_content(self, body):
        """Analyze email body for phishing indicators"""
        indicators = []
        
        # Check for urgency keywords
        for keyword in self.suspicious_patterns['urgency_keywords']:
            if keyword.lower() in body.lower():
                indicators.append(f"Urgency keyword: '{keyword}'")
        
        # Check for spelling errors
        common_misspellings = {
            'verifiy': 'verify', 'confrim': 'confirm', 'immediatly': 'immediately',
            'authentification': 'authentication', 'seperate': 'separate'
        }
        
        for misspell, correct in common_misspellings.items():
            if misspell.lower() in body.lower():
                indicators.append(f"Spelling error: '{misspell}' instead of '{correct}'")
        
        # Check for generic greetings
        if 'Dear User' in body or 'Dear Customer' in body:
            indicators.append("Generic greeting (not personalized)")
        
        # Check for threats
        threat_words = ['account will be closed', 'limited time', 'unusual activity', 
                       'suspicious', 'click to confirm', 'update payment']
        for threat in threat_words:
            if threat.lower() in body.lower():
                indicators.append(f"Threat message: '{threat}'")
        
        return indicators
    
    def analyze_links(self, links):
        """Analyze URLs for phishing indicators"""
        indicators = []
        
        for link in links:
            # Check for obfuscated URLs
            if '%' in link or '&' in link:
                indicators.append(f"Obfuscated URL: {link}")
            
            # Extract domain from URL
            domain_match = re.search(r'https?://([^/]+)', link)
            if domain_match:
                domain = domain_match.group(1)
                
                # Check for suspicious domains
                if domain in self.suspicious_patterns['suspicious_domains']:
                    indicators.append(f"Known phishing domain: {domain}")
                
                # Check for IP address
                if re.match(r'^(\d+\.){3}\d+', domain):
                    indicators.append(f"URL with IP address: {link}")
                
                # Check for subdomain confusion
                if domain.count('.') > 2:
                    indicators.append(f"Suspicious subdomain: {domain}")
                
                # Check domain-link mismatch
                if 'paypal' not in domain and 'paypal' in link.lower():
                    indicators.append(f"Domain-link mismatch (PayPal in text but not in domain)")
        
        return indicators
    
    def analyze_attachments(self, attachments):
        """Analyze email attachments for threats"""
        indicators = []
        
        for attachment in attachments:
            filename = attachment.get('filename', '')
            
            # Check for dangerous file types
            for dangerous_ext in self.suspicious_patterns['suspicious_files']:
                if filename.lower().endswith(dangerous_ext):
                    indicators.append(f"Dangerous attachment: {filename}")
            
            # Check for double extensions
            if filename.count('.') > 1:
                indicators.append(f"Double extension: {filename}")
            
            # Check for suspicious filenames
            if any(char in filename for char in ['~', '$', '!', '@']):
                indicators.append(f"Suspicious filename characters: {filename}")
        
        return indicators
    
    def analyze_email(self, email):
        """Perform comprehensive email analysis"""
        self.phishing_indicators = []
        self.risk_score = 0
        
        features = self.extract_email_features(email)
        
        # Analyze sender
        sender_issues = self.check_sender_authentication(features['sender'])
        self.phishing_indicators.extend(sender_issues)
        if sender_issues:
            self.risk_score += 0.2
        
        # Analyze subject
        subject_issues = self.analyze_subject_line(features['subject'])
        self.phishing_indicators.extend(subject_issues)
        self.risk_score += len(subject_issues) * 0.1
        
        # Analyze body
        body_issues = self.analyze_body_content(features['body'])
        self.phishing_indicators.extend(body_issues)
        self.risk_score += len(body_issues) * 0.1
        
        # Analyze links
        if features['links']:
            link_issues = self.analyze_links(features['links'])
            self.phishing_indicators.extend(link_issues)
            self.risk_score += len(link_issues) * 0.15
        
        # Analyze attachments
        if features['attachments']:
            attachment_issues = self.analyze_attachments(features['attachments'])
            self.phishing_indicators.extend(attachment_issues)
            self.risk_score += len(attachment_issues) * 0.2
        
        # Normalize risk score
        self.risk_score = min(self.risk_score, 1.0)
        
        return self.phishing_indicators, self.risk_score

class PhishingSimulator:
    """Simulate phishing attacks"""
    
    def __init__(self):
        self.simulated_attacks = []
        self.detection_log = []
    
    def create_legitimate_email(self):
        """Create a legitimate email"""
        return {
            'from': 'support@gmail.com',
            'to': 'user@example.com',
            'subject': 'Your Gmail Account Security',
            'body': '''Hello John,

Thank you for using Gmail. We wanted to inform you about a security update 
for your account. Your account is secure and no action is needed at this time.

If you have any questions, please visit our help center.

Best regards,
Gmail Support Team''',
            'links': ['https://www.gmail.com/help/security'],
            'attachments': [],
            'headers': {
                'SPF': 'pass',
                'DKIM': 'pass',
                'DMARC': 'pass'
            },
            'email_type': 'Legitimate'
        }
    
    def create_phishing_email_1(self):
        """Create phishing email - Type 1: Credential harvesting"""
        return {
            'from': 'noreply@gmai1.com',
            'to': 'user@example.com',
            'subject': 'URGENT: Verify Your Gmail Account Immediately!',
            'body': '''Dear User,

Your Gmail account requires immediate verification due to unusual activity.
Please click the link below to confirm your identity RIGHT NOW.

CLICK HERE TO VERIFY: http://192.168.1.100/verify?user=gmail

This is urgent and must be completed within 24 hours or your account will be suspended!

Regards,
Gmail Security''',
            'links': ['http://192.168.1.100/verify?user=gmail', 'http://gmai1.com/login'],
            'attachments': [],
            'headers': {
                'SPF': 'fail',
                'DKIM': 'fail',
                'DMARC': 'fail'
            },
            'email_type': 'Phishing - Credential Harvesting'
        }
    
    def create_phishing_email_2(self):
        """Create phishing email - Type 2: Malware distribution"""
        return {
            'from': 'billing@paypa1.com',
            'to': 'user@example.com',
            'subject': 'Confirm PayPal Payment Details',
            'body': '''Hello,

We detected unusual activity on your PayPal account. 
Please download and run the attached file to verify your account details.

Important: This verification must be completed immediately!

attachment: PayPal_Security_Update.exe''',
            'links': ['https://paypa1.com/login'],
            'attachments': [{'filename': 'PayPal_Security_Update.exe'}],
            'headers': {
                'SPF': 'fail',
                'DKIM': 'fail',
                'DMARC': 'fail'
            },
            'email_type': 'Phishing - Malware Distribution'
        }
    
    def create_phishing_email_3(self):
        """Create phishing email - Type 3: Spear phishing"""
        return {
            'from': 'ceo@companyname.com.phishing.net',
            'to': 'user@example.com',
            'subject': 'Urgent: Wire Transfer Required',
            'body': '''Hi,

I need you to process an urgent wire transfer immediately.
The details are in the attached document. Please confrim receipt 
and process this ASAP.

This is confidential - don't discuss with anyone else.

CEO''',
            'links': [],
            'attachments': [
                {'filename': 'Wire_Transfer_Details.docx'},
                {'filename': 'Invoice.zip'}
            ],
            'headers': {
                'SPF': 'fail',
                'DKIM': 'fail',
                'DMARC': 'fail'
            },
            'email_type': 'Phishing - Spear Phishing'
        }

class PhishingDetectionSystem:
    """Complete phishing detection system"""
    
    def __init__(self):
        self.analyzer = EmailAnalyzer()
        self.simulator = PhishingSimulator()
        self.detected_threats = []
        self.blocked_emails = []
    
    def classify_risk_level(self, risk_score):
        """Classify email risk level"""
        if risk_score < 0.2:
            return 'Safe'
        elif risk_score < 0.4:
            return 'Low Risk'
        elif risk_score < 0.6:
            return 'Medium Risk'
        elif risk_score < 0.8:
            return 'High Risk'
        else:
            return 'Critical - Phishing'
    
    def process_email(self, email):
        """Process and analyze email"""
        indicators, risk_score = self.analyzer.analyze_email(email)
        risk_level = self.classify_risk_level(risk_score)
        
        result = {
            'timestamp': datetime.now().isoformat(),
            'from': email['from'],
            'to': email['to'],
            'subject': email['subject'],
            'email_type': email.get('email_type', 'Unknown'),
            'risk_score': risk_score,
            'risk_level': risk_level,
            'indicators': indicators,
            'action': 'Block' if risk_score > 0.6 else 'Allow'
        }
        
        if result['action'] == 'Block':
            self.blocked_emails.append(result)
        
        return result
    
    def run_detection_system(self):
        """Run complete phishing detection system"""
        print("[*] Phishing Detection System - Initializing\n")
        
        # Generate test emails
        test_emails = [
            self.simulator.create_legitimate_email(),
            self.simulator.create_phishing_email_1(),
            self.simulator.create_phishing_email_2(),
            self.simulator.create_phishing_email_3(),
        ]
        
        print("[*] Analyzing emails...\n")
        
        results = []
        for email in test_emails:
            result = self.process_email(email)
            results.append(result)
        
        # Display analysis results
        self.display_analysis_results(results)
    
    def display_analysis_results(self, results):
        """Display detailed analysis results"""
        print("="*90)
        print("PHISHING DETECTION SYSTEM REPORT")
        print("="*90)
        
        for idx, result in enumerate(results, 1):
            print(f"\n[EMAIL {idx}] {result['email_type']}")
            print("-" * 90)
            print(f"From:       {result['from']}")
            print(f"To:         {result['to']}")
            print(f"Subject:    {result['subject']}")
            print(f"Risk Score: {result['risk_score']:.2f} ({result['risk_level']})")
            print(f"Action:     {result['action']}")
            
            if result['indicators']:
                print(f"\nDetected Indicators ({len(result['indicators'])}):")
                for indicator in result['indicators']:
                    print(f"  ⚠ {indicator}")
            else:
                print("\nNo phishing indicators detected - Email appears legitimate")
        
        print("\n" + "="*90)
        print("SUMMARY")
        print("="*90)
        
        total_emails = len(results)
        blocked = len(self.blocked_emails)
        allowed = total_emails - blocked
        
        print(f"Total Emails Analyzed: {total_emails}")
        print(f"Legitimate Emails:     {allowed}")
        print(f"Phishing Emails:       {blocked}")
        print(f"Detection Rate:        {(blocked/total_emails)*100:.1f}%")
        
        if self.blocked_emails:
            print(f"\n[BLOCKED EMAILS]")
            for email in self.blocked_emails:
                print(f"  - {email['from']}: {email['email_type']}")
        
        print("\n" + "="*90)
        print("SECURITY RECOMMENDATIONS")
        print("="*90)
        print("1. Enable two-factor authentication on all accounts")
        print("2. Never click links in unsolicited emails")
        print("3. Verify sender addresses carefully (check for typosquatting)")
        print("4. Be suspicious of urgent requests for sensitive information")
        print("5. Don't download attachments from unknown senders")
        print("6. Keep security software and email filters updated")
        print("7. Report suspected phishing to IT department")
        print("="*90)

def main():
    system = PhishingDetectionSystem()
    system.run_detection_system()

if __name__ == "__main__":
    main()