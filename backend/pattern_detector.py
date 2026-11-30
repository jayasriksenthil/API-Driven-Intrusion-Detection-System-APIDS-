from datetime import datetime, timedelta
from collections import Counter
from models import ActivityLog, UserIPHistory, BlockedIP
import re

class PatternDetector:
    """Advanced pattern detection for suspicious activities"""
    
    def __init__(self):
        # Configuration thresholds
        self.FAILED_LOGIN_THRESHOLD = 5  # Failed logins in time window
        self.FAILED_LOGIN_WINDOW = 15  # minutes
        self.REQUEST_FREQUENCY_THRESHOLD = 30  # requests per minute
        self.IP_COUNT_THRESHOLD = 3  # Different IPs per user in 1 hour
        self.REPETITIVE_ACTION_THRESHOLD = 10  # Same action repeated
        
    def detect_brute_force(self, ip_address):
        """Detect brute force attacks by failed login patterns"""
        failed_logins = ActivityLog.get_recent_actions(
            ip_address=ip_address, 
            limit=50
        )
        
        # Count failed logins in recent time window
        now = datetime.now()
        recent_failures = 0
        
        for log in failed_logins:
            if log['action'] == 'login_attempt' and log['status'] == 'failed':
                log_time = datetime.strptime(log['timestamp'], '%Y-%m-%d %H:%M:%S')
                time_diff = (now - log_time).total_seconds() / 60
                
                if time_diff <= self.FAILED_LOGIN_WINDOW:
                    recent_failures += 1
        
        if recent_failures >= self.FAILED_LOGIN_THRESHOLD:
            return {
                'suspicious': True,
                'pattern': 'brute_force',
                'details': f'{recent_failures} failed logins in {self.FAILED_LOGIN_WINDOW} minutes',
                'severity': 'high'
            }
        
        return {'suspicious': False}
    
    def detect_unusual_frequency(self, username, ip_address):
        """Detect unusual request frequency patterns"""
        recent_actions = ActivityLog.get_recent_actions(
            username=username,
            limit=100
        )
        
        # Count actions in last minute
        now = datetime.now()
        minute_actions = 0
        
        for action in recent_actions:
            action_time = datetime.strptime(action['timestamp'], '%Y-%m-%d %H:%M:%S')
            time_diff = (now - action_time).total_seconds() / 60
            
            if time_diff <= 1:  # Last minute
                minute_actions += 1
        
        if minute_actions >= self.REQUEST_FREQUENCY_THRESHOLD:
            return {
                'suspicious': True,
                'pattern': 'high_frequency',
                'details': f'{minute_actions} requests in last minute',
                'severity': 'medium'
            }
        
        return {'suspicious': False}
    
    def detect_multiple_ips(self, username):
        """Detect if a user is using multiple IPs unusually"""
        user_ips = UserIPHistory.get_user_ips(username)
        
        if len(user_ips) >= self.IP_COUNT_THRESHOLD:
            # Check if IPs were used in a short time window
            now = datetime.now()
            recent_ips = []
            
            for ip_record in user_ips:
                last_seen = datetime.strptime(ip_record['last_seen'], '%Y-%m-%d %H:%M:%S')
                time_diff = (now - last_seen).total_seconds() / 3600
                
                if time_diff <= 1:  # Last hour
                    recent_ips.append(ip_record['ip_address'])
            
            if len(set(recent_ips)) >= self.IP_COUNT_THRESHOLD:
                return {
                    'suspicious': True,
                    'pattern': 'multiple_ips',
                    'details': f'User used {len(set(recent_ips))} different IPs in last hour',
                    'severity': 'high'
                }
        
        return {'suspicious': False}
    
    def detect_repetitive_actions(self, ip_address):
        """Detect repetitive action patterns (bots/scripts)"""
        recent_actions = ActivityLog.get_recent_actions(
            ip_address=ip_address,
            limit=50
        )
        
        # Look for repetitive patterns
        action_sequence = [action['action'] for action in recent_actions[:20]]
        
        # Check for repeated same action
        if len(action_sequence) >= self.REPETITIVE_ACTION_THRESHOLD:
            most_common = Counter(action_sequence).most_common(1)[0]
            
            if most_common[1] >= self.REPETITIVE_ACTION_THRESHOLD:
                return {
                    'suspicious': True,
                    'pattern': 'repetitive_actions',
                    'details': f'Repeated {most_common[0]} {most_common[1]} times',
                    'severity': 'medium'
                }
        
        return {'suspicious': False}
    
    def detect_anomaly_sequence(self, username):
        """Detect anomalous action sequences"""
        recent_actions = ActivityLog.get_recent_actions(
            username=username,
            limit=30
        )
        
        # Check for login without logout pattern
        login_count = sum(1 for a in recent_actions if a['action'] == 'login')
        logout_count = sum(1 for a in recent_actions if a['action'] == 'logout')
        
        if login_count > logout_count + 3:
            return {
                'suspicious': True,
                'pattern': 'missing_logouts',
                'details': f'{login_count} logins but only {logout_count} logouts',
                'severity': 'low'
            }
        
        return {'suspicious': False}
    
    def comprehensive_scan(self, username, ip_address):
        """Run all pattern detection scans"""
        results = {
            'is_malicious': False,
            'detected_patterns': [],
            'actions_needed': []
        }
        
        # Run all detectors
        checks = [
            self.detect_brute_force(ip_address),
            self.detect_unusual_frequency(username, ip_address),
            self.detect_multiple_ips(username),
            self.detect_repetitive_actions(ip_address),
            self.detect_anomaly_sequence(username)
        ]
        
        for check in checks:
            if check['suspicious']:
                results['detected_patterns'].append(check)
                results['is_malicious'] = True
                
                # Determine actions based on severity
                if check['severity'] == 'high':
                    results['actions_needed'].append({
                        'action': 'block_ip',
                        'reason': check['details']
                    })
        
        return results

# Global pattern detector instance
pattern_detector = PatternDetector()