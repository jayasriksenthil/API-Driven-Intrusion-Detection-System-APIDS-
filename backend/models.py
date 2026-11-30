from datetime import datetime
from database import db

class User:
    @staticmethod
    def create(username, password_hash):
        """Create a new user"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash)
                )
                return True
            except sqlite3.IntegrityError:
                return False
    
    @staticmethod
    def find_by_username(username):
        """Find user by username"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            )
            return cursor.fetchone()
    
    @staticmethod
    def update_block_status(username, is_blocked):
        """Update user's blocked status"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET is_blocked = ? WHERE username = ?",
                (is_blocked, username)
            )

class ActivityLog:
    @staticmethod
    def log(username, action, ip_address, status=None, details=None):
        """Log user activity"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO activity_logs (username, action, ip_address, status, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, action, ip_address, status, details))
            return cursor.lastrowid
    
    @staticmethod
    def get_recent_actions(username=None, ip_address=None, limit=100):
        """Get recent actions with filters"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            query = "SELECT * FROM activity_logs WHERE 1=1"
            params = []
            
            if username:
                query += " AND username = ?"
                params.append(username)
            if ip_address:
                query += " AND ip_address = ?"
                params.append(ip_address)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            return cursor.fetchall()
    
    @staticmethod
    def get_failed_logins(username=None, hours=24):
        """Get failed login attempts in last X hours"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            query = '''
                SELECT * FROM activity_logs 
                WHERE action = 'login_attempt' 
                AND status = 'failed'
                AND timestamp >= datetime('now', '-' || ? || ' hours')
            '''
            params = [hours]
            
            if username:
                query += " AND username = ?"
                params.append(username)
            
            cursor.execute(query, params)
            return cursor.fetchall()

class BlockedIP:
    @staticmethod
    def add(ip_address, reason):
        """Add IP to blocklist"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    "INSERT INTO blocked_ips (ip_address, reason) VALUES (?, ?)",
                    (ip_address, reason)
                )
                return True
            except sqlite3.IntegrityError:
                return False
    
    @staticmethod
    def remove(ip_address):
        """Remove IP from blocklist"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM blocked_ips WHERE ip_address = ?",
                (ip_address,)
            )
    
    @staticmethod
    def is_blocked(ip_address):
        """Check if IP is blocked"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM blocked_ips WHERE ip_address = ?",
                (ip_address,)
            )
            return cursor.fetchone() is not None
    
    @staticmethod
    def get_all():
        """Get all blocked IPs"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC")
            return cursor.fetchall()

class UserIPHistory:
    @staticmethod
    def record_ip(username, ip_address):
        """Record IP used by user"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            # Check if IP already recorded for this user
            cursor.execute(
                "SELECT * FROM user_ip_history WHERE username = ? AND ip_address = ?",
                (username, ip_address)
            )
            existing = cursor.fetchone()
            
            if existing:
                # Update last seen
                cursor.execute(
                    "UPDATE user_ip_history SET last_seen = CURRENT_TIMESTAMP WHERE username = ? AND ip_address = ?",
                    (username, ip_address)
                )
            else:
                # Add new IP
                cursor.execute(
                    "INSERT INTO user_ip_history (username, ip_address) VALUES (?, ?)",
                    (username, ip_address)
                )
    
    @staticmethod
    def get_user_ips(username):
        """Get all IPs used by user"""
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT ip_address, first_seen, last_seen FROM user_ip_history WHERE username = ?",
                (username,)
            )
            return cursor.fetchall()