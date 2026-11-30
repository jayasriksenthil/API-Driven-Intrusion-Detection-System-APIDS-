import bcrypt
import re
from datetime import datetime

class SecurityManager:
    @staticmethod
    def hash_password(password):
        """Hash a password using bcrypt"""
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    
    @staticmethod
    def verify_password(password, hashed):
        """Verify a password against its hash"""
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    
    @staticmethod
    def validate_password(password):
        """Validate password strength"""
        if len(password) < 8:
            return False, "Password must be at least 8 characters"
        if not re.search(r"[A-Z]", password):
            return False, "Password must contain at least one uppercase letter"
        if not re.search(r"[a-z]", password):
            return False, "Password must contain at least one lowercase letter"
        if not re.search(r"\d", password):
            return False, "Password must contain at least one number"
        return True, "Password is strong"
    
    @staticmethod
    def validate_username(username):
        """Validate username format"""
        if len(username) < 3 or len(username) > 20:
            return False, "Username must be 3-20 characters"
        if not re.match(r"^[a-zA-Z0-9_]+$", username):
            return False, "Username can only contain letters, numbers, and underscores"
        return True, "Username is valid"
    
    @staticmethod
    def get_client_ip(request):
        """Extract client IP address from request"""
        # Check for proxy headers
        if 'X-Forwarded-For' in request.headers:
            ip = request.headers['X-Forwarded-For'].split(',')[0]
        elif 'X-Real-IP' in request.headers:
            ip = request.headers['X-Real-IP']
        else:
            ip = request.remote_addr
        
        # Handle localhost
        if ip == '127.0.0.1' or ip == 'localhost':
            ip = '127.0.0.1'
        
        return ip

security_manager = SecurityManager()