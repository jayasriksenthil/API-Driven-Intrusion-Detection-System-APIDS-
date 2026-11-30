from functools import wraps
from flask import request, jsonify
from models import BlockedIP, ActivityLog
from security import security_manager

def block_check_middleware():
    """Middleware to check if IP is blocked"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            ip_address = security_manager.get_client_ip(request)
            
            # Check if IP is blocked
            if BlockedIP.is_blocked(ip_address):
                ActivityLog.log(
                    username='unknown',
                    action='blocked_request',
                    ip_address=ip_address,
                    status='rejected',
                    details='Request from blocked IP'
                )
                return jsonify({
                    'error': 'Your IP has been blocked due to suspicious activity',
                    'status': 'blocked'
                }), 403
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def log_request_middleware():
    """Middleware to log all requests"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            ip_address = security_manager.get_client_ip(request)
            
            # Log the request
            ActivityLog.log(
                username=request.json.get('username', 'anonymous') if request.json else 'anonymous',
                action=f"api_request_{request.endpoint}",
                ip_address=ip_address,
                details=f"Method: {request.method}, Path: {request.path}"
            )
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator