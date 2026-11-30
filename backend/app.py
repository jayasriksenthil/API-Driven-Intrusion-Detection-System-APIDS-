from flask import Flask, request, jsonify, session
from flask_cors import CORS
from datetime import datetime
from functools import wraps
import secrets
import sqlite3
import bcrypt
import re
from contextlib import contextmanager

app = Flask(__name__)

# CORS Configuration
CORS(app, 
     origins=["http://127.0.0.1:8000", "http://localhost:8000"],
     supports_credentials=True,
     allow_headers=["Content-Type", "Authorization"],
     methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])

# Session Configuration
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = False

# Database
class Database:
    def __init__(self, db_name='security_monitor.db'):
        self.db_name = db_name
        self.init_database()
    
    @contextmanager
    def get_connection(self):
        conn = sqlite3.connect(self.db_name)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except:
            conn.rollback()
            raise
        finally:
            conn.close()
    
    def init_database(self):
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_blocked BOOLEAN DEFAULT 0
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    action TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    status TEXT,
                    details TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    reason TEXT,
                    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS user_ip_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            print("✅ Database ready")

db = Database()

def hash_password(password):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def verify_password(password, hashed):
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def get_client_ip():
    return request.remote_addr or '127.0.0.1'

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Please login first'}), 401
        return f(*args, **kwargs)
    return decorated

# ========== ROUTES ==========

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'timestamp': datetime.now().isoformat()})

@app.route('/check-auth', methods=['GET'])
def check_auth():
    if 'user_id' in session:
        return jsonify({
            'authenticated': True,
            'username': session.get('username'),
            'user_id': session.get('user_id')
        }), 200
    return jsonify({'authenticated': False}), 200

@app.route('/register', methods=['POST', 'OPTIONS'])
def register():
    if request.method == 'OPTIONS':
        return '', 200
    
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        ip = get_client_ip()
        
        if len(username) < 3:
            return jsonify({'error': 'Username too short'}), 400
        
        if len(password) < 8:
            return jsonify({'error': 'Password too short'}), 400
        
        # Check if user exists
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
            if cursor.fetchone():
                return jsonify({'error': 'Username exists'}), 400
        
        # Create user
        hashed = hash_password(password)
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, hashed))
            cursor.execute("INSERT INTO activity_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)",
                          (username, 'register', ip, 'success'))
        
        return jsonify({'message': 'Registration successful!'}), 201
        
    except Exception as e:
        print(f"Register error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/login', methods=['POST', 'OPTIONS'])
def login():
    if request.method == 'OPTIONS':
        return '', 200
    
    try:
        data = request.json
        username = data.get('username', '').strip()
        password = data.get('password', '')
        ip_address = get_client_ip()
        
        print(f"Login attempt from IP: {ip_address} for user: {username}")
        
        # FIRST: Check if IP is already blocked
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ?", (ip_address,))
            blocked = cursor.fetchone()
            if blocked:
                print(f"🚫 IP {ip_address} is blocked! Reason: {blocked['reason']}")
                return jsonify({'error': 'Your IP has been blocked due to suspicious activity'}), 403
        
        # Find user
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
        
        # Check credentials
        if not user or not verify_password(password, user['password_hash']):
            # Log failed attempt
            with db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO activity_logs (username, action, ip_address, status, details)
                    VALUES (?, ?, ?, ?, ?)
                ''', (username, 'login_attempt', ip_address, 'failed', 'Invalid credentials'))
            
            # CHECK FOR BRUTE FORCE PATTERN
            with db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT COUNT(*) FROM activity_logs 
                    WHERE ip_address = ? 
                    AND action = 'login_attempt' 
                    AND status = 'failed'
                    AND timestamp >= datetime('now', '-15 minutes')
                ''', (ip_address,))
                failed_count = cursor.fetchone()[0]
                
                print(f"⚠️ IP {ip_address} has {failed_count} failed attempts in last 15 minutes")
                
                # If 5 or more failed attempts, block the IP
                if failed_count >= 5:
                    cursor.execute('''
                        INSERT OR IGNORE INTO blocked_ips (ip_address, reason)
                        VALUES (?, ?)
                    ''', (ip_address, f'Brute force detected: {failed_count} failed logins in 15 minutes'))
                    print(f"🚫🚫🚫 IP {ip_address} has been BLOCKED due to brute force attempt!")
                    
                    # Log the block
                    cursor.execute('''
                        INSERT INTO activity_logs (username, action, ip_address, status, details)
                        VALUES (?, ?, ?, ?, ?)
                    ''', ('system', 'ip_blocked', ip_address, 'warning', f'IP blocked due to {failed_count} failed attempts'))
                    
                    return jsonify({'error': 'Too many failed attempts. Your IP has been blocked.'}), 403
            
            return jsonify({'error': 'Invalid username or password'}), 401
        
        # Check if user is blocked
        if user['is_blocked']:
            return jsonify({'error': 'Your account has been blocked'}), 403
        
        # Successful login
        session['user_id'] = user['id']
        session['username'] = user['username']
        
        # Log successful login
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO activity_logs (username, action, ip_address, status, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, 'login_attempt', ip_address, 'success', 'Login successful'))
            
            # Update IP history
            cursor.execute('''
                INSERT OR REPLACE INTO user_ip_history (username, ip_address, last_seen)
                VALUES (?, ?, CURRENT_TIMESTAMP)
            ''', (username, ip_address))
        
        print(f"✅ Login successful for {username}")
        return jsonify({
            'message': 'Login successful!',
            'username': username,
            'user_id': user['id']
        }), 200
        
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/logout', methods=['POST', 'GET'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out'}), 200

@app.route('/dashboard/stats', methods=['GET'])
@login_required
def dashboard_stats():
    try:
        username = session.get('username')
        
        with db.get_connection() as conn:
            cursor = conn.cursor()
            
            cursor.execute("SELECT COUNT(*) FROM activity_logs WHERE username = ?", (username,))
            total = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM activity_logs WHERE username = ? AND action = 'login_attempt'", (username,))
            logins = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM activity_logs WHERE username = ? AND action = 'login_attempt' AND status = 'failed'", (username,))
            failed = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(DISTINCT ip_address) FROM user_ip_history WHERE username = ?", (username,))
            ips = cursor.fetchone()[0]
            
            # Get recent logs
            cursor.execute("SELECT action, status, details, timestamp FROM activity_logs WHERE username = ? ORDER BY timestamp DESC LIMIT 50", (username,))
            logs = []
            for row in cursor.fetchall():
                logs.append({
                    'action': row['action'],
                    'status': row['status'],
                    'details': row['details'],
                    'timestamp': row['timestamp']
                })
            
            # Get IP list
            cursor.execute("SELECT ip_address, first_seen, last_seen FROM user_ip_history WHERE username = ? ORDER BY last_seen DESC", (username,))
            ips_list = []
            for row in cursor.fetchall():
                ips_list.append({
                    'ip_address': row['ip_address'],
                    'first_seen': row['first_seen'],
                    'last_seen': row['last_seen']
                })
            
            return jsonify({
                'total_activities': total,
                'login_attempts': logins,
                'failed_logins': failed,
                'unique_ips': ips,
                'logs': logs,
                'ips_list': ips_list
            }), 200
            
    except Exception as e:
        print(f"Stats error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/activity', methods=['GET'])
@login_required
def get_activity():
    try:
        username = session.get('username')
        
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT action, status, details, timestamp FROM activity_logs WHERE username = ? ORDER BY timestamp DESC LIMIT 50", (username,))
            logs = []
            for row in cursor.fetchall():
                logs.append({
                    'action': row['action'],
                    'status': row['status'],
                    'details': row['details'],
                    'timestamp': row['timestamp']
                })
            
            return jsonify({'logs': logs}), 200
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/admin/blocked-ips', methods=['GET'])
@login_required
def get_blocked_ips():
    try:
        if session.get('username') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT ip_address, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC")
            blocked = []
            for row in cursor.fetchall():
                blocked.append({
                    'ip_address': row['ip_address'],
                    'reason': row['reason'],
                    'blocked_at': row['blocked_at']
                })
            return jsonify({'blocked_ips': blocked}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("="*50)
    print("🔒 SECURITY SYSTEM WITH BRUTE FORCE DETECTION")
    print("="*50)
    print("Backend: http://127.0.0.1:5000")
    print("="*50)
    app.run(debug=True, host='127.0.0.1', port=5000)
@app.route('/admin/unblock', methods=['POST', 'GET'])
def admin_unblock():
    """Simple endpoint to unblock IP - for demo purposes"""
    try:
        # Simple security check (change this password for production)
        # For demo, we'll allow from localhost only
        if request.remote_addr != '127.0.0.1':
            return jsonify({'error': 'Only localhost can unblock'}), 403
        
        # Delete all blocked IPs
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blocked_ips")
            deleted = cursor.rowcount
            
            # Log the unblock action
            cursor.execute('''
                INSERT INTO activity_logs (username, action, ip_address, status, details)
                VALUES (?, ?, ?, ?, ?)
            ''', ('admin', 'unblock_all', request.remote_addr, 'success', f'Unblocked {deleted} IPs'))
        
        return jsonify({
            'message': f'Successfully unblocked {deleted} IP(s)',
            'status': 'success'
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500