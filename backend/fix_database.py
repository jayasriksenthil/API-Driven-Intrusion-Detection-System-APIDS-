import sqlite3
import os

print("="*60)
print("FIXING DATABASE FROM BACKEND FOLDER")
print("="*60)

# The database is in the parent directory (D:\CN)
db_path = os.path.join(os.path.dirname(os.getcwd()), 'security_monitor.db')
print(f"Database path: {db_path}")

# Connect to database
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Create all tables if they don't exist
tables = {
    'blocked_ips': '''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            reason TEXT,
            blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''',
    'users': '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_blocked BOOLEAN DEFAULT 0
        )
    ''',
    'activity_logs': '''
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT,
            details TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''',
    'user_ip_history': '''
        CREATE TABLE IF NOT EXISTS user_ip_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    '''
}

print("\n📊 Creating tables...")
for table_name, create_sql in tables.items():
    cursor.execute(create_sql)
    print(f"  ✅ {table_name}")

# Unblock all IPs
cursor.execute("DELETE FROM blocked_ips")
deleted = cursor.rowcount
print(f"\n🔓 Unblocked {deleted} IP(s)")

conn.commit()

# Show all tables
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = [row[0] for row in cursor.fetchall()]
print(f"\n📋 Tables in database: {tables}")

conn.close()

print("\n" + "="*60)
print("✅ DATABASE FIXED! You can now login.")
print("="*60)