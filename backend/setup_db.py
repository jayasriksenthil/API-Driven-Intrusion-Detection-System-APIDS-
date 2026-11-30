#!/usr/bin/env python
"""
Database setup script for Security Monitoring System
Run this first to create the database and tables
"""

import sqlite3
import os

def setup_database():
    print("=" * 60)
    print("🔧 SECURITY MONITORING SYSTEM - DATABASE SETUP")
    print("=" * 60)
    
    db_path = 'security_monitor.db'
    
    # Remove existing database if it exists (optional)
    if os.path.exists(db_path):
        response = input(f"Database '{db_path}' already exists. Delete and recreate? (y/n): ")
        if response.lower() == 'y':
            os.remove(db_path)
            print(f"✅ Removed existing database")
    
    # Create new database
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    print("\n📊 Creating tables...")
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_blocked BOOLEAN DEFAULT 0
        )
    ''')
    print("  ✅ users table")
    
    # Create activity logs table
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
    print("  ✅ activity_logs table")
    
    # Create blocked IPs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            reason TEXT,
            blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    print("  ✅ blocked_ips table")
    
    # Create user IP history table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_ip_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    print("  ✅ user_ip_history table")
    
    # Create indexes for performance
    print("\n📈 Creating indexes...")
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_username ON activity_logs(username)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_ip ON activity_logs(ip_address)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON activity_logs(timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_blocked_ips ON blocked_ips(ip_address)')
    print("  ✅ Indexes created")
    
    conn.commit()
    conn.close()
    
    print("\n" + "=" * 60)
    print("✅ DATABASE SETUP COMPLETE!")
    print(f"📁 Database location: {os.path.abspath(db_path)}")
    print("=" * 60)
    
    # Verify tables were created
    verify_tables(db_path)

def verify_tables(db_path):
    """Verify that all tables were created successfully"""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = cursor.fetchall()
    
    print("\n📋 Verifying tables:")
    for table in tables:
        cursor.execute(f"SELECT COUNT(*) FROM {table[0]}")
        count = cursor.fetchone()[0]
        print(f"  ✅ {table[0]}: {count} records")
    
    conn.close()

if __name__ == "__main__":
    setup_database()
    print("\n💡 Next steps:")
    print("   1. Install dependencies: pip install -r backend/requirements.txt")
    print("   2. Start backend: cd backend && python app.py")
    print("   3. Start frontend: cd frontend && python -m http.server 8000")
    print("   4. Open browser: http://127.0.0.1:8000/register.html")