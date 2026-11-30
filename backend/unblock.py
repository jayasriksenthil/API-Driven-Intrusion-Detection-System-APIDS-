import sqlite3
import os
import sys

def unblock_ip():
    """Unblock all IP addresses"""
    
    # Find the database file
    db_path = None
    
    # Check current directory
    if os.path.exists('security_monitor.db'):
        db_path = 'security_monitor.db'
    # Check parent directory (if running from backend folder)
    elif os.path.exists('../security_monitor.db'):
        db_path = '../security_monitor.db'
    # Check D:\CN directly
    elif os.path.exists('D:/CN/security_monitor.db'):
        db_path = 'D:/CN/security_monitor.db'
    
    if not db_path:
        print("="*50)
        print("❌ ERROR: Database not found!")
        print("="*50)
        print("Please make sure security_monitor.db exists in D:\\CN")
        return False
    
    try:
        # Connect to database
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Create table if it doesn't exist
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT,
                blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Delete all blocked IPs
        cursor.execute("DELETE FROM blocked_ips")
        deleted_count = cursor.rowcount
        
        conn.commit()
        conn.close()
        
        print("="*50)
        print("✅ IP UNBLOCKED SUCCESSFULLY!")
        print("="*50)
        print(f"   Unblocked {deleted_count} IP(s)")
        print("="*50)
        print("\n👉 You can now login at:")
        print("   http://127.0.0.1:8000/login.html")
        print("="*50)
        
        return True
        
    except Exception as e:
        print("="*50)
        print(f"❌ ERROR: {str(e)}")
        print("="*50)
        return False

if __name__ == "__main__":
    unblock_ip()
    input("\nPress Enter to close...")