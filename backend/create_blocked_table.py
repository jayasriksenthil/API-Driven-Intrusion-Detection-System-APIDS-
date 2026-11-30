import sqlite3

print("="*50)
print("CREATING BLOCKED_IPS TABLE")
print("="*50)

conn = sqlite3.connect('security_monitor.db')
cursor = conn.cursor()

# Create blocked_ips table
cursor.execute('''
    CREATE TABLE IF NOT EXISTS blocked_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE NOT NULL,
        reason TEXT,
        blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
''')

print("✅ blocked_ips table created")

# Verify it exists
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()
print(f"\n📊 All tables: {[t[0] for t in tables]}")

conn.commit()
conn.close()

print("\n✅ Done!")