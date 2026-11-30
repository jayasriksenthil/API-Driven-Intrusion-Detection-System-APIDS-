import sqlite3

conn = sqlite3.connect('security_monitor.db')
cursor = conn.cursor()

# Get all tables
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()

print("="*50)
print("TABLES IN DATABASE:")
print("="*50)

if tables:
    for table in tables:
        print(f"  ✅ {table[0]}")
else:
    print("  ❌ No tables found!")

conn.close()