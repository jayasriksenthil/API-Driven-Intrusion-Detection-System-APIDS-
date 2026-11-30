import sqlite3

print("="*50)
print("UNBLOCKING IP")
print("="*50)

conn = sqlite3.connect('security_monitor.db')
cursor = conn.cursor()

# Check if table exists
cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='blocked_ips'")
if cursor.fetchone():
    # Delete blocked IPs
    cursor.execute("DELETE FROM blocked_ips")
    deleted = cursor.rowcount
    print(f"✅ Deleted {deleted} blocked IP(s)")
else:
    print("⚠️ blocked_ips table doesn't exist yet")
    print("   Run: python create_blocked_table.py first")

conn.commit()
conn.close()

print("\n✅ IP unblocked! You can now login.")