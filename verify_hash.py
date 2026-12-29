#!/usr/bin/env python
import sqlite3
import bcrypt
from werkzeug.security import check_password_hash

db_path = 'F:/Personal/Projects/forensicsuite/forensic_portal.db'
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Get the master user
cursor.execute("SELECT id, username, password_hash FROM users WHERE role='admin'")
row = cursor.fetchone()
print(f"User: {row[1]} (ID: {row[0]})")
print(f"Current hash: {row[2][:30] if row[2] else 'None'}")

# Update with new bcrypt hash
password = 'M@$ter@#321'
new_hash = bcrypt.hashpw(password.encode('utf8'), bcrypt.gensalt(rounds=12)).decode('utf8')

cursor.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, row[0]))
conn.commit()

# Verify
cursor.execute("SELECT password_hash FROM users WHERE id=?", (row[0],))
new_stored_hash = cursor.fetchone()[0]
if check_password_hash(password, new_stored_hash):
    print(f"SUCCESS: Password hash updated and verified!")
    print(f"New bcrypt hash: {new_hash[:30]}...")
else:
    print("ERROR: Hash verification failed!")

conn.close()