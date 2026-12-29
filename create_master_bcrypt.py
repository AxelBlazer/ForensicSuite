#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Create a master user in forensic_portal.db with password M@$ter@#321
using bcrypt (werkzeug.security.generate_password_hash)
"""

import sqlite3
import os
from werkzeug.security import generate_password_hash

# Database path
db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'forensic_portal.db')

if not os.path.exists(db_path):
    print(f"Error: {db_path} not found")
    exit(1)

password = 'M@$ter@#321'
password_hash = generate_password_hash(password)

print(f"Creating master user with password: {password}")
print(f"Hashed password: {password_hash}")

try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Insert master admin user
    cursor.execute(
        "INSERT INTO users (username, display_name, password_hash, role, is_active, created_at, must_change_password) "
        "VALUES (?, ?, ?, 'admin', 1, datetime('now'), 0)",
        ('Master', 'Master Administrator', password_hash)
    )
    
    conn.commit()
    
    # Verify
    cursor.execute("SELECT id, username, role, is_active FROM users WHERE role='admin'")
    rows = cursor.fetchall()
    
    print(f"\nSuccessfully created {len(rows)} master user(s):")
    for row in rows:
        print(f"  ID: {row[0]}, Username: {row[1]}, Role: {row[2]}, Active: {row[3]}")
    
    conn.close()
    print("\nMaster user created successfully using bcrypt!")
    
except sqlite3.IntegrityError as e:
    print(f"Error: User already exists or integrity violation: {e}")
    # Check if master already exists
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT id, username FROM users WHERE role='admin'")
    existing = cursor.fetchall()
    conn.close()
    if existing:
        print(f"Existing admin user(s): {existing}")
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()