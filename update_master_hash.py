#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Update the master user's password hash in forensic_portal.db to bcrypt
"""

import sqlite3
import os
from werkzeug.security import check_password_hash, generate_password_hash

# Database path
db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'forensic_portal.db')

if not os.path.exists(db_path):
    print(f"Error: {db_path} not found")
    exit(1)

password = 'M@$ter@#321'

try:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Get the existing master user
    cursor.execute("SELECT id, password_hash FROM users WHERE role='admin'")
    row = cursor.fetchone()
    
    if not row:
        print("No admin user found")
        exit(1)
    
    user_id = row[0]
    old_hash = row[1]
    
    print(f"Existing master user ID: {user_id}")
    print(f"Old password hash type: {type(old_hash).__name__}")
    
    # Generate new bcrypt hash
    new_hash = generate_password_hash(password)
    
    # Update the password hash
    cursor.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, user_id))
    conn.commit()
    
    # Verify the new hash works
    cursor.execute("SELECT password_hash FROM users WHERE id=?", (user_id,))
    new_stored_hash = cursor.fetchone()[0]
    
    # Use werkzeug's check_password_hash to verify
    if check_password_hash(password, new_stored_hash):
        print(f"\nMaster user password hash updated successfully to bcrypt!")
        print(f"User ID: {user_id}")
        print(f"New bcrypt hash: {new_hash[:50]}...")
    else:
        print("ERROR: New hash does not verify the password!")
        
    conn.close()
    
except Exception as e:
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()