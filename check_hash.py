#!/usr/bin/env python
import sqlite3
conn = sqlite3.connect('F:/Personal/Projects/forensicsuite/forensic_portal.db')
cursor = conn.cursor()
cursor.execute('SELECT id, username, password_hash, role FROM users WHERE role="admin"')
row = cursor.fetchone()
print('User:', row[1], 'ID:', row[0])
print('Old hash:', row[1][:50])
print('Hash length:', len(row[1]))
conn.close()