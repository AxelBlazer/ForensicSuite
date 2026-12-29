'use strict';

const fs = require('fs');
const path = require('path');
const DatabaseSync = require('node:sqlite').DatabaseSync;

console.log('=== Forensicsuite: Remove Demo Data ===');

const dbPath = path.join(process.cwd(), 'forensic_portal.db');
if (!fs.existsSync(dbPath)) {
  console.log('No forensic_portal.db found');
  process.exit(1);
}

const db = new DatabaseSync(dbPath);
db.exec('PRAGMA foreign_keys = OFF');

// Get current users
const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all();
const hasUsers = tables.some(t => t.name === 'users');

if (hasUsers) {
  const users = db.prepare('SELECT * FROM users').all();
  const masterUsers = users.filter(u => u.role && u.role.includes('admin') || u.role === 'admin');
  const regularUsers = users.filter(u => !masterUsers.some(a => a.id === u.id));
  
  console.log(`Current users: ${users.length} (${masterUsers.length} admin, ${regularUsers.length} regular)`);
  
  // Remove regular users
  for (const user of regularUsers) {
    try {
      db.exec(`DELETE FROM users WHERE id=${user.id}`);
      // Try related tables
      const tableNames = ['review_comments', 'password_reset_requests', 'user_2fa'];
      for (const table of tableNames) {
        try {
          db.exec(`DELETE FROM ${table} WHERE user_id=${user.id}`);
        } catch(e) {}
      }
      console.log(`Removed user: ${user.username}`);
    } catch(e) {
      console.log(`Could not remove user ${user.id}:`);
    }
  }
  
  // Clear activity log
  try {
    db.exec('DELETE FROM activity_log');
    console.log('Cleared activity_log');
  } catch(e) {
    console.log('Could not clear activity_log:');
  }
} else {
  console.log('No users table found');
}

// Turn foreign keys back on
db.exec('PRAGMA foreign_keys = ON');
db.close();
console.log('Forensicsuite demo data removed. Admin user(s) preserved.');