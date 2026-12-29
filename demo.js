'use strict';

const fs = require('fs');
const path = require('path');
const DatabaseSync = require('node:sqlite').DatabaseSync;

console.log('=== Forensicsuite: Provide Demo Data ===');

// Check if database exists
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
      // Try to clean related tables - use generic approach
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
  
  // Insert sample activity log entries only (safest option)
  const sampleActivities = [
    { userId: 1, username: 'Master', action: 'Case loaded', details: 'Loaded forensic case: Company forensic analysis', timestamp: new Date().toISOString() },
    { userId: 1, username: 'Master', action: 'Evidence processed', details: 'Processed digital evidence from case review', timestamp: new Date(Date.now() - 86400000).toISOString() },
  ];
  
  for (const act of sampleActivities) {
    try {
      db.exec(`INSERT INTO activity_log (user_id, username, action, details, timestamp) VALUES (${act.userId}, '${act.username}', '${act.action.replace(/'/g, "''")}', '${act.details.replace(/'/g, "''")}', '${act.timestamp}')`);
      console.log(`Inserted activity log: ${act.action}`);
    } catch(e) {
      console.log(`Could not insert activity log: ${e.message}`);
    }
  }
} else {
  console.log('No users table found - inserting minimal demo data');
}

// Turn foreign keys back on
db.exec('PRAGMA foreign_keys = ON');
db.close();
console.log('\nForensicsuite demo data ready!');