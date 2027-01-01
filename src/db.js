const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { initializeAuditChain } = require('./security');

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
async function seedUsers(db) {
  const users = [
    ['employee', 'Demo Employee', 'EMPLOYEE', process.env.DEMO_EMPLOYEE_PASSWORD || 'employee-demo'],
    ['analyst', 'Demo Analyst', 'ANALYST', process.env.DEMO_ANALYST_PASSWORD || 'analyst-demo'],
    ['admin', 'Demo Administrator', 'ADMIN', process.env.DEMO_ADMIN_PASSWORD || 'admin-demo'],
    ['reviewer', 'Demo Reviewer', 'REVIEWER', process.env.DEMO_REVIEWER_PASSWORD || 'reviewer-demo']
  ];
  const insert = db.prepare('INSERT OR IGNORE INTO users (username,display_name,role,salt,password_hash) VALUES (?,?,?,?,?)');
  for (const [username, display, role, password] of users) {
    const salt = crypto.randomBytes(16).toString('hex');
    insert.run(username, display, role, salt, hashPassword(password, salt));
  }
}
function createDatabase(file = process.env.DB_PATH || './data/decoy-twin.sqlite') {
  const dbPath = file === ':memory:' ? file : path.resolve(file);
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
  for (const version of [1, 2, 3, 4, 5]) {
    const done = db.prepare('SELECT version FROM schema_migrations WHERE version=?').get(version);
    if (done) continue;
    const migration = ['initial', 'person3_security', 'person3_workflow', 'person5_risk', 'provider_call_state'][version - 1];
    db.exec(fs.readFileSync(path.join(__dirname, '..', 'migrations', `${String(version).padStart(3, '0')}_${migration}.sql`), 'utf8'));
    db.prepare('INSERT INTO schema_migrations(version) VALUES (?)').run(version);
  }
  initializeAuditChain(db);
  const userCount = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (!userCount) seedUsers(db);
  return db;
}
function verifyPassword(db, username, password) {
  const row = db.prepare('SELECT id,username,display_name,role,salt,password_hash,active FROM users WHERE username=?').get(username);
  if (!row || !row.active || typeof password !== 'string') return null;
  const actual = Buffer.from(hashPassword(password, row.salt), 'hex');
  const expected = Buffer.from(row.password_hash, 'hex');
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  return { id: row.id, username: row.username, displayName: row.display_name, role: row.role };
}

class SqliteSessionStore extends require('express-session').Store {
  constructor(db) {
    super(); this.db = db;
    this.getStmt = db.prepare('SELECT sess FROM sessions WHERE sid=? AND expires_at>?');
    this.setStmt = db.prepare('INSERT INTO sessions(sid,sess,expires_at) VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess,expires_at=excluded.expires_at');
    this.destroyStmt = db.prepare('DELETE FROM sessions WHERE sid=?');
  }
  get(sid, cb) { try { const r=this.getStmt.get(sid,Date.now()); cb(null,r?JSON.parse(r.sess):null); } catch(e) { cb(e); } }
  set(sid, sess, cb=()=>{}) { try { this.setStmt.run(sid,JSON.stringify(sess),sess.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now()+86400000); cb(); } catch(e) { cb(e); } }
  destroy(sid, cb=()=>{}) { try { this.destroyStmt.run(sid); cb(); } catch(e) { cb(e); } }
  touch(sid, sess, cb=()=>{}) { this.set(sid,sess,cb); }
}
module.exports = { createDatabase, verifyPassword, hashPassword, SqliteSessionStore };
