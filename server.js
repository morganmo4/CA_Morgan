/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
//const crypto = require('crypto');
const { execFile } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
//const JWT_SECRET = 'meridian-dev-key';
try {
  process.loadEnvFile();
} catch {
  // Ignore in case these come form somewhere else
}
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const bcrypt = require('bcrypt');
//const saltRounds = 12;

//const unusedVariable = 123;
//console.log(undeclaredVariable);


function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch  {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', async(req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
    `SELECT id, name, role, password FROM users
     WHERE username = ?`).get(username);
  
  if (!row){
    //const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    return res.redirect('/login?e=' + encodeURIComponent('No such user.'));
  }
  const passwordMatch =  await bcrypt.compare(password,row.password);
  
  if (!passwordMatch) {
    //const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    return res.redirect('/login?e=' + encodeURIComponent('Wrong password.'));
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET);
  res.cookie('token', token);
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const row = db.prepare('SELECT * FROM claims WHERE id = ? and user_id = ?').get(req.params.id, u.uid);
  if (!row) return res.status(404).send('A claim with this ID was not found for '+u.name+', click <a href="/">here</a> to return to your dashboard');
  res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(u && u.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const filename = typeof req.query.f === 'string' ? req.query.f : '';
  if (!/^[a-zA-Z0-9._-]+$/.test(filename)) {
    return res.status(400).send('Invalid filename');
  }

  const receiptsDir = path.resolve(__dirname, 'receipts');
  const filePath = path.resolve(receiptsDir, filename);
  if (!filePath.startsWith(receiptsDir + path.sep)) {
    return res.status(400).send('Invalid path');
  }

  res.sendFile(filePath);
});

app.get('/export', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const month = String(req.query.month || '2026-09');
  if (!/^\d{4}-\d{2}$/.test(month)) {
    return res.status(400).send('Invalid month format');
  }

  //const out = path.join('/tmp', `expenses-${month}.csv`);
  const baseDir = path.resolve('/tmp');
  const out = path.resolve(baseDir, `expenses-${month}.csv`);
  if (!out.startsWith(baseDir + path.sep)) {
    return res.status(400).send('Invalid export path');
  }
  execFile(
    'sqlite3',
    [
      path.join(__dirname, 'expenses.db'),
      '.mode csv',
      `.once ${out}`,
      'SELECT * FROM claims',
    ],
    (err) => {
      if (err) return res.status(500).send('Export failed');
      res.download(out);
    }
  );
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const name = String(req.body.name || '').trim();
  if (!name) return res.status(400).send('Name is required');

  db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, u.uid);
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => res.redirect('https://meridian-expenses.com/'+req.query.next || '/'));

app.get('/debug/config', (req, res) =>
  res.json({ jwtSecret: JWT_SECRET, db: path.join(__dirname, 'expenses.db'), node: process.version }));

app.listen(3000, '127.0.0.1', () =>
  console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
