require('dotenv').config();
const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const db = require('./db');
const {
  registerSchema,
  loginSchema,
} = require('./validation');

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  // eslint-disable-next-line no-console
  console.warn('WARNING: JWT_SECRET not set. Set it in .env');
}

// --- Helpers: DB wrappers
function dbGet(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row);
    });
  });
}

function dbRun(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function runCallback(err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

async function findUserByEmailOrUsername(identifier) {
  const lower = identifier.toLowerCase();
  return dbGet(
    'SELECT id, email, username, password_hash as passwordHash, created_at as createdAt FROM users WHERE email = ? OR username = ? LIMIT 1',
    [lower, lower]
  );
}

async function findUserById(id) {
  return dbGet(
    'SELECT id, email, username, password_hash as passwordHash, created_at as createdAt FROM users WHERE id = ? LIMIT 1',
    [id]
  );
}

async function isEmailOrUsernameTaken(email, username) {
  const row = await dbGet(
    'SELECT email, username FROM users WHERE email = ? OR username = ? LIMIT 1',
    [email.toLowerCase(), username.toLowerCase()]
  );
  return row ? { emailTaken: row.email === email.toLowerCase(), usernameTaken: row.username === username.toLowerCase() } : { emailTaken: false, usernameTaken: false };
}

// --- Helpers: Auth
function signAuthToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}

function verifyAuthToken(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch (_e) {
    return null;
  }
}

function setAuthCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production';
  res.cookie('auth_token', token, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    path: '/',
  });
}

function clearAuthCookie(res) {
  const isProd = process.env.NODE_ENV === 'production';
  res.clearCookie('auth_token', {
    httpOnly: true,
    secure: isProd,
    sameSite: 'lax',
    path: '/',
  });
}

// --- App setup
const app = express();
app.set('trust proxy', true);

app.use(
  helmet({
    contentSecurityPolicy: false, // keep simple for demo UI
  })
);
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
app.use(
  cors({
    origin: true,
    credentials: true,
  })
);

// Static files
app.use(express.static(path.join(__dirname, '..', 'public')));

// Rate limits
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});
const loginLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20, // 20 login attempts per 10 minutes per IP
  standardHeaders: true,
  legacyHeaders: false,
});

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

// Me endpoint
app.get('/api/me', async (req, res) => {
  const token = req.cookies.auth_token;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  const decoded = verifyAuthToken(token);
  if (!decoded) return res.status(401).json({ error: 'Invalid token' });
  const user = await findUserById(decoded.sub);
  if (!user) return res.status(401).json({ error: 'User not found' });
  res.json({ user: { id: user.id, email: user.email, username: user.username, createdAt: user.createdAt } });
});

// Register
app.post('/api/register', authLimiter, async (req, res) => {
  try {
    const parsed = registerSchema.parse(req.body);
    const email = parsed.email.trim().toLowerCase();
    const username = parsed.username.trim().toLowerCase();
    const password = parsed.password;

    // Extra validation: password should not contain email/username substrings
    const loweredPassword = password.toLowerCase();
    if (loweredPassword.includes(username) || loweredPassword.includes(email.split('@')[0])) {
      return res.status(400).json({ error: 'Password must not contain your username or email name' });
    }

    const taken = await isEmailOrUsernameTaken(email, username);
    if (taken.emailTaken || taken.usernameTaken) {
      return res.status(409).json({
        error: 'Email or username already taken',
        details: { emailTaken: taken.emailTaken, usernameTaken: taken.usernameTaken },
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const result = await dbRun(
      'INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)',
      [email, username, passwordHash]
    );
    const user = await findUserById(result.lastID);

    const token = signAuthToken({ sub: user.id, username: user.username });
    setAuthCookie(res, token);
    res.status(201).json({ user: { id: user.id, email: user.email, username: user.username, createdAt: user.createdAt } });
  } catch (err) {
    if (err && err.errors) {
      return res.status(400).json({ error: 'Validation failed', details: err.errors.map(e => ({ path: e.path, message: e.message })) });
    }
    // eslint-disable-next-line no-console
    console.error(err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login
app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const parsed = loginSchema.parse(req.body);
    const identifier = parsed.emailOrUsername.trim().toLowerCase();
    const password = parsed.password;

    const user = await findUserByEmailOrUsername(identifier);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const token = signAuthToken({ sub: user.id, username: user.username });
    setAuthCookie(res, token);
    res.json({ user: { id: user.id, email: user.email, username: user.username, createdAt: user.createdAt } });
  } catch (err) {
    if (err && err.errors) {
      return res.status(400).json({ error: 'Validation failed', details: err.errors.map(e => ({ path: e.path, message: e.message })) });
    }
    // eslint-disable-next-line no-console
    console.error(err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Logout
app.post('/api/logout', (_req, res) => {
  clearAuthCookie(res);
  res.json({ ok: true });
});

// Fallback to index.html for root
app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`Auth server listening on http://localhost:${PORT}`);
});
