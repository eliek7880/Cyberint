const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const USERS_FILE = path.join(__dirname, '..', 'config', 'users.json');
const JWT_SECRET_FILE = path.join(__dirname, '..', 'config', '.jwt-secret');
const TOKEN_EXPIRY = 24 * 60 * 60 * 1000; // 24 hours

// Persist JWT secret so tokens survive server restarts
function getJwtSecret() {
    if (process.env.JWT_SECRET) return process.env.JWT_SECRET;
    try {
        if (fs.existsSync(JWT_SECRET_FILE)) return fs.readFileSync(JWT_SECRET_FILE, 'utf8').trim();
    } catch {}
    const secret = crypto.randomBytes(32).toString('hex');
    try {
        const dir = path.dirname(JWT_SECRET_FILE);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(JWT_SECRET_FILE, secret, { mode: 0o600 });
    } catch (e) {
        console.warn('[Auth] Could not persist JWT secret:', e.message);
    }
    return secret;
}
const JWT_SECRET = getJwtSecret();

// Simple JWT implementation (no external dep)
function base64url(str) {
    return Buffer.from(str).toString('base64url');
}

function createToken(payload) {
    const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const body = base64url(JSON.stringify({ ...payload, iat: Date.now(), exp: Date.now() + TOKEN_EXPIRY }));
    const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
    return `${header}.${body}.${signature}`;
}

function verifyToken(token) {
    if (!token) return null;
    try {
        const parts = token.split('.');
        if (parts.length !== 3) return null;
        const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${parts[0]}.${parts[1]}`).digest('base64url');
        if (signature !== parts[2]) return null;
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
        if (payload.exp && payload.exp < Date.now()) return null;
        return payload;
    } catch {
        return null;
    }
}

// Password hashing using built-in crypto (no bcrypt dep)
function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
    const [salt, hash] = stored.split(':');
    const computed = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(computed, 'hex'));
}

// User store
function loadUsers() {
    try {
        if (fs.existsSync(USERS_FILE)) return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    } catch {}
    return [];
}

function saveUsers(users) {
    const dir = path.dirname(USERS_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

function ensureDefaultAdmin() {
    const users = loadUsers();
    if (users.length === 0) {
        const defaultPass = 'admin';
        users.push({
            id: crypto.randomUUID(),
            username: 'admin',
            password: hashPassword(defaultPass),
            role: 'admin',
            createdAt: new Date().toISOString(),
        });
        saveUsers(users);
        console.log('[Auth] Default admin created — username: admin, password: admin');
        console.log('[Auth] CHANGE THIS PASSWORD IMMEDIATELY via Settings > Users');
    }
    return users;
}

function authenticate(username, password) {
    const users = loadUsers();
    const user = users.find(u => u.username === username);
    if (!user) return null;
    if (!verifyPassword(password, user.password)) return null;
    const token = createToken({ id: user.id, username: user.username, role: user.role });
    return { token, user: { id: user.id, username: user.username, role: user.role } };
}

function createUser(username, password, role = 'analyst') {
    const users = loadUsers();
    if (users.find(u => u.username === username)) return { error: 'Username already exists' };
    if (!['admin', 'analyst', 'viewer'].includes(role)) return { error: 'Invalid role' };
    if (password.length < 3) return { error: 'Password too short' };
    const user = {
        id: crypto.randomUUID(),
        username,
        password: hashPassword(password),
        role,
        createdAt: new Date().toISOString(),
    };
    users.push(user);
    saveUsers(users);
    return { user: { id: user.id, username: user.username, role: user.role, createdAt: user.createdAt } };
}

function updateUser(id, updates) {
    const users = loadUsers();
    const idx = users.findIndex(u => u.id === id);
    if (idx === -1) return { error: 'User not found' };
    if (updates.password) users[idx].password = hashPassword(updates.password);
    if (updates.role && ['admin', 'analyst', 'viewer'].includes(updates.role)) users[idx].role = updates.role;
    if (updates.username) {
        if (users.find((u, i) => i !== idx && u.username === updates.username)) return { error: 'Username taken' };
        users[idx].username = updates.username;
    }
    saveUsers(users);
    return { user: { id: users[idx].id, username: users[idx].username, role: users[idx].role } };
}

function deleteUser(id) {
    const users = loadUsers();
    const filtered = users.filter(u => u.id !== id);
    if (filtered.length === users.length) return false;
    // Prevent deleting last admin
    if (!filtered.some(u => u.role === 'admin')) return false;
    saveUsers(filtered);
    return true;
}

function getUsers() {
    return loadUsers().map(u => ({ id: u.id, username: u.username, role: u.role, createdAt: u.createdAt }));
}

// Express middleware
function authMiddleware(req, res, next) {
    // Skip auth for login, static assets, and health check
    const skip = ['/api/auth/login', '/api/auth/setup-check', '/login.html'];
    if (skip.some(p => req.path === p) || !req.path.startsWith('/api/')) return next();

    const header = req.headers.authorization;
    const token = header && header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = verifyToken(token);

    if (!payload) {
        return res.status(401).json({ error: 'Authentication required' });
    }
    req.user = payload;
    next();
}

function requireRole(...roles) {
    return (req, res, next) => {
        if (!req.user) return res.status(401).json({ error: 'Authentication required' });
        if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Insufficient permissions' });
        next();
    };
}

// Check if auth is enabled (users exist)
function isAuthEnabled() {
    const users = loadUsers();
    return users.length > 0;
}

module.exports = {
    ensureDefaultAdmin, authenticate, createUser, updateUser, deleteUser, getUsers,
    authMiddleware, requireRole, verifyToken, createToken, isAuthEnabled,
};
