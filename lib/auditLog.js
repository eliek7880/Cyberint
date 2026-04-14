const fs = require('fs');
const path = require('path');

const LOG_DIR = path.join(__dirname, '..', 'data');
const LOG_FILE = path.join(LOG_DIR, 'audit.jsonl');

if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

function log(action, details = {}, userId = 'admin') {
    const entry = {
        timestamp: new Date().toISOString(),
        action,
        userId,
        ip: details.ip || null,
        query: details.query || null,
        queryType: details.queryType || null,
        sessionId: details.sessionId || null,
        meta: details.meta || null,
    };
    try {
        fs.appendFileSync(LOG_FILE, JSON.stringify(entry) + '\n');
    } catch (e) {
        console.error('[AuditLog] Write failed:', e.message);
    }
    return entry;
}

function getLog(filters = {}) {
    try {
        if (!fs.existsSync(LOG_FILE)) return [];
        const lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n').filter(Boolean);
        let entries = lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

        // Apply filters
        if (filters.action) entries = entries.filter(e => e.action === filters.action);
        if (filters.userId) entries = entries.filter(e => e.userId === filters.userId);
        if (filters.since) {
            const since = new Date(filters.since);
            entries = entries.filter(e => new Date(e.timestamp) >= since);
        }
        if (filters.query) entries = entries.filter(e => e.query && e.query.toLowerCase().includes(filters.query.toLowerCase()));

        // Sort newest first
        entries.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

        // Limit
        const limit = filters.limit || 500;
        return entries.slice(0, limit);
    } catch (e) {
        console.error('[AuditLog] Read failed:', e.message);
        return [];
    }
}

function getStats() {
    const entries = getLog({ limit: 10000 });
    const actions = {};
    const users = {};
    const daily = {};

    for (const e of entries) {
        actions[e.action] = (actions[e.action] || 0) + 1;
        users[e.userId] = (users[e.userId] || 0) + 1;
        const day = e.timestamp.substring(0, 10);
        daily[day] = (daily[day] || 0) + 1;
    }

    return { totalEntries: entries.length, actions, users, daily };
}

function purge(beforeDate) {
    try {
        if (!fs.existsSync(LOG_FILE)) return 0;
        const lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n').filter(Boolean);
        const cutoff = new Date(beforeDate);
        const kept = lines.filter(l => {
            try { return new Date(JSON.parse(l).timestamp) >= cutoff; } catch { return true; }
        });
        fs.writeFileSync(LOG_FILE, kept.join('\n') + (kept.length ? '\n' : ''));
        return lines.length - kept.length;
    } catch (e) {
        return 0;
    }
}

module.exports = { log, getLog, getStats, purge };
