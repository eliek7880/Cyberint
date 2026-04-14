const fs = require('fs');
const path = require('path');

const TRIAGE_FILE = path.join(__dirname, '..', 'data', 'triage.json');
const DATA_DIR = path.join(__dirname, '..', 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

let triageData = {};

function load() {
    try {
        if (fs.existsSync(TRIAGE_FILE)) triageData = JSON.parse(fs.readFileSync(TRIAGE_FILE, 'utf8'));
    } catch { triageData = {}; }
}

function save() {
    try { fs.writeFileSync(TRIAGE_FILE, JSON.stringify(triageData, null, 2)); } catch {}
}

function resultKey(result) {
    if (!result || !result.data) return null;
    const d = result.data;
    const identifier = d.email || d.domain || d.subdomain || d.ip || d.url || d.breachName || d.name || d.platform || d.id || d.cveId || '';
    return `${result.source}::${result.type}::${identifier}`;
}

const VALID_STATUSES = ['confirmed', 'false_positive', 'needs_investigation', 'unreviewed'];

function setStatus(key, status, note = '', userId = 'admin') {
    if (!key || !VALID_STATUSES.includes(status)) return null;
    load();
    triageData[key] = {
        status,
        note,
        userId,
        updatedAt: new Date().toISOString(),
    };
    save();
    return triageData[key];
}

function getStatus(key) {
    load();
    return triageData[key] || null;
}

function getForSession(session) {
    if (!session || !session.results) return {};
    load();
    const result = {};
    for (const r of session.results) {
        const key = resultKey(r);
        if (key && triageData[key]) {
            result[key] = triageData[key];
        }
    }
    return result;
}

function getStats() {
    load();
    const counts = { confirmed: 0, false_positive: 0, needs_investigation: 0, total: 0 };
    for (const v of Object.values(triageData)) {
        counts.total++;
        if (counts[v.status] !== undefined) counts[v.status]++;
    }
    return counts;
}

function getAll() {
    load();
    return triageData;
}

function remove(key) {
    load();
    if (triageData[key]) {
        delete triageData[key];
        save();
        return true;
    }
    return false;
}

function bulkSet(entries, userId = 'admin') {
    load();
    let count = 0;
    for (const { key, status, note } of entries) {
        if (key && VALID_STATUSES.includes(status)) {
            triageData[key] = { status, note: note || '', userId, updatedAt: new Date().toISOString() };
            count++;
        }
    }
    save();
    return count;
}

module.exports = { resultKey, setStatus, getStatus, getForSession, getStats, getAll, remove, bulkSet, VALID_STATUSES };
