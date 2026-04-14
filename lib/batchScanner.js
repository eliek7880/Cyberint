const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const BATCH_FILE = path.join(__dirname, '..', 'data', 'batches.json');
const DATA_DIR = path.join(__dirname, '..', 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

let batches = {};
let _runScanCb = null;
let _activeBatch = null;

function loadBatches() {
    try {
        if (fs.existsSync(BATCH_FILE)) batches = JSON.parse(fs.readFileSync(BATCH_FILE, 'utf8'));
    } catch { batches = {}; }
}

function saveBatches() {
    try { fs.writeFileSync(BATCH_FILE, JSON.stringify(batches, null, 2)); } catch {}
}

function setRunScanCallback(cb) { _runScanCb = cb; }

function parseCSV(csvText) {
    const lines = csvText.trim().split('\n').map(l => l.trim()).filter(Boolean);
    if (lines.length < 2) return [];
    // Parse header
    const header = lines[0].toLowerCase().split(',').map(h => h.trim().replace(/"/g, ''));
    const queryIdx = header.indexOf('query');
    const typeIdx = header.indexOf('type');
    if (queryIdx === -1) return [];

    const targets = [];
    for (let i = 1; i < lines.length; i++) {
        const cols = lines[i].split(',').map(c => c.trim().replace(/"/g, ''));
        const query = cols[queryIdx];
        const type = typeIdx !== -1 ? cols[typeIdx] : 'domain';
        if (query) targets.push({ query, type: type || 'domain' });
    }
    return targets;
}

function createBatch(targets, label = '') {
    const id = uuidv4();
    const batch = {
        id,
        label: label || `Batch ${new Date().toISOString().substring(0, 16)}`,
        createdAt: new Date().toISOString(),
        status: 'pending',
        targets: targets.map((t, i) => ({
            index: i,
            query: t.query,
            type: t.type || 'domain',
            status: 'queued',
            sessionId: null,
            error: null,
            startedAt: null,
            completedAt: null,
        })),
        completedCount: 0,
        totalCount: targets.length,
        startedAt: null,
        completedAt: null,
    };
    batches[id] = batch;
    saveBatches();
    return batch;
}

// Progress listeners
const _listeners = new Map();

function addProgressListener(batchId, listener) {
    if (!_listeners.has(batchId)) _listeners.set(batchId, []);
    _listeners.get(batchId).push(listener);
}

function removeProgressListeners(batchId) {
    _listeners.delete(batchId);
}

function notifyProgress(batchId, data) {
    const listeners = _listeners.get(batchId) || [];
    for (const fn of listeners) {
        try { fn(data); } catch {}
    }
}

async function startBatch(batchId) {
    loadBatches();
    const batch = batches[batchId];
    if (!batch) return { error: 'Batch not found' };
    if (batch.status === 'running') return { error: 'Batch already running' };
    if (!_runScanCb) return { error: 'Scan runner not configured' };

    batch.status = 'running';
    batch.startedAt = new Date().toISOString();
    _activeBatch = batchId;
    saveBatches();
    notifyProgress(batchId, { type: 'batch_started', batchId });

    // Run sequentially
    for (const target of batch.targets) {
        if (batch.status === 'cancelled') break;
        target.status = 'running';
        target.startedAt = new Date().toISOString();
        saveBatches();
        notifyProgress(batchId, { type: 'target_started', index: target.index, query: target.query });

        try {
            const sessionId = await _runScanCb(target.query, target.type);
            target.status = 'completed';
            target.sessionId = sessionId;
        } catch (e) {
            target.status = 'failed';
            target.error = e.message;
        }
        target.completedAt = new Date().toISOString();
        batch.completedCount++;
        saveBatches();
        notifyProgress(batchId, {
            type: 'target_completed',
            index: target.index,
            query: target.query,
            status: target.status,
            completedCount: batch.completedCount,
            totalCount: batch.totalCount,
        });
    }

    batch.status = batch.status === 'cancelled' ? 'cancelled' : 'completed';
    batch.completedAt = new Date().toISOString();
    _activeBatch = null;
    saveBatches();
    notifyProgress(batchId, { type: 'batch_completed', status: batch.status });
    removeProgressListeners(batchId);
    return batch;
}

function cancelBatch(batchId) {
    const batch = batches[batchId];
    if (!batch) return false;
    batch.status = 'cancelled';
    saveBatches();
    return true;
}

function getBatch(batchId) {
    loadBatches();
    return batches[batchId] || null;
}

function getAllBatches() {
    loadBatches();
    return Object.values(batches).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
}

function deleteBatch(batchId) {
    if (!batches[batchId]) return false;
    delete batches[batchId];
    saveBatches();
    return true;
}

module.exports = {
    parseCSV, createBatch, startBatch, cancelBatch, getBatch, getAllBatches,
    deleteBatch, setRunScanCallback, addProgressListener, removeProgressListeners,
};
