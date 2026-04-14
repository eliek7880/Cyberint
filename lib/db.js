const fs = require('fs');
const fsPromises = require('fs').promises;
const path = require('path');

const DB_DIR = path.join(__dirname, '..', 'reports');

// Ensure reports directory exists
if (!fs.existsSync(DB_DIR)) {
    fs.mkdirSync(DB_DIR, { recursive: true });
}

let historyCache = null;
let historyCacheTime = 0;
const HISTORY_CACHE_TTL = 30_000; // 30 seconds

function invalidateHistoryCache() {
    historyCache = null;
    historyCacheTime = 0;
}

const LRU_MAX = 10;
const reportLRU = new Map(); // Map preserves insertion order

function lruGet(key) {
    if (!reportLRU.has(key)) return undefined;
    const value = reportLRU.get(key);
    // Move to end (most recently used)
    reportLRU.delete(key);
    reportLRU.set(key, value);
    return value;
}

function lruSet(key, value) {
    if (reportLRU.has(key)) {
        reportLRU.delete(key);
    } else if (reportLRU.size >= LRU_MAX) {
        // Evict oldest (first key)
        const oldest = reportLRU.keys().next().value;
        reportLRU.delete(oldest);
    }
    reportLRU.set(key, value);
}

function lruDelete(key) {
    reportLRU.delete(key);
}

function parseHistoryEntry(file) {
    // e.g. osint_example.com_domain_85_1730000000000.json
    const parts = file.replace('.json', '').split('_');
    if (parts.length < 5) return null;

    // Extract from right to left to avoid issues with queries containing underscores
    const timestamp = parseInt(parts.pop(), 10);
    const score = parseInt(parts.pop(), 10);
    const type = parts.pop();
    const query = parts.slice(1).join('_'); // Rejoin anything in the middle

    return {
        id: file, // the filename is the ID
        query,
        type,
        score,
        timestamp,
        date: new Date(timestamp).toISOString()
    };
}

function saveReport(session) {
    if (!session || !session.query) return;

    // Save minimal metadata in the filename for easy parsing without reading massive files
    const safeQuery = session.query.replace(/[^a-zA-Z0-9.-]/g, '_');
    const timestamp = Date.now();
    const type = session.queryType || 'unknown';
    const score = session.threatScore ? session.threatScore.score : 0;
    const filename = `osint_${safeQuery}_${type}_${score}_${timestamp}.json`;

    const filepath = path.join(DB_DIR, filename);

    try {
        fs.writeFileSync(filepath, JSON.stringify(session, null, 2), 'utf8');
        console.log(`Report saved to disk: ${filename}`);
        // Invalidate history cache since we added a new file
        invalidateHistoryCache();
        return filename;
    } catch (err) {
        console.error('Failed to save report to disk:', err);
        return null;
    }
}

function getReportHistory() {
    // Return cached history if still valid
    const now = Date.now();
    if (historyCache && (now - historyCacheTime) < HISTORY_CACHE_TTL) {
        return historyCache;
    }

    try {
        const files = fs.readdirSync(DB_DIR).filter(f => f.endsWith('.json') && f.startsWith('osint_'));

        const history = files.map(parseHistoryEntry).filter(Boolean);

        // Sort descending by timestamp (newest first)
        history.sort((a, b) => b.timestamp - a.timestamp);

        // Update cache
        historyCache = history;
        historyCacheTime = now;

        return history;
    } catch (err) {
        console.error('Failed to read report history:', err);
        return [];
    }
}

/**
 * Async version of getReportHistory using fs.promises.readdir
 * with the same 30-second TTL cache.
 */
async function getReportHistoryAsync() {
    // Return cached history if still valid
    const now = Date.now();
    if (historyCache && (now - historyCacheTime) < HISTORY_CACHE_TTL) {
        return historyCache;
    }

    try {
        const files = (await fsPromises.readdir(DB_DIR)).filter(f => f.endsWith('.json') && f.startsWith('osint_'));

        const history = files.map(parseHistoryEntry).filter(Boolean);

        // Sort descending by timestamp (newest first)
        history.sort((a, b) => b.timestamp - a.timestamp);

        // Update cache
        historyCache = history;
        historyCacheTime = now;

        return history;
    } catch (err) {
        console.error('Failed to read report history:', err);
        return [];
    }
}

function getReportContent(filename) {
    // Check LRU cache first
    const cached = lruGet(filename);
    if (cached !== undefined) return cached;

    try {
        const filepath = path.join(DB_DIR, filename);
        if (!fs.existsSync(filepath)) return null;

        const content = fs.readFileSync(filepath, 'utf8');
        const parsed = JSON.parse(content);

        // Store in LRU cache
        lruSet(filename, parsed);

        return parsed;
    } catch (err) {
        console.error(`Failed to read report file ${filename}:`, err);
        return null;
    }
}

/**
 * Async version of getReportContent using fs.promises.readFile
 * with the same LRU cache (last 10 reports).
 */
async function getReportContentAsync(filename) {
    // Check LRU cache first
    const cached = lruGet(filename);
    if (cached !== undefined) return cached;

    try {
        const filepath = path.join(DB_DIR, filename);
        const content = await fsPromises.readFile(filepath, 'utf8');
        const parsed = JSON.parse(content);

        // Store in LRU cache
        lruSet(filename, parsed);

        return parsed;
    } catch (err) {
        if (err.code === 'ENOENT') return null;
        console.error(`Failed to read report file ${filename}:`, err);
        return null;
    }
}

/**
 * Stream a report file to an HTTP response (for large files).
 * Falls back to cached content if available.
 */
function streamReportToResponse(filename, res) {
    // If cached, just send the cached object (fast path)
    const cached = lruGet(filename);
    if (cached !== undefined) {
        res.json(cached);
        return;
    }

    const filepath = path.join(DB_DIR, filename);
    if (!fs.existsSync(filepath)) {
        res.status(404).json({ error: 'Report not found' });
        return;
    }

    res.setHeader('Content-Type', 'application/json');
    const stream = fs.createReadStream(filepath, { encoding: 'utf8' });
    stream.on('error', (err) => {
        console.error(`Failed to stream report file ${filename}:`, err);
        if (!res.headersSent) {
            res.status(500).json({ error: 'Failed to read report' });
        }
    });
    stream.pipe(res);
}

// Ensure at least basic session metadata structures if they are missing
function sanitizeSessionForDisk(session) {
    if (!session.threatScore) {
        session.threatScore = { score: 0, riskLevel: 'LOW', factors: [], recommendations: [] };
    }
    return session;
}

function deleteReport(filename) {
    // Only allow deleting osint_ .json files to prevent path traversal
    if (!filename || !filename.endsWith('.json') || !filename.startsWith('osint_') || filename.includes('/') || filename.includes('..')) return false;
    const filepath = path.join(DB_DIR, filename);
    try {
        if (!fs.existsSync(filepath)) return false;
        fs.unlinkSync(filepath);
        // Invalidate caches
        lruDelete(filename);
        invalidateHistoryCache();
        return true;
    } catch (err) {
        console.error('Failed to delete report:', err);
        return false;
    }
}

function getPreviousReport(query, type) {
    try {
        const history = getReportHistory();
        const safeQuery = query.replace(/[^a-zA-Z0-9.-]/g, '_');
        // Find the most recent report for the same query+type (skip the very latest which is the current one)
        const matches = history.filter(h => h.query === safeQuery && h.type === type);
        if (matches.length < 2) return null;
        // matches[0] is current, matches[1] is previous
        return getReportContent(matches[1].id);
    } catch (e) {
        return null;
    }
}

module.exports = {
    saveReport,
    getReportHistory,
    getReportHistoryAsync,
    getReportContent,
    getReportContentAsync,
    streamReportToResponse,
    deleteReport,
    sanitizeSessionForDisk,
    getPreviousReport,
    invalidateHistoryCache,
};
