const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const CACHE_DIR = path.join(__dirname, '..', 'cache');
const CACHE_TTL = 24 * 60 * 60 * 1000; // 24 hours

class ResultCache {
    constructor() {
        this.memoryCache = new Map();
        // Ensure cache dir
        if (!fs.existsSync(CACHE_DIR)) fs.mkdirSync(CACHE_DIR, { recursive: true });
        this.loadFromDisk();
    }

    getCacheKey(query, queryType) {
        return crypto.createHash('md5').update(`${queryType}:${query.toLowerCase().trim()}`).digest('hex');
    }

    get(query, queryType) {
        const key = this.getCacheKey(query, queryType);
        const entry = this.memoryCache.get(key);
        if (!entry) return null;
        if (Date.now() - entry.timestamp > CACHE_TTL) {
            this.memoryCache.delete(key);
            this.removeFromDisk(key);
            return null;
        }
        return entry;
    }

    set(query, queryType, session) {
        const key = this.getCacheKey(query, queryType);
        const entry = {
            query,
            queryType,
            timestamp: Date.now(),
            cachedAt: new Date().toISOString(),
            session: {
                id: session.id,
                query: session.query,
                queryType: session.queryType,
                startTime: session.startTime,
                endTime: session.endTime,
                results: session.results,
                summary: session.summary,
                engineStatus: session.engineStatus,
                threatScore: session.threatScore,
            }
        };
        this.memoryCache.set(key, entry);
        this.saveToDisk(key, entry);
    }

    saveToDisk(key, entry) {
        try {
            const filePath = path.join(CACHE_DIR, `${key}.json`);
            fs.writeFileSync(filePath, JSON.stringify(entry), 'utf8');
        } catch (e) { }
    }

    removeFromDisk(key) {
        try {
            const filePath = path.join(CACHE_DIR, `${key}.json`);
            if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
        } catch (e) { }
    }

    loadFromDisk() {
        try {
            const files = fs.readdirSync(CACHE_DIR).filter(f => f.endsWith('.json'));
            for (const file of files) {
                const data = JSON.parse(fs.readFileSync(path.join(CACHE_DIR, file), 'utf8'));
                if (Date.now() - data.timestamp < CACHE_TTL) {
                    this.memoryCache.set(file.replace('.json', ''), data);
                } else {
                    fs.unlinkSync(path.join(CACHE_DIR, file));
                }
            }
        } catch (e) { }
    }

    deleteByQuery(query, queryType) {
        const key = this.getCacheKey(query, queryType);
        this.memoryCache.delete(key);
        this.removeFromDisk(key);
    }

    clear() {
        this.memoryCache.clear();
        try {
            const files = fs.readdirSync(CACHE_DIR).filter(f => f.endsWith('.json'));
            files.forEach(f => fs.unlinkSync(path.join(CACHE_DIR, f)));
        } catch (e) { }
    }

    getStats() {
        const entries = [...this.memoryCache.values()];
        return {
            totalCached: entries.length,
            queries: entries.map(e => ({ query: e.query, type: e.queryType, cachedAt: e.cachedAt })),
        };
    }
}

module.exports = new ResultCache();
