'use strict';

/**
 * Resolve engine function reference from the engine registry.
 * Engine functions are loaded once at startup via require() in server.js.
 * The stageRegistry references them by name string; this maps name → function.
 */
function buildEngineMap(engineImports) {
    // engineImports = { whoisLookup: fn, dnsLookup: fn, ... }
    return new Map(Object.entries(engineImports));
}

/**
 * Create a timeout wrapper for an async function.
 */
function withTimeout(fn, ms, name) {
    return (...args) => new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`${name} timed out after ${ms}ms`)), ms);
        fn(...args)
            .then(result => { clearTimeout(timer); resolve(result); })
            .catch(err => { clearTimeout(timer); reject(err); });
    });
}

/**
 * Run a single engine against a single target.
 * Returns results array (never throws — catches and returns empty).
 */
async function runSingle(engineFn, target, queryType, timeout, engineName) {
    try {
        const fn = withTimeout(engineFn, timeout, engineName);
        const results = await fn(target, queryType);
        return Array.isArray(results) ? results : [];
    } catch (err) {
        return [];
    }
}

/**
 * Run an engine within the pipeline context.
 *
 * @param {Object} engineDef - Engine definition from stageRegistry
 * @param {string} query - Original query
 * @param {string} queryType - Query type (domain, ip, email, etc.)
 * @param {ScanContext} ctx - Shared scan context
 * @param {Function} engineFn - The actual engine function
 * @param {string} stageId - Current stage ID
 * @param {Function} send - SSE send function
 * @param {Object} engineHealth - Health tracking object
 * @returns {Object} { results, duration, error }
 */
async function runEngineWithContext(engineDef, query, queryType, ctx, engineFn, stageId, send, engineHealth) {
    const name = engineDef.name;
    const start = Date.now();

    // Check condition (e.g., SQLMap only runs if form URLs exist)
    if (engineDef.condition && !engineDef.condition(ctx)) {
        send('engine_skip', { name, stage: stageId, reason: 'condition not met' });
        return { results: [], duration: 0, skipped: true };
    }

    // Determine targets
    let targets;
    if (engineDef.getTargets) {
        targets = engineDef.getTargets(ctx, query);
        if (!targets || targets.length === 0) {
            // Fallback to raw query if getTargets returns nothing
            targets = [query];
        }
    } else {
        targets = [query];
    }

    send('engine_start', {
        name,
        stage: stageId,
        targetCount: targets.length,
    });

    let allResults = [];
    let error = null;

    try {
        if (name === 'BruteForce') {
            try {
                const bf = require('./engines/bruteForce');
                // Set up progress callback to emit SSE events
                bf.setProgressCallback((level, message) => {
                    send('engine_progress', {
                        name,
                        stage: stageId,
                        level: level || 'info',
                        message: message || '',
                    });
                });

                const bfResults = await runSingle(engineFn, targets[0], queryType, engineDef.timeout, name);
                allResults = bfResults;

                // Clear the progress callback
                bf.setProgressCallback(() => {});

                // Extract BF-specific artifacts into context (handles d.paths
                // which the generic ingestResults misses for directory_bruteforce).
                // NOTE: Do NOT push results here — the common ctx.ingestResults()
                // call below handles pushing to allResults & stageResults for ALL
                // engines including BruteForce, avoiding the double-push bug.
                _ingestBruteForceResults(allResults, ctx, stageId);
            } catch (bfErr) {
                try { require('./engines/bruteForce').setProgressCallback(() => {}); } catch {}
                throw bfErr; // let outer catch handle error reporting
            }
        } else if (engineDef.fanOut) {
            // Fan-out mode: engine receives ALL targets at once (e.g., HTTPX batch probing)
            // Some engines like HTTPX/Nuclei accept arrays internally
            // We try batch first, fall back to individual
            try {
                const batchResult = await runSingle(engineFn, targets.join ? targets[0] : query, queryType, engineDef.timeout, name);
                allResults = batchResult;
            } catch {
                // Fallback to individual
                for (const target of targets.slice(0, 20)) {
                    const results = await runSingle(engineFn, target, queryType, engineDef.timeout, name);
                    allResults.push(...results);
                }
            }
        } else if (targets.length === 1) {
            // Single target — most common case
            allResults = await runSingle(engineFn, targets[0], queryType, engineDef.timeout, name);
        } else {
            // Multi-target: run in parallel batches of 5
            const BATCH_SIZE = 5;
            for (let i = 0; i < targets.length; i += BATCH_SIZE) {
                const batch = targets.slice(i, i + BATCH_SIZE);
                const settled = await Promise.allSettled(
                    batch.map(t => runSingle(engineFn, t, queryType, engineDef.timeout, name))
                );
                for (const result of settled) {
                    if (result.status === 'fulfilled') allResults.push(...result.value);
                }
            }
        }

        // Ingest results into context with provenance + discovery notifications
        const discoveries = [];
        ctx.ingestResults(allResults, name, stageId, (artifact) => {
            discoveries.push(artifact);
            send('discovery', {
                artifact: artifact.value,
                type: artifact.type,
                source: name,
                stage: stageId,
            });
        });

        const duration = Date.now() - start;

        // Track health
        if (engineHealth) {
            engineHealth.record(name, {
                status: allResults.length > 0 ? 'healthy' : 'empty',
                duration,
                resultCount: allResults.length,
                targetCount: targets.length,
                discoveryCount: discoveries.length,
                timestamp: Date.now(),
            });
        }

        send('engine_complete', {
            name,
            stage: stageId,
            count: allResults.length,
            discoveries: discoveries.length,
            duration,
            targets: targets.length,
        });

        return { results: allResults, duration, error: null };

    } catch (err) {
        error = err.message;
        const duration = Date.now() - start;

        if (engineHealth) {
            engineHealth.record(name, {
                status: 'error',
                error: err.message,
                duration,
                timestamp: Date.now(),
            });
        }

        send('engine_error', {
            name,
            stage: stageId,
            error: err.message,
            duration,
        });

        return { results: [], duration, error: err.message };
    }
}

/**
 * Simple engine health tracker.
 */
class EngineHealthTracker {
    constructor() {
        this.history = new Map(); // engineName → [{status, duration, resultCount, timestamp, ...}]
    }

    record(engineName, entry) {
        if (!this.history.has(engineName)) this.history.set(engineName, []);
        const hist = this.history.get(engineName);
        hist.push(entry);
        // Keep last 50 entries per engine
        if (hist.length > 50) hist.splice(0, hist.length - 50);
    }

    getStatus(engineName) {
        const hist = this.history.get(engineName);
        if (!hist || hist.length === 0) return 'unknown';
        const recent = hist.slice(-5);
        const errors = recent.filter(h => h.status === 'error').length;
        if (errors >= 3) return 'error';
        if (errors >= 1) return 'degraded';
        const empties = recent.filter(h => h.status === 'empty').length;
        if (empties >= 3) return 'degraded';
        return 'healthy';
    }

    getSummary() {
        const summary = { healthy: 0, degraded: 0, error: 0, unknown: 0, engines: {} };
        for (const [name] of this.history) {
            const status = this.getStatus(name);
            summary[status]++;
            summary.engines[name] = {
                status,
                lastRun: this.history.get(name).slice(-1)[0],
                avgDuration: this._avgDuration(name),
            };
        }
        return summary;
    }

    _avgDuration(engineName) {
        const hist = this.history.get(engineName);
        if (!hist || hist.length === 0) return 0;
        const durations = hist.filter(h => h.duration).map(h => h.duration);
        return durations.length > 0 ? Math.round(durations.reduce((a, b) => a + b, 0) / durations.length) : 0;
    }
}

/**
 * Extract discovered assets from brute-force results into ScanContext.
 * BruteForce results use specific types that need targeted extraction.
 */
function _ingestBruteForceResults(results, ctx, stageId) {
    if (!Array.isArray(results)) return;
    const source = 'BruteForce';

    for (const r of results) {
        const d = r.data || {};

        // Subdomain brute-force → add discovered subdomains
        if (r.type === 'subdomain_bruteforce' && Array.isArray(d.subdomains)) {
            for (const s of d.subdomains) {
                const sub = typeof s === 'string' ? s : s?.subdomain;
                if (sub) ctx.addSubdomain(sub, source, stageId);
                // Also extract IPs from subdomain results
                if (s?.ip) ctx.addIP(s.ip, source, stageId);
            }
        }

        // Directory brute-force → construct live URLs
        if (r.type === 'directory_bruteforce' && Array.isArray(d.paths || d.directories)) {
            for (const dir of (d.paths || d.directories)) {
                const url = dir.url || (dir.path ? `https://${ctx.query}${dir.path}` : null);
                if (url) ctx.addLiveUrl(url, source, stageId);
            }
        }

        // API brute-force → add to apiUrls
        if (r.type === 'api_bruteforce' && Array.isArray(d.endpoints)) {
            for (const ep of d.endpoints) {
                const url = ep.url || (ep.path ? `https://${ctx.query}${ep.path}` : null);
                if (url) {
                    ctx.addLiveUrl(url, source, stageId);
                    ctx.apiUrls.add(url);
                }
            }
        }

        // File brute-force → add to sensitiveUrls
        if (r.type === 'file_bruteforce' && Array.isArray(d.files)) {
            for (const f of d.files) {
                const url = f.url || (f.path ? `https://${ctx.query}${f.path}` : null);
                if (url) {
                    ctx.addLiveUrl(url, source, stageId);
                    ctx.sensitiveUrls.add(url);
                }
            }
        }

        // Backup brute-force → add to sensitiveUrls
        if (r.type === 'backup_bruteforce' && Array.isArray(d.backups || d.files)) {
            for (const b of (d.backups || d.files)) {
                const url = b.url || (b.path ? `https://${ctx.query}${b.path}` : null);
                if (url) {
                    ctx.addLiveUrl(url, source, stageId);
                    ctx.sensitiveUrls.add(url);
                }
            }
        }

        // Hidden route brute-force → add to liveUrls
        if (r.type === 'hidden_route_bruteforce' && Array.isArray(d.routes)) {
            for (const route of d.routes) {
                const url = route.url || (route.path ? `https://${ctx.query}${route.path}` : null);
                if (url) ctx.addLiveUrl(url, source, stageId);
            }
        }

        // VHost brute-force → add to subdomains
        if (r.type === 'vhost_bruteforce' && Array.isArray(d.vhosts)) {
            for (const v of d.vhosts) {
                const hostname = typeof v === 'string' ? v : (v?.hostname || v?.vhost);
                if (hostname) ctx.addSubdomain(hostname, source, stageId);
                if (v?.ip) ctx.addIP(v.ip, source, stageId);
            }
        }

        // Technology-specific brute-force → add to liveUrls + sensitiveUrls
        if (r.type === 'tech_specific_bruteforce' && Array.isArray(d.paths)) {
            for (const p of d.paths) {
                const url = p.url || (p.path ? `https://${ctx.query}${p.path}` : null);
                if (url) {
                    ctx.addLiveUrl(url, source, stageId);
                    if (p.patterns?.length > 0) ctx.sensitiveUrls.add(url);
                }
                if (p.technology) ctx.addTechnology(p.technology, source, stageId);
            }
            if (Array.isArray(d.technologies)) {
                d.technologies.forEach(t => ctx.addTechnology(t, source, stageId));
            }
        }
    }
}

module.exports = {
    buildEngineMap,
    withTimeout,
    runEngineWithContext,
    EngineHealthTracker,
};
