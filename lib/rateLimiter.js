class RateLimiter {
    constructor() {
        this.queues = new Map(); // domain -> queue
        this.defaults = {
            requestsPerWindow: 5,
            windowMs: 10000,
            retryAfterMs: 30000,
        };
        this.domainConfigs = {
            'google.com': { requestsPerWindow: 3, windowMs: 15000 },
            'www.google.com': { requestsPerWindow: 3, windowMs: 15000 },
            'duckduckgo.com': { requestsPerWindow: 4, windowMs: 12000 },
            'api.shodan.io': { requestsPerWindow: 1, windowMs: 1200 },
            'search.censys.io': { requestsPerWindow: 2, windowMs: 5000 },
            'services.nvd.nist.gov': { requestsPerWindow: 5, windowMs: 30000 },
            'crt.sh': { requestsPerWindow: 3, windowMs: 10000 },
            'haveibeenpwned.com': { requestsPerWindow: 1, windowMs: 6000 },
        };
    }

    getConfig(domain) {
        const base = domain.replace(/^(www\.)/, '');
        return this.domainConfigs[domain] || this.domainConfigs[base] || this.defaults;
    }

    getDomainQueue(domain) {
        if (!this.queues.has(domain)) {
            this.queues.set(domain, { timestamps: [], waiting: 0 });
        }
        return this.queues.get(domain);
    }

    async acquire(url) {
        let domain;
        try { domain = new URL(url).hostname; } catch { return; }

        const config = this.getConfig(domain);
        const queue = this.getDomainQueue(domain);
        const now = Date.now();

        // Clean old timestamps
        queue.timestamps = queue.timestamps.filter(t => now - t < config.windowMs);

        if (queue.timestamps.length >= config.requestsPerWindow) {
            const oldestInWindow = queue.timestamps[0];
            const waitTime = config.windowMs - (now - oldestInWindow) + 50;
            if (waitTime > 0) {
                queue.waiting++;
                await new Promise(r => setTimeout(r, waitTime));
                queue.waiting--;
                // Re-clean after waiting
                queue.timestamps = queue.timestamps.filter(t => Date.now() - t < config.windowMs);
            }
        }

        queue.timestamps.push(Date.now());
    }

    recordError429(url) {
        let domain;
        try { domain = new URL(url).hostname; } catch { return; }
        const config = this.getConfig(domain);
        // Temporarily increase window
        const queue = this.getDomainQueue(domain);
        queue.timestamps.push(Date.now() + config.retryAfterMs);
    }

    getStats() {
        const stats = {};
        this.queues.forEach((queue, domain) => {
            const now = Date.now();
            const config = this.getConfig(domain);
            const active = queue.timestamps.filter(t => now - t < config.windowMs).length;
            stats[domain] = { active, limit: config.requestsPerWindow, waiting: queue.waiting };
        });
        return stats;
    }
}

module.exports = new RateLimiter();
