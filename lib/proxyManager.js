const axios = require('axios');

class ProxyManager {
    constructor() {
        this.proxies = [];
        this.currentIndex = 0;
        this.enabled = false;
        this.stats = { totalRequests: 0, proxiedRequests: 0, directRequests: 0, errors: 0 };
    }

    setProxies(proxyList) {
        // proxyList format: ["http://user:pass@host:port", "socks5://host:port"]
        this.proxies = proxyList.filter(p => p && p.trim());
        this.enabled = this.proxies.length > 0;
    }

    getNextProxy() {
        if (!this.enabled || this.proxies.length === 0) return null;
        const proxy = this.proxies[this.currentIndex % this.proxies.length];
        this.currentIndex++;
        return proxy;
    }

    getAxiosConfig(baseConfig = {}) {
        this.stats.totalRequests++;
        if (!this.enabled) {
            this.stats.directRequests++;
            return baseConfig;
        }

        const proxyUrl = this.getNextProxy();
        if (!proxyUrl) {
            this.stats.directRequests++;
            return baseConfig;
        }

        this.stats.proxiedRequests++;

        try {
            const url = new URL(proxyUrl);
            const config = {
                ...baseConfig,
                proxy: {
                    host: url.hostname,
                    port: parseInt(url.port),
                    protocol: url.protocol.replace(':', ''),
                },
            };
            if (url.username) {
                config.proxy.auth = { username: url.username, password: url.password || '' };
            }
            return config;
        } catch (e) {
            this.stats.errors++;
            return baseConfig;
        }
    }

    async testProxy(proxyUrl) {
        try {
            const url = new URL(proxyUrl);
            const res = await axios.get('https://api.ipify.org?format=json', {
                proxy: {
                    host: url.hostname,
                    port: parseInt(url.port),
                    protocol: url.protocol.replace(':', ''),
                    ...(url.username ? { auth: { username: url.username, password: url.password || '' } } : {}),
                },
                timeout: 10000,
            });
            return { working: true, ip: res.data.ip };
        } catch (e) {
            return { working: false, error: e.message };
        }
    }

    getStats() {
        return {
            ...this.stats,
            enabled: this.enabled,
            proxyCount: this.proxies.length,
            currentIndex: this.currentIndex,
        };
    }
}

module.exports = new ProxyManager();
