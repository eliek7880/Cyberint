'use strict';

const net = require('net');

function isPublicIP(v) {
    if (!v || typeof v !== 'string') return false;
    if (!net.isIP(v)) return false;
    if (v.startsWith('10.') || v.startsWith('127.') || v.startsWith('0.')) return false;
    if (v.startsWith('172.')) { const s = parseInt(v.split('.')[1], 10); if (s >= 16 && s <= 31) return false; }
    if (v.startsWith('192.168.')) return false;
    if (v === '::1' || v === '0.0.0.0') return false;
    return true;
}

const SENSITIVE_PREFIXES = ['admin', 'staging', 'dev', 'test', 'internal', 'vpn', 'ssh', 'ftp',
    'db', 'database', 'mysql', 'postgres', 'mongo', 'redis', 'jenkins', 'gitlab', 'jira',
    'grafana', 'kibana', 'phpmyadmin', 'cpanel', 'webmail', 'owa', 'remote', 'rdp', 'backup',
    'old', 'legacy', 'debug', 'api-internal', 'mgmt', 'management', 'console', 'portal'];

function isSensitiveSubdomain(sub) {
    const prefix = sub.split('.')[0].toLowerCase();
    return SENSITIVE_PREFIXES.some(p => prefix === p || prefix.startsWith(p + '-') || prefix.endsWith('-' + p));
}

class ScanContext {
    constructor(query, queryType) {
        this.query = query;
        this.queryType = queryType;
        this.startTime = Date.now();

        this.subdomains = new Set();
        this.ips = new Set();
        this.emails = new Set();
        this.phones = new Set();
        this.technologies = new Set();
        this.cveIds = new Set();
        this.usernames = new Set();
        this.breachNames = new Set();
        this.credentials = new Set();

        this.openPorts = new Map();      // ip → Set<portNum>
        this.services = new Map();       // ip → [{port, service, version, banner}]
        this.liveUrls = new Set();
        this.loginUrls = new Set();
        this.formUrls = new Set();
        this.apiUrls = new Set();
        this.sensitiveUrls = new Set();
        this.wafByHost = new Map();      // host → {wafName, bypassDifficulty}
        this.sslByHost = new Map();      // host → {grade, expired, protocol}
        this.techByHost = new Map();     // host → Set<techName>
        this.interestingSubs = new Set();
        this.socialProfiles = new Map(); // platform → {url, username}

        this.registrantEmail = null;
        this.registrantOrg = null;

        this.discoveryLog = [];

        this.stageResults = new Map();   // stageId → results[]
        this.stageTimings = new Map();   // stageId → {start, end, duration}
        this.allResults = [];

        this._stageCounters = new Map(); // stageId → {subdomains, ips, emails, ...}

        // Seed initial query into context
        if (queryType === 'domain') {
            this.subdomains.add(query.toLowerCase());
        } else if (queryType === 'ip') {
            if (isPublicIP(query)) this.ips.add(query);
        } else if (queryType === 'email') {
            this.emails.add(query.toLowerCase());
        } else if (queryType === 'phone') {
            this.phones.add(query);
        }
    }

    addSubdomain(sub, source, stageId) {
        if (!sub || typeof sub !== 'string') return false;
        const cleaned = sub.toLowerCase().trim().replace(/^\*\./, '').replace(/\.+$/, '');
        if (!cleaned || cleaned.length < 3) return false;

        // Validate it belongs to root domain (for domain queries)
        if (this.queryType === 'domain') {
            const root = this.query.toLowerCase();
            if (cleaned !== root && !cleaned.endsWith('.' + root)) return false;
        }

        if (this.subdomains.has(cleaned)) return false;
        this.subdomains.add(cleaned);
        if (isSensitiveSubdomain(cleaned)) this.interestingSubs.add(cleaned);
        this._logDiscovery(cleaned, 'subdomain', source, stageId);
        return true;
    }

    addIP(ip, source, stageId) {
        if (!isPublicIP(ip)) return false;
        if (this.ips.has(ip)) return false;
        this.ips.add(ip);
        this._logDiscovery(ip, 'ip', source, stageId);
        return true;
    }

    addEmail(email, source, stageId) {
        if (!email || typeof email !== 'string' || !email.includes('@')) return false;
        const cleaned = email.toLowerCase().trim();
        if (this.emails.has(cleaned)) return false;
        this.emails.add(cleaned);
        this._logDiscovery(cleaned, 'email', source, stageId);
        return true;
    }

    addPhone(phone, source, stageId) {
        if (!phone || typeof phone !== 'string') return false;
        const cleaned = phone.replace(/\s+/g, '').trim();
        if (this.phones.has(cleaned)) return false;
        this.phones.add(cleaned);
        this._logDiscovery(cleaned, 'phone', source, stageId);
        return true;
    }

    addUsername(username, source, stageId) {
        if (!username || typeof username !== 'string') return false;
        const cleaned = username.toLowerCase().trim();
        if (this.usernames.has(cleaned)) return false;
        this.usernames.add(cleaned);
        this._logDiscovery(cleaned, 'username', source, stageId);
        return true;
    }

    addTechnology(tech, source, stageId) {
        const name = (typeof tech === 'string' ? tech : tech?.name || '').toLowerCase().trim().replace(/\s+/g, '-');
        const placeholders = new Set(['n/a', 'unknown', 'none', '']);
        if (!name || name.length < 2 || placeholders.has(name) || this.technologies.has(name)) return false;
        this.technologies.add(name);
        this._logDiscovery(name, 'technology', source, stageId);
        return true;
    }

    addCVE(cve, source, stageId) {
        if (!cve || typeof cve !== 'string') return false;
        const cleaned = cve.toUpperCase().trim();
        if (!cleaned.startsWith('CVE-') || this.cveIds.has(cleaned)) return false;
        this.cveIds.add(cleaned);
        this._logDiscovery(cleaned, 'cve', source, stageId);
        return true;
    }

    addLiveUrl(url, source, stageId) {
        if (!url || typeof url !== 'string') return false;
        if (this.liveUrls.has(url)) return false;
        this.liveUrls.add(url);
        this._logDiscovery(url, 'live_url', source, stageId);
        return true;
    }

    addBreachName(name, source, stageId) {
        if (!name || typeof name !== 'string') return false;
        const cleaned = name.toLowerCase().trim();
        if (this.breachNames.has(cleaned)) return false;
        this.breachNames.add(cleaned);
        this._logDiscovery(cleaned, 'breach', source, stageId);
        return true;
    }

    addPort(ip, port, service, version, source, stageId) {
        if (!ip || !port) return false;
        const pn = typeof port === 'number' ? port : parseInt(port, 10);
        if (isNaN(pn)) return false;
        if (!this.openPorts.has(ip)) this.openPorts.set(ip, new Set());
        if (this.openPorts.get(ip).has(pn)) return false;
        this.openPorts.get(ip).add(pn);
        if (service) {
            if (!this.services.has(ip)) this.services.set(ip, []);
            this.services.get(ip).push({ port: pn, service, version: version || '' });
        }
        return true;
    }

    addSocialProfile(platform, url, username, source, stageId) {
        if (!platform) return false;
        const key = platform.toLowerCase();
        if (this.socialProfiles.has(key)) return false;
        this.socialProfiles.set(key, { url, username });
        if (username) this.addUsername(username, source, stageId);
        return true;
    }

    // Reuses the extraction logic from pipeline.js buildContext()
    ingestResults(results, source, stageId, onDiscovery) {
        if (!Array.isArray(results)) return;

        const notify = onDiscovery || (() => {});

        for (const r of results) {
            const d = r.data || {};

            for (const key of ['subdomain', 'domain', 'host', 'fqdn']) {
                if (this.addSubdomain(d[key], source, stageId)) notify({ value: d[key], type: 'subdomain' });
            }
            for (const key of ['subdomains', 'activeSubdomains', 'subdomainList', 'historicalSubdomains', 'san']) {
                if (Array.isArray(d[key])) {
                    for (const s of d[key]) {
                        const val = typeof s === 'string' ? s : (s?.subdomain || s?.name || '');
                        if (this.addSubdomain(val, source, stageId)) notify({ value: val, type: 'subdomain' });
                    }
                }
            }
            if (r.type === 'cert_subdomain' && d.name) {
                if (this.addSubdomain(d.name, source, stageId)) notify({ value: d.name, type: 'subdomain' });
            }
            if (r.type === 'subdomain_bruteforce' && Array.isArray(d.found)) {
                for (const s of d.found) {
                    const val = typeof s === 'string' ? s : s?.subdomain;
                    if (this.addSubdomain(val, source, stageId)) notify({ value: val, type: 'subdomain' });
                }
            }
            // Brute-force subdomain results (structured format with d.subdomains)
            if (r.type === 'subdomain_bruteforce' && Array.isArray(d.subdomains)) {
                for (const s of d.subdomains) {
                    const val = typeof s === 'string' ? s : s?.subdomain;
                    if (this.addSubdomain(val, source, stageId)) notify({ value: val, type: 'subdomain' });
                    if (s?.ip) this.addIP(s.ip, source, stageId);
                }
            }
            // Directory brute-force → live URLs (engine uses d.paths, not d.directories)
            if (r.type === 'directory_bruteforce' && Array.isArray(d.paths || d.directories)) {
                for (const dir of (d.paths || d.directories)) {
                    const url = dir.url || (dir.path ? `https://${this.query}${dir.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                    }
                }
            }
            // API brute-force → api URLs
            if (r.type === 'api_bruteforce' && Array.isArray(d.endpoints)) {
                for (const ep of d.endpoints) {
                    const url = ep.url || (ep.path ? `https://${this.query}${ep.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                        this.apiUrls.add(url);
                    }
                }
            }
            // File brute-force → sensitive URLs
            if (r.type === 'file_bruteforce' && Array.isArray(d.files)) {
                for (const f of d.files) {
                    const url = f.url || (f.path ? `https://${this.query}${f.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                        this.sensitiveUrls.add(url);
                    }
                }
            }
            // Backup brute-force → sensitive URLs
            if (r.type === 'backup_bruteforce' && Array.isArray(d.backups || d.files)) {
                for (const b of (d.backups || d.files)) {
                    const url = b.url || (b.path ? `https://${this.query}${b.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                        this.sensitiveUrls.add(url);
                    }
                }
            }
            // Hidden route brute-force → live URLs
            if (r.type === 'hidden_route_bruteforce' && Array.isArray(d.routes)) {
                for (const route of d.routes) {
                    const url = route.url || (route.path ? `https://${this.query}${route.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                    }
                }
            }
            // VHost brute-force → subdomains
            if (r.type === 'vhost_bruteforce' && Array.isArray(d.vhosts)) {
                for (const v of d.vhosts) {
                    const hostname = typeof v === 'string' ? v : (v?.hostname || v?.vhost);
                    if (hostname) {
                        if (this.addSubdomain(hostname, source, stageId)) notify({ value: hostname, type: 'subdomain' });
                    }
                    if (v?.ip) this.addIP(v.ip, source, stageId);
                }
            }
            // Technology-specific brute-force → live URLs + technologies
            if (r.type === 'tech_specific_bruteforce' && Array.isArray(d.paths)) {
                for (const p of d.paths) {
                    const url = p.url || (p.path ? `https://${this.query}${p.path}` : null);
                    if (url) {
                        if (this.addLiveUrl(url, source, stageId)) notify({ value: url, type: 'live_url' });
                        if (p.patterns?.length > 0) this.sensitiveUrls.add(url);
                    }
                    if (p.technology) this.addTechnology(p.technology, source, stageId);
                }
            }
            if (r.type === 'dns_records' && Array.isArray(d.records)) {
                for (const rec of d.records) {
                    const v = typeof rec === 'string' ? rec : rec?.value;
                    if (v) this.addSubdomain(v, source, stageId);
                }
            }
            // Extract hosts from URLs
            for (const key of ['url', 'link']) {
                if (d[key] && typeof d[key] === 'string') {
                    try { this.addSubdomain(new URL(d[key]).hostname, source, stageId); } catch {}
                }
            }

            for (const key of ['ip', 'resolved_ip']) {
                if (this.addIP(d[key], source, stageId)) notify({ value: d[key], type: 'ip' });
            }
            for (const key of ['addresses', 'uniqueIPs', 'ips']) {
                if (Array.isArray(d[key])) {
                    for (const a of d[key]) {
                        const val = typeof a === 'string' ? a : a?.address;
                        if (this.addIP(val, source, stageId)) notify({ value: val, type: 'ip' });
                    }
                }
            }
            if (Array.isArray(d.hostnames)) {
                for (const h of d.hostnames) {
                    if (isPublicIP(h)) this.addIP(h, source, stageId);
                    else this.addSubdomain(h, source, stageId);
                }
            }

            if (this.addEmail(d.email, source, stageId)) notify({ value: d.email, type: 'email' });
            if (this.addEmail(d.value, source, stageId)) notify({ value: d.value, type: 'email' });
            if (Array.isArray(d.emails)) {
                for (const e of d.emails) {
                    if (this.addEmail(e, source, stageId)) notify({ value: e, type: 'email' });
                }
            }
            if (r.type === 'domain_registration') {
                this.addEmail(d.registrantEmail, source, stageId);
                if (d.registrantEmail) this.registrantEmail = d.registrantEmail;
                if (d.registrantOrg) this.registrantOrg = d.registrantOrg;
            }

            if (d.phone) this.addPhone(d.phone, source, stageId);
            if (Array.isArray(d.phones)) d.phones.forEach(p => this.addPhone(p, source, stageId));

            const _techStr = t => typeof t === 'string' ? t : (t?.name || String(t));
            for (const key of ['technologies', 'tech']) {
                if (Array.isArray(d[key])) d[key].forEach(t => {
                    if (this.addTechnology(t, source, stageId)) notify({ value: _techStr(t), type: 'technology' });
                });
            }
            if (d.serverHeader && this.addTechnology(d.serverHeader, source, stageId)) notify({ value: _techStr(d.serverHeader), type: 'technology' });
            if (d.technology && this.addTechnology(d.technology, source, stageId)) notify({ value: _techStr(d.technology), type: 'technology' });

            for (const key of ['vulnerabilities', 'cves']) {
                if (Array.isArray(d[key])) d[key].forEach(c => {
                    const cveId = typeof c === 'string' ? c : (c?.id || String(c));
                    if (this.addCVE(cveId, source, stageId)) notify({ value: cveId, type: 'cve' });
                });
            }
            if (d.cve) String(d.cve).split(',').map(s => s.trim()).forEach(c => {
                if (this.addCVE(c, source, stageId)) notify({ value: c, type: 'cve' });
            });
            if (d.cveId && this.addCVE(d.cveId, source, stageId)) notify({ value: d.cveId, type: 'cve' });

            if ((d.ip || d.target) && Array.isArray(d.openPorts)) {
                const ip = d.ip || d.target;
                for (const p of d.openPorts) {
                    if (typeof p === 'number') {
                        this.addPort(ip, p, null, null, source, stageId);
                        notify({ value: `${ip}:${p}`, type: 'port' });
                    } else if (p?.port) {
                        this.addPort(ip, p.port, p.service, p.version, source, stageId);
                        notify({ value: `${ip}:${p.port}${p.service ? ' (' + p.service + ')' : ''}`, type: 'port' });
                    }
                }
            }

            if (r.type === 'httpx_probe' && d.url) {
                if (this.addLiveUrl(d.url, source, stageId)) notify({ value: d.url, type: 'live_url' });
                if (d.isLogin) this.loginUrls.add(d.url);
                if (d.isApi) this.apiUrls.add(d.url);
                if (d.isSensitive) this.sensitiveUrls.add(d.url);
                if (d.host && Array.isArray(d.technologies)) {
                    if (!this.techByHost.has(d.host)) this.techByHost.set(d.host, new Set());
                    d.technologies.forEach(t => {
                        const name = (typeof t === 'string' ? t : t?.name || '').toLowerCase();
                        if (name) { this.techByHost.get(d.host).add(name); this.technologies.add(name); }
                    });
                }
            }

            if (r.type === 'katana_login' && d.url) this.loginUrls.add(d.url);
            if (r.type === 'katana_form' && d.url) this.formUrls.add(d.url);
            if (r.type === 'katana_api' && d.url) this.apiUrls.add(d.url);
            if (r.type === 'katana_sensitive' && d.url) this.sensitiveUrls.add(d.url);

            if (d.breachName && this.addBreachName(d.breachName, source, stageId)) notify({ value: d.breachName, type: 'breach' });
            if (d.breachTitle && this.addBreachName(d.breachTitle, source, stageId)) notify({ value: d.breachTitle, type: 'breach' });

            if (r.type === 'username_match' || r.type === 'social_profile') {
                this.addSocialProfile(d.platform, d.url, d.username, source, stageId);
                if (d.username) notify({ value: `${d.username} (${d.platform || 'unknown'})`, type: 'username' });
            }

            if (d.username && this.addUsername(d.username, source, stageId)) notify({ value: d.username, type: 'username' });

            if (d.target && d.wafDetected) {
                this.wafByHost.set(d.target, { wafName: d.wafName, bypassDifficulty: d.bypassDifficulty || 'UNKNOWN' });
            }

            if (r.type === 'ssl_certificate' && d.domain) {
                this.sslByHost.set(d.domain, {
                    grade: d.grade || '?', expired: d.expired, selfSigned: d.selfSigned,
                    protocol: d.protocol, sanSubs: Array.isArray(d.san) ? d.san : []
                });
                if (Array.isArray(d.san)) d.san.forEach(s => this.addSubdomain(s, source, stageId));
            }
        }

        // Store results in stage bucket
        if (!this.stageResults.has(stageId)) this.stageResults.set(stageId, []);
        this.stageResults.get(stageId).push(...results);

        // Safety cap: prevent unbounded memory growth
        if (this.allResults.length > 10000) {
            console.warn(`[ScanContext] allResults cap reached (${this.allResults.length}), skipping ${results.length} new results from ${source}`);
        } else {
            this.allResults.push(...results);
        }
    }

    _logDiscovery(value, type, source, stageId) {
        this.discoveryLog.push({ value, type, source, stage: stageId, timestamp: Date.now() });
    }

    getProvenanceChain(artifact) {
        // Find all log entries related to this artifact
        const direct = this.discoveryLog.filter(d => d.value === artifact);
        if (!direct.length) return [];
        return direct.map(d => ({ artifact: d.value, type: d.type, source: d.source, stage: d.stage, time: d.timestamp }));
    }

    getFullProvenanceChain(artifact) {
        // Trace back: this CVE was found because this subdomain was found because...
        const chain = [];
        const visited = new Set();

        const trace = (value) => {
            if (visited.has(value)) return;
            visited.add(value);
            const entries = this.discoveryLog.filter(d => d.value === value);
            for (const entry of entries) {
                chain.push(entry);
            }
        };

        // Start with the artifact itself
        trace(artifact);

        // If it's a CVE or vuln finding, trace the target URL/subdomain
        // If it's a live URL, trace the subdomain that led to it
        // Walk backwards through the discovery chain
        const relatedResults = this.allResults.filter(r => {
            const d = r.data || {};
            return d.url === artifact || d.host === artifact || d.subdomain === artifact ||
                   d.target === artifact || d.ip === artifact;
        });

        for (const r of relatedResults) {
            const d = r.data || {};
            if (d.host) trace(d.host);
            if (d.subdomain) trace(d.subdomain);
            if (d.ip) trace(d.ip);
            if (d.url) {
                try { trace(new URL(d.url).hostname); } catch {}
            }
        }

        // Sort by timestamp
        return chain.sort((a, b) => a.timestamp - b.timestamp);
    }

    startStage(stageId) {
        this.stageTimings.set(stageId, { start: Date.now(), end: null, duration: null });
        this._stageCounters.set(stageId, this._snapshot());
    }

    endStage(stageId) {
        const timing = this.stageTimings.get(stageId);
        if (timing) {
            timing.end = Date.now();
            timing.duration = timing.end - timing.start;
        }
    }

    getStageDiscoveries(stageId) {
        const before = this._stageCounters.get(stageId);
        if (!before) return {};
        const now = this._snapshot();
        return {
            subdomains: now.subdomains - before.subdomains,
            ips: now.ips - before.ips,
            emails: now.emails - before.emails,
            liveUrls: now.liveUrls - before.liveUrls,
            technologies: now.technologies - before.technologies,
            cves: now.cves - before.cves,
            ports: now.ports - before.ports,
            breaches: now.breaches - before.breaches,
            usernames: now.usernames - before.usernames,
        };
    }

    getStageStats(stageId) {
        const discoveries = this.getStageDiscoveries(stageId);
        const timing = this.stageTimings.get(stageId);
        const results = this.stageResults.get(stageId) || [];
        return {
            discoveries,
            resultCount: results.length,
            duration: timing?.duration || 0,
        };
    }

    _snapshot() {
        let totalPorts = 0;
        for (const [, ports] of this.openPorts) totalPorts += ports.size;
        return {
            subdomains: this.subdomains.size,
            ips: this.ips.size,
            emails: this.emails.size,
            liveUrls: this.liveUrls.size,
            technologies: this.technologies.size,
            cves: this.cveIds.size,
            ports: totalPorts,
            breaches: this.breachNames.size,
            usernames: this.usernames.size,
        };
    }

    getContextStats() {
        return this._snapshot();
    }

    toSession() {
        const session = {
            query: this.query,
            queryType: this.queryType,
            startTime: new Date(this.startTime).toISOString(),
            endTime: new Date().toISOString(),
            results: this.allResults,
            pipeline: {
                stages: [],
                discoveryLog: this.discoveryLog,
                contextStats: this.getContextStats(),
            },
            summary: {
                totalResults: this.allResults.length,
                emails: [...this.emails],
                phones: [...this.phones],
                domains: [...this.subdomains],
                subdomains: [...this.subdomains],
                ips: [...this.ips],
                usernames: [...this.usernames],
                technologies: [...this.technologies],
                breaches: [],
                socialProfiles: [],
                vulnerabilities: [],
                certificates: 0,
                correlations: [],
                exposedAssets: [],
            },
        };

        // Build stage summary for pipeline tab
        for (const [stageId, timing] of this.stageTimings) {
            const results = this.stageResults.get(stageId) || [];
            session.pipeline.stages.push({
                id: stageId,
                timing,
                resultCount: results.length,
                discoveries: this.getStageDiscoveries(stageId),
            });
        }

        // Populate summary fields from results (for backwards compat)
        const breachMap = new Map();
        for (const r of this.allResults) {
            const d = r.data || {};
            if (r.type === 'confirmed_breach' || r.type === 'leak_detail') {
                const key = (d.breachName || d.breachTitle || '').toLowerCase();
                if (key && !breachMap.has(key)) {
                    breachMap.set(key, {
                        name: d.breachName || d.breachTitle, title: d.breachTitle || d.breachName,
                        date: d.breachDate || d.date, severity: d.severity, pwnCount: d.pwnCount,
                        dataClasses: d.dataClasses || d.dataTypes || [],
                    });
                }
            }
            if (r.type === 'username_match' || r.type === 'social_profile') {
                session.summary.socialProfiles.push({ platform: d.platform, url: d.url, username: d.username, category: d.category });
            }
            if (r.type === 'cve_findings' && Array.isArray(d.cves)) {
                for (const c of d.cves) {
                    session.summary.vulnerabilities.push({ id: c.id, severity: c.severity, cvss: c.cvss, description: c.description });
                }
            }
            if (r.type === 'ssl_certificate') session.summary.certificates++;
            if (r.type === 'correlation_insight') session.summary.correlations.push(d.title || d.insight);
        }
        session.summary.breaches = [...breachMap.values()];

        return session;
    }
}

module.exports = { ScanContext, isPublicIP, isSensitiveSubdomain };
