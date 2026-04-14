function extractIOCs(results) {
    const iocs = {
        ips: new Map(),
        domains: new Map(),
        urls: new Map(),
        emails: new Map(),
        hashes: new Map(),
        cves: new Map(),
        asns: new Map(),
        usernames: new Map(),
    };

    const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
    const hashMD5 = /\b[a-fA-F0-9]{32}\b/g;
    const hashSHA1 = /\b[a-fA-F0-9]{40}\b/g;
    const hashSHA256 = /\b[a-fA-F0-9]{64}\b/g;
    const cveRegex = /CVE-\d{4}-\d{4,}/gi;
    const emailRegex = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
    const domainRegex = /(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}/g;

    for (const result of results) {
        if (result.type === 'error' || result.type.includes('error')) continue;

        const text = JSON.stringify(result.data);
        const source = result.source;
        const severity = result.data.severity || 'LOW';
        const confidence = result.confidence || 0.5;

        // Extract IPs
        const foundIPs = text.match(ipRegex) || [];
        foundIPs.forEach(ip => {
            if (ip === '0.0.0.0' || ip === '127.0.0.1' || ip.startsWith('10.') || ip.startsWith('192.168.')) return;
            if (!iocs.ips.has(ip)) iocs.ips.set(ip, { value: ip, sources: [], severity: 'LOW', confidence: 0, context: [] });
            const entry = iocs.ips.get(ip);
            if (!entry.sources.includes(source)) entry.sources.push(source);
            entry.confidence = Math.max(entry.confidence, confidence);
            if (severityRank(severity) > severityRank(entry.severity)) entry.severity = severity;
            if (entry.context.length < 3) entry.context.push(result.type);
        });

        // Extract from specific data fields
        if (result.data.ip) addIOC(iocs.ips, result.data.ip, source, severity, confidence, result.type);
        if (result.data.email) addIOC(iocs.emails, result.data.email, source, severity, confidence, result.type);
        if (result.data.domain) addIOC(iocs.domains, result.data.domain, source, severity, confidence, result.type);

        // URLs from results
        if (result.data.url && result.data.url.startsWith('http')) {
            addIOC(iocs.urls, result.data.url, source, severity, confidence, result.type);
        }
        if (result.data.link && result.data.link.startsWith('http')) {
            addIOC(iocs.urls, result.data.link, source, severity, confidence, result.type);
        }

        // CVEs
        const foundCVEs = text.match(cveRegex) || [];
        foundCVEs.forEach(cve => addIOC(iocs.cves, cve.toUpperCase(), source, severity, confidence, result.type));

        // Hashes
        const md5s = text.match(hashMD5) || [];
        const sha1s = text.match(hashSHA1) || [];
        const sha256s = text.match(hashSHA256) || [];
        [...md5s, ...sha1s, ...sha256s].forEach(hash => {
            // Filter out things that look like hashes but aren't (e.g. long hex strings in URLs)
            if (hash.length === 32 || hash.length === 40 || hash.length === 64) {
                addIOC(iocs.hashes, hash, source, severity, confidence, result.type);
            }
        });

        // ASNs
        if (result.data.asn) addIOC(iocs.asns, result.data.asn, source, severity, confidence, result.type);

        // Usernames
        if (result.data.username) addIOC(iocs.usernames, result.data.username, source, severity, confidence, result.type);

        // Emails from arrays
        if (result.data.emails && Array.isArray(result.data.emails)) {
            result.data.emails.forEach(e => addIOC(iocs.emails, e, source, severity, confidence, result.type));
        }

        // Subdomains as domains
        if (result.data.subdomains && Array.isArray(result.data.subdomains)) {
            result.data.subdomains.forEach(s => addIOC(iocs.domains, s, source, 'INFO', confidence, 'subdomain'));
        }
        if (result.data.subdomainList && Array.isArray(result.data.subdomainList)) {
            result.data.subdomainList.forEach(s => addIOC(iocs.domains, s, source, 'INFO', confidence, 'subdomain'));
        }

        // Typosquat domains
        if (result.data.similarDomain) {
            addIOC(iocs.domains, result.data.similarDomain, source, severity, confidence, result.type);
        }
    }

    // Build summary
    const summary = {
        totalIOCs: 0,
        byType: {},
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        topThreats: [],
    };

    for (const [type, map] of Object.entries(iocs)) {
        const count = map.size;
        summary.totalIOCs += count;
        summary.byType[type] = count;

        map.forEach(entry => {
            if (entry.severity && summary.bySeverity[entry.severity] !== undefined) {
                summary.bySeverity[entry.severity]++;
            }
        });
    }

    // Top threats = highest severity IOCs
    const allIOCs = [];
    for (const [type, map] of Object.entries(iocs)) {
        map.forEach((entry, key) => {
            allIOCs.push({ type, ...entry });
        });
    }
    summary.topThreats = allIOCs
        .filter(i => severityRank(i.severity) >= 3)
        .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.confidence - a.confidence)
        .slice(0, 20);

    // Convert Maps to arrays for JSON serialization
    const serialized = {};
    for (const [type, map] of Object.entries(iocs)) {
        serialized[type] = Array.from(map.values());
    }

    return { iocs: serialized, summary };
}

function addIOC(map, value, source, severity, confidence, context) {
    if (!value || typeof value !== 'string') return;
    const key = value.toLowerCase().trim();
    if (!key) return;

    if (!map.has(key)) {
        map.set(key, { value, sources: [], severity: 'LOW', confidence: 0, context: [] });
    }
    const entry = map.get(key);
    if (!entry.sources.includes(source)) entry.sources.push(source);
    entry.confidence = Math.max(entry.confidence, confidence);
    if (severityRank(severity) > severityRank(entry.severity)) entry.severity = severity;
    if (entry.context.length < 5 && !entry.context.includes(context)) entry.context.push(context);
}

function severityRank(s) {
    return { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 }[s] || 0;
}

/**
 * Export IOCs in STIX-like format for SIEM integration
 */
function exportIOCsAsSTIX(iocData, query) {
    const indicators = [];
    const now = new Date().toISOString();

    for (const [type, items] of Object.entries(iocData.iocs)) {
        items.forEach(item => {
            if (severityRank(item.severity) < 3) return; // Only export MEDIUM+

            let pattern = '';
            switch (type) {
                case 'ips': pattern = `[ipv4-addr:value = '${item.value}']`; break;
                case 'domains': pattern = `[domain-name:value = '${item.value}']`; break;
                case 'urls': pattern = `[url:value = '${item.value}']`; break;
                case 'emails': pattern = `[email-addr:value = '${item.value}']`; break;
                case 'hashes': pattern = `[file:hashes.'SHA-256' = '${item.value}']`; break;
                case 'cves': pattern = `[vulnerability:name = '${item.value}']`; break;
                default: return;
            }

            indicators.push({
                type: 'indicator',
                id: `indicator--${generateId()}`,
                created: now,
                modified: now,
                name: `${type}: ${item.value}`,
                description: `Found by OSINT Scraper scanning ${query} via ${item.sources.join(', ')}`,
                pattern,
                pattern_type: 'stix',
                valid_from: now,
                confidence: Math.round(item.confidence * 100),
                labels: [item.severity.toLowerCase(), ...item.context.slice(0, 3)],
            });
        });
    }

    return {
        type: 'bundle',
        id: `bundle--${generateId()}`,
        objects: indicators,
    };
}

function generateId() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
        const r = Math.random() * 16 | 0;
        return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
    });
}

module.exports = { extractIOCs, exportIOCsAsSTIX };
