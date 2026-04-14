const axios = require('axios');
const configManager = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms));

// AbuseIPDB — Check IP reputation
async function checkAbuseIPDB(ip) {
    const apiKey = configManager.getApiKey('abuseipdb');
    if (!apiKey) return null;

    try {
        const res = await axios.get(`https://api.abuseipdb.com/api/v2/check`, {
            params: { ipAddress: ip, maxAgeInDays: 90, verbose: true },
            headers: { Key: apiKey, Accept: 'application/json' },
            timeout: 10000,
        });
        if (res.data && res.data.data) {
            const d = res.data.data;
            return {
                ip: d.ipAddress,
                isPublic: d.isPublic,
                abuseScore: d.abuseConfidenceScore,
                country: d.countryCode,
                isp: d.isp,
                domain: d.domain,
                totalReports: d.totalReports,
                lastReported: d.lastReportedAt,
                usageType: d.usageType,
                isTor: d.isTor,
                isWhitelisted: d.isWhitelisted,
            };
        }
    } catch (e) { }
    return null;
}

// VirusTotal — Check domain/URL/IP reputation
async function checkVirusTotal(target, type = 'domain') {
    const apiKey = configManager.getApiKey('virustotal');
    if (!apiKey) return null;

    try {
        let url;
        if (type === 'domain') url = `https://www.virustotal.com/api/v3/domains/${target}`;
        else if (type === 'ip') url = `https://www.virustotal.com/api/v3/ip_addresses/${target}`;
        else return null;

        const res = await axios.get(url, {
            headers: { 'x-apikey': apiKey },
            timeout: 15000,
        });

        if (res.data && res.data.data) {
            const attrs = res.data.data.attributes;
            const stats = attrs.last_analysis_stats || {};
            return {
                target,
                type,
                malicious: stats.malicious || 0,
                suspicious: stats.suspicious || 0,
                harmless: stats.harmless || 0,
                undetected: stats.undetected || 0,
                totalEngines: (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0),
                reputation: attrs.reputation,
                categories: attrs.categories || {},
                lastAnalysis: attrs.last_analysis_date ? new Date(attrs.last_analysis_date * 1000).toISOString() : 'N/A',
                whois: attrs.whois ? attrs.whois.substring(0, 500) : null,
            };
        }
    } catch (e) { }
    return null;
}

// AlienVault OTX — Open Threat Exchange
async function checkOTX(target, type = 'domain') {
    const apiKey = configManager.getApiKey('otx') || configManager.getApiKey('alienvault');

    try {
        let url;
        if (type === 'domain') url = `https://otx.alienvault.com/api/v1/indicators/domain/${target}/general`;
        else if (type === 'ip') url = `https://otx.alienvault.com/api/v1/indicators/IPv4/${target}/general`;
        else return null;

        const headers = { 'User-Agent': UA };
        if (apiKey) headers['X-OTX-API-KEY'] = apiKey;

        const res = await axios.get(url, { headers, timeout: 12000 });

        if (res.data) {
            return {
                target,
                pulseCount: res.data.pulse_info?.count || 0,
                pulses: (res.data.pulse_info?.pulses || []).slice(0, 10).map(p => ({
                    name: p.name,
                    description: (p.description || '').substring(0, 200),
                    created: p.created,
                    tags: (p.tags || []).slice(0, 10),
                    adversary: p.adversary || 'Unknown',
                    tlp: p.tlp || 'WHITE',
                })),
                reputation: res.data.reputation || 0,
                sections: res.data.sections || [],
            };
        }
    } catch (e) { }
    return null;
}

// MAIN THREAT FEED ENGINE
async function threatFeedSearch(query, queryType) {
    const results = [];

    if (queryType === 'domain') {
        // VirusTotal
        const vt = await checkVirusTotal(query, 'domain');
        if (vt) {
            const sev = vt.malicious > 5 ? 'CRITICAL' : vt.malicious > 0 ? 'HIGH' : vt.suspicious > 0 ? 'MEDIUM' : 'LOW';
            results.push({
                source: 'ThreatFeed',
                type: 'virustotal_report',
                confidence: 0.9,
                data: { ...vt, severity: sev, link: `https://www.virustotal.com/gui/domain/${query}` },
            });
        }

        await delay(1000);

        // AlienVault OTX
        const otx = await checkOTX(query, 'domain');
        if (otx && otx.pulseCount > 0) {
            results.push({
                source: 'ThreatFeed',
                type: 'otx_report',
                confidence: 0.85,
                data: {
                    ...otx,
                    severity: otx.pulseCount > 10 ? 'CRITICAL' : otx.pulseCount > 3 ? 'HIGH' : 'MEDIUM',
                    link: `https://otx.alienvault.com/indicator/domain/${query}`,
                },
            });
        }
    }

    // For IPs found in prior results — check AbuseIPDB
    // This would typically be called as a post-processor

    return results;
}

async function checkIPReputation(ip) {
    const results = [];

    const abuse = await checkAbuseIPDB(ip);
    if (abuse) {
        const sev = abuse.abuseScore > 75 ? 'CRITICAL' : abuse.abuseScore > 25 ? 'HIGH' : abuse.abuseScore > 0 ? 'MEDIUM' : 'LOW';
        results.push({
            source: 'ThreatFeed',
            type: 'abuseipdb_report',
            confidence: 0.9,
            data: { ...abuse, severity: sev, link: `https://www.abuseipdb.com/check/${ip}` },
        });
    }

    const vt = await checkVirusTotal(ip, 'ip');
    if (vt) {
        const sev = vt.malicious > 3 ? 'CRITICAL' : vt.malicious > 0 ? 'HIGH' : 'LOW';
        results.push({
            source: 'ThreatFeed',
            type: 'virustotal_ip',
            confidence: 0.85,
            data: { ...vt, severity: sev, link: `https://www.virustotal.com/gui/ip-address/${ip}` },
        });
    }

    return results;
}

module.exports = { threatFeedSearch, checkIPReputation, checkAbuseIPDB, checkVirusTotal, checkOTX };
