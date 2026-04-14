const axios = require('axios');
const configManager = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 500));

async function whoisHistorySearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    // 1. DNS history via SecurityTrails free API
    const stKey = configManager.getApiKey('securitytrails');
    if (stKey) {
        try {
            const res = await axios.get(`https://api.securitytrails.com/v1/history/${query}/dns/a`, {
                headers: { APIKEY: stKey, Accept: 'application/json' },
                timeout: 12000,
            });
            if (res.data && res.data.records) {
                const records = res.data.records.slice(0, 50);
                const uniqueIPs = [...new Set(records.flatMap(r => (r.values || []).map(v => v.ip)))];
                results.push({
                    source: 'WHOISHistory',
                    type: 'dns_history',
                    confidence: 0.9,
                    data: {
                        domain: query,
                        totalRecords: records.length,
                        uniqueIPs: uniqueIPs.length,
                        ips: uniqueIPs.slice(0, 20),
                        oldestRecord: records[records.length - 1]?.first_seen,
                        newestRecord: records[0]?.first_seen,
                        records: records.slice(0, 15).map(r => ({
                            firstSeen: r.first_seen,
                            lastSeen: r.last_seen,
                            values: (r.values || []).map(v => v.ip),
                            organizations: (r.organizations || []),
                        })),
                        severity: 'INFO',
                        link: `https://securitytrails.com/domain/${query}/history/a`,
                    },
                });
            }
        } catch (e) { }
    }

    await delay(1000);

    // 2. Historical DNS via free ViewDNS
    try {
        const url = `https://viewdns.info/iphistory/?domain=${encodeURIComponent(query)}&output=json`;
        const res = await axios.get(url, {
            headers: { 'User-Agent': UA },
            timeout: 10000,
        });
        if (res.data && res.data.response && res.data.response.records) {
            const records = res.data.response.records;
            results.push({
                source: 'WHOISHistory',
                type: 'ip_history',
                confidence: 0.85,
                data: {
                    domain: query,
                    totalChanges: records.length,
                    records: records.slice(0, 20).map(r => ({
                        ip: r.ip,
                        location: r.location,
                        owner: r.owner,
                        lastSeen: r.lastseen,
                    })),
                    severity: 'INFO',
                },
            });
        }
    } catch (e) { }

    await delay(500);

    // 3. WHOIS historical lookup via DDG
    const whoisDorks = [
        `"${query}" whois historical OR "whois history" OR "registration history"`,
        `site:who.is "${query}" OR site:whois.domaintools.com "${query}"`,
    ];

    await Promise.all(whoisDorks.map(async (dork) => {
        try {
            const searchUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(dork)}`;
            const res = await axios.get(searchUrl, {
                headers: { 'User-Agent': UA, 'Accept': 'text/html' },
                timeout: 10000,
            });
            const body = res.data;
            const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
            const urls = [...new Set((body.match(urlRegex) || []))].filter(u =>
                u.includes('who.is') || u.includes('domaintools') || u.includes('securitytrails') || u.includes(query)
            ).slice(0, 3);

            urls.forEach(url => {
                results.push({
                    source: 'WHOISHistory',
                    type: 'whois_reference',
                    confidence: 0.6,
                    data: { domain: query, url, link: url, severity: 'INFO' },
                });
            });
        } catch (e) { }
    }));

    // 4. Subdomain historical exposure via SecurityTrails
    if (stKey) {
        try {
            await delay(1000);
            const res = await axios.get(`https://api.securitytrails.com/v1/domain/${query}/subdomains`, {
                headers: { APIKEY: stKey },
                timeout: 12000,
            });
            if (res.data && res.data.subdomains) {
                const subs = res.data.subdomains.slice(0, 100);
                results.push({
                    source: 'WHOISHistory',
                    type: 'historical_subdomains',
                    confidence: 0.9,
                    data: {
                        domain: query,
                        totalFound: subs.length,
                        subdomains: subs.map(s => `${s}.${query}`),
                        severity: 'MEDIUM',
                        link: `https://securitytrails.com/domain/${query}/subdomains`,
                    },
                });
            }
        } catch (e) { }
    }

    // Summary
    if (results.length > 0) {
        results.unshift({
            source: 'WHOISHistory',
            type: 'history_summary',
            confidence: 0.85,
            data: {
                domain: query,
                dnsHistoryRecords: results.filter(r => r.type === 'dns_history' || r.type === 'ip_history').length,
                whoisReferences: results.filter(r => r.type === 'whois_reference').length,
                historicalSubdomains: results.find(r => r.type === 'historical_subdomains')?.data.totalFound || 0,
                severity: 'INFO',
            },
        });
    }

    return results;
}

module.exports = { whoisHistorySearch };
