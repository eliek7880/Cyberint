const axios = require('axios');

const UA = 'OSINT-Deep-Scraper/1.0';

async function urlScanSearch(query, queryType) {
    if (queryType !== 'domain') return [];

    // Using the public search API (no rate limits, returns historical scans)
    // We do not submit new scans here because that requires an API key and takes time.

    const results = [];
    try {
        const res = await axios.get(`https://urlscan.io/api/v1/search/?q=domain:${query}`, {
            headers: { 'User-Agent': UA },
            timeout: 12000
        });

        if (res.data && res.data.results && res.data.results.length > 0) {
            // Get the most recent scan
            const recent = res.data.results[0];
            const page = recent.page || {};
            const task = recent.task || {};
            const resultInfo = recent.result || '';

            results.push({
                source: 'URLScan',
                type: 'website_analysis',
                confidence: 0.95,
                data: {
                    domain: query,
                    scannedUrl: page.url,
                    serverIP: page.ip,
                    serverAsn: page.asn,
                    country: page.country,
                    server: page.server,
                    screenshot: `https://urlscan.io/screenshots/${task.uuid}.png`,
                    reportLink: resultInfo,
                    scanDate: task.time,
                    severity: 'INFO'
                }
            });

            // Get unique related domains from network requests (from top 10 scans)
            const relatedDomains = new Set();
            res.data.results.slice(0, 10).forEach(r => {
                if (r.page && r.page.domain) relatedDomains.add(r.page.domain);
            });
            relatedDomains.delete(query);

            if (relatedDomains.size > 0) {
                results.push({
                    source: 'URLScan',
                    type: 'related_domains',
                    confidence: 0.8,
                    data: {
                        domain: query,
                        totalDiscovered: relatedDomains.size,
                        domains: Array.from(relatedDomains).slice(0, 20),
                        severity: 'INFO'
                    }
                });
            }
        }
    } catch (e) {
        // Silently handle if rate limited or API down
    }

    return results;
}

module.exports = { urlScanSearch };
