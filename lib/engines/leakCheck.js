const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function leakCheckSearch(query, queryType) {
    if (queryType !== 'email') return [];

    const apiKey = getApiKey('leakcheck');
    if (!apiKey) return []; // Requires API key

    const results = [];

    try {
        const res = await axios.get(`https://leakcheck.io/api/public?key=${apiKey}&check=${encodeURIComponent(query)}`, {
            headers: { 'User-Agent': UA },
            timeout: 15000
        });

        if (res.data && res.data.success && res.data.found > 0) {

            const sources = res.data.sources || [];

            results.push({
                source: 'LeakCheck',
                type: 'credential_leak',
                confidence: 0.95,
                data: {
                    target: query,
                    totalFound: res.data.found,
                    sources: sources.map(s => s.name || s),
                    severity: 'HIGH'
                }
            });
        }
    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { leakCheckSearch };
