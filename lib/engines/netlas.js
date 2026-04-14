const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function netlasSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];

    const apiKey = getApiKey('netlas');
    if (!apiKey) return []; // Requires API key

    const results = [];
    const headers = {
        'X-API-Key': apiKey,
        'Accept': 'application/json',
        'User-Agent': UA
    };

    try {
        const searchQuery = queryType === 'domain' ? `domain:"${query}"` : `ip:"${query}"`;

        // Host search
        const res = await axios.get(`https://app.netlas.io/api/responses/?q=${encodeURIComponent(searchQuery)}&indices=responses`, {
            headers,
            timeout: 10000
        });

        if (res.data && res.data.items && res.data.items.length > 0) {

            const hosts = [];
            const relatedDomains = new Set();
            const certificates = new Set();

            res.data.items.slice(0, 50).forEach(item => {
                const data = item.data || {};

                hosts.push({
                    ip: data.ip,
                    port: data.port,
                    protocol: data.protocol,
                    domain: data.domain,
                    host: data.host,
                    status: data.http?.status_code,
                    title: data.http?.title,
                    server: data.http?.headers?.server,
                    tags: data.tags
                });

                if (data.domain) relatedDomains.add(data.domain);
                if (data.certificate?.subject?.common_name) certificates.add(data.certificate.subject.common_name);
            });

            results.push({
                source: 'Netlas',
                type: 'attack_surface_recon',
                confidence: 0.9,
                data: {
                    query,
                    totalResponses: res.data.items.length,
                    hostsFound: hosts,
                    relatedDomains: Array.from(relatedDomains).slice(0, 20),
                    certificatesFound: Array.from(certificates).slice(0, 20),
                    severity: 'INFO'
                }
            });
        }
    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { netlasSearch };
