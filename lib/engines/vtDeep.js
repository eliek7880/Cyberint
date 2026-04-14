const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function vtDeepSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip' && queryType !== 'hash') return [];

    const apiKey = getApiKey('virustotal');
    if (!apiKey) return []; // Requires API key

    const results = [];
    const headers = {
        'x-apikey': apiKey,
        'Accept': 'application/json',
        'User-Agent': UA
    };

    try {
        let endpoint = '';
        if (queryType === 'domain') endpoint = `domains/${query}`;
        else if (queryType === 'ip') endpoint = `ip_addresses/${query}`;
        else if (queryType === 'hash') endpoint = `files/${query}`;

        // 1. Get Base Info
        const infoRes = await axios.get(`https://www.virustotal.com/api/v3/${endpoint}`, {
            headers,
            timeout: 10000
        });

        if (infoRes.data && infoRes.data.data) {
            const attributes = infoRes.data.data.attributes;
            const stats = attributes.last_analysis_stats || {};

            results.push({
                source: 'VTDeep',
                type: 'analysis_summary',
                confidence: 0.95,
                data: {
                    query,
                    malicious: stats.malicious || 0,
                    suspicious: stats.suspicious || 0,
                    undetected: stats.undetected || 0,
                    harmless: stats.harmless || 0,
                    reputation: attributes.reputation,
                    whois: attributes.whois || null,
                    categories: attributes.categories || {},
                    severity: (stats.malicious > 0) ? 'HIGH' : (stats.suspicious > 0) ? 'MEDIUM' : 'INFO'
                }
            });
        }

        // 2. Get Resolutions / Communicating Files
        let relEndpoint = '';
        if (queryType === 'domain') relEndpoint = `domains/${query}/resolutions`;
        else if (queryType === 'ip') relEndpoint = `ip_addresses/${query}/resolutions`;

        if (relEndpoint) {
            const relRes = await axios.get(`https://www.virustotal.com/api/v3/${relEndpoint}?limit=20`, {
                headers,
                timeout: 10000
            });

            if (relRes.data && relRes.data.data && relRes.data.data.length > 0) {
                const resolutions = relRes.data.data.map(r => ({
                    ip: r.attributes.ip_address,
                    domain: r.attributes.host_name,
                    date: new Date(r.attributes.date * 1000).toISOString().substring(0, 10)
                }));

                results.push({
                    source: 'VTDeep',
                    type: 'dns_resolutions',
                    confidence: 0.9,
                    data: {
                        query,
                        totalFound: resolutions.length,
                        resolutions,
                        severity: 'INFO'
                    }
                });
            }
        }

    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { vtDeepSearch };
