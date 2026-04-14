const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function securityTrailsSearch(query, queryType) {
    if (queryType !== 'domain') return [];

    const apiKey = getApiKey('securitytrails');
    if (!apiKey) return []; // Requires API key

    const results = [];
    const headers = {
        'APIKEY': apiKey,
        'Accept': 'application/json',
        'User-Agent': UA
    };

    try {
        // 1. Get Domain Subdomains
        const subRes = await axios.get(`https://api.securitytrails.com/v1/domain/${query}/subdomains`, {
            headers,
            timeout: 10000
        });

        if (subRes.data && subRes.data.subdomains && subRes.data.subdomains.length > 0) {
            results.push({
                source: 'SecurityTrails',
                type: 'subdomain_recon',
                confidence: 0.95,
                data: {
                    domain: query,
                    totalSubdomains: subRes.data.subdomain_count,
                    subdomains: subRes.data.subdomains.slice(0, 100).map(s => `${s}.${query}`),
                    severity: 'INFO'
                }
            });

            // Generate a bruteforce list from these
            results.push({
                source: 'SecurityTrails',
                type: 'subdomain_list',
                confidence: 0.95,
                data: {
                    subdomains: subRes.data.subdomains.map(s => `${s}.${query}`)
                }
            });
        }

        // 2. Get Domain Details (Current DNS)
        const detailsRes = await axios.get(`https://api.securitytrails.com/v1/domain/${query}`, {
            headers,
            timeout: 10000
        });

        if (detailsRes.data) {
            results.push({
                source: 'SecurityTrails',
                type: 'domain_details',
                confidence: 0.9,
                data: {
                    domain: query,
                    currentA: detailsRes.data.current_dns?.a?.values || [],
                    currentMX: detailsRes.data.current_dns?.mx?.values || [],
                    currentNS: detailsRes.data.current_dns?.ns?.values || [],
                    currentTXT: detailsRes.data.current_dns?.txt?.values || [],
                    alexaRank: detailsRes.data.alexa_rank,
                    severity: 'INFO'
                }
            });
        }

    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { securityTrailsSearch };
