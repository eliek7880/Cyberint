const axios = require('axios');
const dns = require('dns').promises;

const delay = ms => new Promise(r => setTimeout(r, ms));

async function greynoiseSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    // Resolve domain to IP
    let targetIP;
    try {
        const addresses = await dns.resolve4(query);
        targetIP = addresses[0];
    } catch (e) { return []; }

    if (!targetIP) return [];

    // GreyNoise Community API (free, no key required for basic)
    try {
        const res = await axios.get(`https://api.greynoise.io/v3/community/${targetIP}`, {
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'OSINT-Deep-Scraper/10.0',
            },
            timeout: 10000,
            validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data) {
            const data = res.data;
            const isNoisy = data.noise || false;
            const isRIOT = data.riot || false;
            const classification = data.classification || 'unknown';
            const name = data.name || 'unknown';
            const lastSeen = data.last_seen;

            let severity = 'INFO';
            let message = '';

            if (classification === 'malicious') {
                severity = 'CRITICAL';
                message = `🚨 IP ${targetIP} is classified as MALICIOUS by GreyNoise — known to scan/attack the internet`;
            } else if (classification === 'benign') {
                severity = 'INFO';
                message = `✅ IP ${targetIP} is classified as BENIGN (${name})`;
            } else if (isNoisy) {
                severity = 'HIGH';
                message = `⚠️ IP ${targetIP} is NOISY — actively scanning the internet`;
            } else if (isRIOT) {
                severity = 'INFO';
                message = `IP ${targetIP} belongs to a known service: ${name}`;
            } else {
                message = `IP ${targetIP} is not seen in GreyNoise data (not scanning)`;
            }

            results.push({
                source: 'GreyNoise',
                type: 'ip_reputation',
                confidence: 0.9,
                data: {
                    ip: targetIP,
                    domain: query,
                    noise: isNoisy,
                    riot: isRIOT,
                    classification,
                    name,
                    lastSeen,
                    message,
                    severity,
                    link: `https://viz.greynoise.io/ip/${targetIP}`,
                },
            });
        }
    } catch (e) { }

    // Also try the RIOT endpoint for service identification
    try {
        await delay(500);
        const res = await axios.get(`https://api.greynoise.io/v3/community/${targetIP}`, {
            headers: { 'Accept': 'application/json' },
            timeout: 10000,
            validateStatus: s => s < 500,
        });

        // Check multiple IPs if domain has multiple A records
        const allIPs = await dns.resolve4(query).catch(() => [targetIP]);
        if (allIPs.length > 1) {
            for (const ip of allIPs.slice(1, 4)) {
                try {
                    await delay(500);
                    const ipRes = await axios.get(`https://api.greynoise.io/v3/community/${ip}`, {
                        headers: { 'Accept': 'application/json' },
                        timeout: 10000,
                        validateStatus: s => s < 500,
                    });

                    if (ipRes.status === 200 && ipRes.data) {
                        const d = ipRes.data;
                        if (d.classification === 'malicious' || d.noise) {
                            results.push({
                                source: 'GreyNoise',
                                type: 'additional_ip_intel',
                                confidence: 0.85,
                                data: {
                                    ip,
                                    classification: d.classification,
                                    noise: d.noise,
                                    name: d.name,
                                    severity: d.classification === 'malicious' ? 'CRITICAL' : 'HIGH',
                                    link: `https://viz.greynoise.io/ip/${ip}`,
                                },
                            });
                        }
                    }
                } catch (e) { }
            }
        }
    } catch (e) { }

    return results;
}

module.exports = { greynoiseSearch };
