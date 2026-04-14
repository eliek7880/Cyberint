const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function dehashedSearch(query, queryType) {
    if (queryType !== 'email' && queryType !== 'domain') return [];

    // Dehashed requires both account email and API key for Basic auth
    const apiKey = getApiKey('dehashed');
    const authEmail = getApiKey('dehashed_email');
    if (!apiKey || !authEmail) return [];

    const authBuffer = Buffer.from(`${authEmail}:${apiKey}`).toString('base64');

    const results = [];
    const headers = {
        'Authorization': `Basic ${authBuffer}`,
        'Accept': 'application/json',
        'User-Agent': UA
    };

    try {
        const searchQuery = queryType === 'email' ? `email:${query}` : `domain:${query}`;

        const res = await axios.get(`https://api.dehashed.com/search?query=${encodeURIComponent(searchQuery)}`, {
            headers,
            timeout: 15000
        });

        if (res.data && res.data.entries && res.data.entries.length > 0) {

            // Filter out entries without passwords or hashes
            const actionableEntries = res.data.entries.filter(e => e.password || e.hashed_password);

            if (actionableEntries.length > 0) {
                // Group by email
                const byEmail = {};
                actionableEntries.forEach(e => {
                    if (!byEmail[e.email]) byEmail[e.email] = { passwords: new Set(), hashes: new Set(), sources: new Set(), name: e.name, username: e.username, phone: e.phone };
                    if (e.password && typeof e.password === 'string' && e.password.length < 50) byEmail[e.email].passwords.add(e.password);
                    if (e.hashed_password) byEmail[e.email].hashes.add(e.hashed_password);
                    if (e.database_name) byEmail[e.email].sources.add(e.database_name);
                });

                results.push({
                    source: 'DeHashed',
                    type: 'credential_leak',
                    confidence: 0.99, // Cleartext passwords are high confidence
                    data: {
                        target: query,
                        totalActionable: actionableEntries.length,
                        totalFound: res.data.total,
                        accounts: Object.entries(byEmail).slice(0, 50).map(([email, info]) => ({
                            email,
                            name: info.name,
                            username: info.username,
                            phone: info.phone,
                            passwordsFound: info.passwords.size,
                            hashesFound: info.hashes.size,
                            passwords: Array.from(info.passwords), // Include actual passwords
                            hashes: Array.from(info.hashes),
                            sources: Array.from(info.sources)
                        })),
                        severity: 'CRITICAL'
                    }
                });
            }
        }
    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { dehashedSearch };
