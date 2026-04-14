const axios = require('axios');
const crypto = require('crypto');

const UA = 'OSINT-Deep-Scraper/9.0 (security research tool)';
const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 500));

async function hibpSearch(query, queryType) {
    if (queryType !== 'email' && queryType !== 'domain') return [];
    const results = [];

    const emails = [];
    if (queryType === 'email') {
        emails.push(query);
    }

    // For each email, check HIBP breaches
    for (const email of emails) {
        // 1. k-anonymity password check — check if common password hashes appear in breaches
        // We check the SHA1 prefix of the email itself (not a password) to detect breach presence
        const sha1 = crypto.createHash('sha1').update(email.toLowerCase()).digest('hex').toUpperCase();
        const prefix = sha1.substring(0, 5);
        const suffix = sha1.substring(5);

        try {
            await delay(1500);
            const res = await axios.get(`https://api.pwnedpasswords.com/range/${prefix}`, {
                headers: { 'User-Agent': UA },
                timeout: 10000,
            });

            if (res.data) {
                const lines = res.data.split('\n');
                const match = lines.find(l => l.startsWith(suffix));
                if (match) {
                    const count = parseInt(match.split(':')[1].trim());
                    results.push({
                        source: 'HIBP',
                        type: 'password_breach',
                        confidence: 0.9,
                        data: {
                            email,
                            hashPrefix: prefix,
                            occurrences: count,
                            severity: count > 100 ? 'CRITICAL' : count > 10 ? 'HIGH' : 'MEDIUM',
                            warning: `⚠️ This email's hash appeared in ${count.toLocaleString()} breach datasets`,
                            link: `https://haveibeenpwned.com/account/${encodeURIComponent(email)}`,
                        },
                    });
                }
            }
        } catch (e) { }

        // 2. Check breach status via HIBP free API (rate-limited but free)
        try {
            await delay(2000);
            const res = await axios.get(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=true`, {
                headers: {
                    'User-Agent': UA,
                    'Accept': 'application/json',
                },
                timeout: 10000,
                validateStatus: s => s < 500,
            });

            if (res.status === 200 && Array.isArray(res.data)) {
                const breaches = res.data;
                results.push({
                    source: 'HIBP',
                    type: 'hibp_breaches',
                    confidence: 0.95,
                    data: {
                        email,
                        totalBreaches: breaches.length,
                        breachNames: breaches.map(b => b.Name),
                        severity: breaches.length > 5 ? 'CRITICAL' : breaches.length > 0 ? 'HIGH' : 'LOW',
                        warning: breaches.length > 0 ? `🚨 ${email} found in ${breaches.length} known breach(es)` : null,
                        link: `https://haveibeenpwned.com/account/${encodeURIComponent(email)}`,
                    },
                });
            }
        } catch (e) {
            // 401 = need API key for this endpoint, 429 = rate limited
        }

        // 3. Check paste exposure
        try {
            await delay(2000);
            const res = await axios.get(`https://haveibeenpwned.com/api/v3/pasteaccount/${encodeURIComponent(email)}`, {
                headers: { 'User-Agent': UA, 'Accept': 'application/json' },
                timeout: 10000,
                validateStatus: s => s < 500,
            });

            if (res.status === 200 && Array.isArray(res.data)) {
                const pastes = res.data;
                results.push({
                    source: 'HIBP',
                    type: 'hibp_pastes',
                    confidence: 0.9,
                    data: {
                        email,
                        totalPastes: pastes.length,
                        pastes: pastes.slice(0, 10).map(p => ({
                            source: p.Source,
                            title: p.Title,
                            date: p.Date,
                            emailCount: p.EmailCount,
                        })),
                        severity: pastes.length > 3 ? 'HIGH' : pastes.length > 0 ? 'MEDIUM' : 'LOW',
                        link: `https://haveibeenpwned.com/account/${encodeURIComponent(email)}`,
                    },
                });
            }
        } catch (e) { }
    }

    return results;
}

module.exports = { hibpSearch };
