const axios = require('axios');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms + Math.random() * 300));

async function proxyNovaSearch(query, queryType) {
    const results = [];

    // Determine search query based on type
    let searchQuery = query;
    if (queryType === 'domain') {
        // For domains, search @domain to find leaked credentials
        searchQuery = `@${query.replace(/^www\./, '')}`;
    }

    try {
        const res = await axios.get('https://api.proxynova.com/comb', {
            params: { query: searchQuery, start: 0, limit: 100 },
            headers: { 'Accept': 'application/json', 'User-Agent': UA },
            timeout: 20000,
            validateStatus: s => s < 500,
        });

        if (res.status !== 200 || !res.data) return results;

        const count = res.data.count || 0;
        let allLines = res.data.lines || [];

        if (count === 0 && allLines.length === 0) return results;

        const maxFetch = 500;
        if (count > allLines.length && allLines.length > 0) {
            const pages = Math.min(Math.ceil(Math.min(count, maxFetch) / 100), 4);
            const pagePromises = [];
            for (let p = 1; p <= pages; p++) {
                pagePromises.push(
                    delay(200 * p).then(() =>
                        axios.get('https://api.proxynova.com/comb', {
                            params: { query: searchQuery, start: p * 100, limit: 100 },
                            headers: { 'Accept': 'application/json', 'User-Agent': UA },
                            timeout: 15000,
                            validateStatus: s => s < 500,
                        }).then(r => (r.status === 200 && r.data?.lines) ? r.data.lines : [])
                          .catch(() => [])
                    )
                );
            }
            const extraPages = await Promise.all(pagePromises);
            extraPages.forEach(lines => { allLines = allLines.concat(lines); });
        }

        const credentials = [];
        const uniquePasswords = new Set();
        const emailsFound = new Set();
        const domainsFound = new Set();
        let plaintextCount = 0;
        let hashCount = 0;

        allLines.forEach(line => {
            const str = String(line).replace(/<\/?strong>/g, ''); // strip highlight tags
            const colonIdx = str.indexOf(':');
            if (colonIdx <= 0) return;

            const user = str.substring(0, colonIdx).trim();
            const pass = str.substring(colonIdx + 1).trim();
            if (!pass || pass.length === 0) return;

            // Extract email/domain info
            if (user.includes('@')) {
                emailsFound.add(user.toLowerCase());
                const domain = user.split('@')[1];
                if (domain) domainsFound.add(domain.toLowerCase());
            }

            if (uniquePasswords.has(pass)) return;
            uniquePasswords.add(pass);

            const isHash = /^[a-f0-9]{32,}$/i.test(pass);
            if (isHash) hashCount++;
            else plaintextCount++;

            // Mask password for display (show first 2 and last 1 char)
            const masked = pass.length <= 3 ? '***'
                : pass.substring(0, 2) + '*'.repeat(Math.min(pass.length - 3, 10)) + pass.substring(pass.length - 1);

            credentials.push({
                email: user,
                password_masked: masked,
                password_length: pass.length,
                is_hash: isHash,
                hash_type: isHash ? (pass.length === 32 ? 'MD5' : pass.length === 40 ? 'SHA1' : pass.length === 64 ? 'SHA256' : 'Unknown') : null,
            });
        });

        let severity = 'LOW';
        if (plaintextCount > 0) severity = 'CRITICAL';
        else if (hashCount > 5) severity = 'CRITICAL';
        else if (hashCount > 0) severity = 'HIGH';
        else if (count > 0) severity = 'MEDIUM';

        credentials.slice(0, 20).forEach((cred, i) => {
            results.push({
                source: 'ProxyNovaCOMB',
                type: 'comb_credential',
                confidence: 0.92,
                data: {
                    email: cred.email,
                    password_masked: cred.password_masked,
                    password_length: cred.password_length,
                    is_hash: cred.is_hash,
                    hash_type: cred.hash_type,
                    severity: cred.is_hash ? 'HIGH' : 'CRITICAL',
                    note: cred.is_hash
                        ? `Hashed credential (${cred.hash_type}) found for ${cred.email}`
                        : `PLAINTEXT credential found for ${cred.email} (${cred.password_length} chars)`,
                    link: `https://www.proxynova.com/tools/comb/?query=${encodeURIComponent(cred.email)}`,
                    checkedVia: 'ProxyNova COMB',
                },
            });
        });

        results.unshift({
            source: 'ProxyNovaCOMB',
            type: 'comb_summary',
            confidence: 0.95,
            data: {
                query: searchQuery,
                originalQuery: query,
                queryType,
                totalRecords: count,
                fetchedRecords: allLines.length,
                uniqueCredentials: uniquePasswords.size,
                plaintextPasswords: plaintextCount,
                hashedPasswords: hashCount,
                emailsExposed: emailsFound.size,
                domainsAffected: domainsFound.size,
                topEmails: [...emailsFound].slice(0, 10),
                sampleCredentials: credentials.slice(0, 10),
                severity,
                note: `Found ${count.toLocaleString()} record(s) in COMB dataset. ${uniquePasswords.size} unique credential(s): ${plaintextCount} plaintext, ${hashCount} hashed.`,
                link: `https://www.proxynova.com/tools/comb/?query=${encodeURIComponent(searchQuery)}`,
                checkedVia: 'ProxyNova COMB (3.2B records)',
            },
        });

    } catch (err) {
        console.warn('[ProxyNovaCOMB] Error:', err.message);
    }

    return results;
}

module.exports = { proxyNovaSearch };
