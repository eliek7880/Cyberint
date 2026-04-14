const axios = require('axios');
const dns = require('dns').promises;

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = ms => new Promise(r => setTimeout(r, ms));

// Character substitutions for homoglyphs
const HOMOGLYPHS = {
    'a': ['@', '4', 'α', 'а'], 'b': ['d', '6', 'ь'], 'c': ['k', 'с'],
    'd': ['b', 'cl', 'ԁ'], 'e': ['3', 'ε', 'е'], 'f': ['ph'],
    'g': ['q', '9', 'ɡ'], 'h': ['lh', 'ħ'], 'i': ['1', 'l', '!', 'і'],
    'k': ['lk', 'lc'], 'l': ['1', 'i', '|'], 'm': ['rn', 'rr'],
    'n': ['m', 'r'], 'o': ['0', 'ο', 'о'], 'p': ['q'],
    'q': ['p', 'g'], 'r': ['n'], 's': ['5', 'z', '$'],
    't': ['7', '+'], 'u': ['v', 'μ', 'υ'], 'v': ['u', 'w'],
    'w': ['vv', 'ω'], 'x': ['×'], 'y': ['γ', 'ʏ'], 'z': ['2', 's'],
};

function generatePermutations(domain) {
    const parts = domain.split('.');
    const name = parts[0];
    const tld = parts.slice(1).join('.');
    const perms = new Set();

    // 1. Character substitution (homoglyphs)
    for (let i = 0; i < name.length; i++) {
        const char = name[i].toLowerCase();
        if (HOMOGLYPHS[char]) {
            for (const sub of HOMOGLYPHS[char]) {
                perms.add(name.slice(0, i) + sub + name.slice(i + 1) + '.' + tld);
            }
        }
    }

    // 2. Character omission
    for (let i = 0; i < name.length; i++) {
        perms.add(name.slice(0, i) + name.slice(i + 1) + '.' + tld);
    }

    // 3. Character duplication
    for (let i = 0; i < name.length; i++) {
        perms.add(name.slice(0, i) + name[i] + name[i] + name.slice(i + 1) + '.' + tld);
    }

    // 4. Adjacent character swap
    for (let i = 0; i < name.length - 1; i++) {
        perms.add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2) + '.' + tld);
    }

    // 5. Character insertion
    const insertChars = 'abcdefghijklmnopqrstuvwxyz0123456789-';
    for (let i = 0; i <= name.length; i++) {
        for (const c of insertChars) {
            const p = name.slice(0, i) + c + name.slice(i) + '.' + tld;
            if (p !== domain) perms.add(p);
        }
    }

    // 6. Hyphen insertion/removal
    for (let i = 1; i < name.length; i++) {
        if (name[i] !== '-') {
            perms.add(name.slice(0, i) + '-' + name.slice(i) + '.' + tld);
        }
    }
    perms.add(name.replace(/-/g, '') + '.' + tld);

    // 7. Common TLD swaps
    const altTlds = ['com', 'net', 'org', 'io', 'co', 'info', 'biz', 'xyz', 'online', 'site', 'app', 'dev', 'tech'];
    for (const altTld of altTlds) {
        if (altTld !== tld) perms.add(name + '.' + altTld);
    }

    // 8. Subdomain tricks
    perms.add(name + '.' + tld + '.' + 'com');
    perms.add('www-' + name + '.' + tld);
    perms.add(name + '-login.' + tld);
    perms.add(name + '-secure.' + tld);
    perms.add('secure-' + name + '.' + tld);
    perms.add('login-' + name + '.' + tld);

    // Remove the original domain
    perms.delete(domain);

    return [...perms].slice(0, 200); // Cap at 200
}

async function domainSimilaritySearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];
    const permutations = generatePermutations(query);

    // Check which permutations actually resolve (are registered)
    const registered = [];
    const batchSize = 20;

    for (let i = 0; i < Math.min(permutations.length, 100); i += batchSize) {
        const batch = permutations.slice(i, i + batchSize);
        const checks = batch.map(async (perm) => {
            try {
                const addresses = await dns.resolve4(perm);
                if (addresses && addresses.length > 0) {
                    return { domain: perm, ip: addresses[0], registered: true };
                }
            } catch (e) {
                // NXDOMAIN = not registered
            }
            return null;
        });
        const batchResults = await Promise.all(checks);
        registered.push(...batchResults.filter(r => r !== null));
        await delay(200);
    }

    // For registered domains, check if they serve content
    for (const reg of registered.slice(0, 30)) {
        try {
            const res = await axios.get(`https://${reg.domain}`, {
                headers: { 'User-Agent': UA },
                timeout: 5000,
                maxRedirects: 3,
                validateStatus: s => s < 500,
            });

            const hasContent = res.status === 200;
            const title = hasContent ? (res.data.match(/<title>(.*?)<\/title>/i) || [])[1] || '' : '';
            const redirectedTo = res.request?.res?.responseUrl || '';
            const redirectsToOriginal = redirectedTo.includes(query);

            let severity = 'MEDIUM';
            let risk = 'suspicious';
            if (hasContent && !redirectsToOriginal) {
                severity = 'HIGH';
                risk = 'active_typosquat';
                if (title.toLowerCase().includes('login') || title.toLowerCase().includes('sign in') || title.toLowerCase().includes('account')) {
                    severity = 'CRITICAL';
                    risk = 'phishing_suspected';
                }
            } else if (redirectsToOriginal) {
                severity = 'LOW';
                risk = 'defensive_registration';
            }

            results.push({
                source: 'DomainSimilarity',
                type: risk,
                confidence: severity === 'CRITICAL' ? 0.95 : severity === 'HIGH' ? 0.85 : 0.65,
                data: {
                    originalDomain: query,
                    similarDomain: reg.domain,
                    ip: reg.ip,
                    hasContent,
                    httpStatus: res.status,
                    title: title.substring(0, 100),
                    redirectsToOriginal,
                    redirectedTo: redirectedTo.substring(0, 200),
                    severity,
                    risk,
                    link: `https://${reg.domain}`,
                },
            });
        } catch (e) {
            results.push({
                source: 'DomainSimilarity',
                type: 'registered_lookalike',
                confidence: 0.6,
                data: {
                    originalDomain: query,
                    similarDomain: reg.domain,
                    ip: reg.ip,
                    hasContent: false,
                    severity: 'LOW',
                    risk: 'registered_but_inactive',
                },
            });
        }
    }

    // Summary
    const critical = results.filter(r => r.data.severity === 'CRITICAL').length;
    const high = results.filter(r => r.data.severity === 'HIGH').length;

    results.unshift({
        source: 'DomainSimilarity',
        type: 'similarity_summary',
        confidence: 0.9,
        data: {
            originalDomain: query,
            totalPermutations: permutations.length,
            registeredLookalikes: registered.length,
            activeTyposquats: results.filter(r => r.type === 'active_typosquat').length,
            phishingSuspected: critical,
            severity: critical > 0 ? 'CRITICAL' : high > 0 ? 'HIGH' : registered.length > 0 ? 'MEDIUM' : 'LOW',
            message: critical > 0
                ? `⚠️ ${critical} potential phishing domain(s) detected!`
                : registered.length > 0
                    ? `${registered.length} lookalike domain(s) are registered`
                    : 'No active typosquatting detected',
        },
    });

    return results;
}

module.exports = { domainSimilaritySearch };
