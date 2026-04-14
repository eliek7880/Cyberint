function extractLeads(results, originalQuery, originalType) {
    const leads = [];
    const seen = new Set();

    const rootTarget = normalizeQuery(originalQuery);
    seen.add(rootTarget);

    const isTargetDomain = originalType === 'domain';
    let rootDomain = '';

    // Attempt to parse base domain for strict subdomain matching
    if (isTargetDomain) {
        const parts = rootTarget.split('.');
        if (parts.length >= 2) {
            rootDomain = parts.slice(-2).join('.');
        }
    }

    // Huge list of domains to explicitly ignore discovering so we don't crawl the internet
    const IGNORED_DOMAINS = new Set([
        'instagram.com', 'twitter.com', 'facebook.com', 'linkedin.com', 'github.com',
        'google.com', 'youtube.com', 'apple.com', 'microsoft.com', 'cloudflare.com',
        'amazon.com', 'aws.amazon.com', 'bing.com', 'yahoo.com', 'pinterest.com',
        'reddit.com', 'wikipedia.org', 'wordpress.org', 'vimeo.com', 'medium.com',
        'tumblr.com', 'vk.com', 'tiktok.com', 't.me', 'telegram.org', 'duckduckgo.com',
        'x.com', 'gmail.com', 'hotmail.com', 'outlook.com', 'icann.org', 'iana.org',
        'w3.org', 'github.io', 'gitlab.com', 'bitbucket.org', 'gravatar.com', 'wp.com',
        'sentry.io', 'fastly.net', 'cloudfront.net', 'akamaized.net', 'akamai.net',
        'herokuapp.com', 'netlify.app', 'vercel.app', 'onrender.com', 'surge.sh'
    ]);

    function isDomainValid(domain) {
        if (!domain || !domain.includes('.')) return false;
        const lower = domain.toLowerCase();

        // Strict base-domain pinning if target is a domain
        if (isTargetDomain && rootDomain) {
            if (!lower.endsWith(rootDomain)) return false;
        }

        // Broad ignore list
        if (IGNORED_DOMAINS.has(lower)) return false;

        // Check wildcard endings for CDNs
        for (const ign of IGNORED_DOMAINS) {
            if (lower.endsWith(`.${ign}`)) return false;
        }

        return true;
    }

    // Used for social platform usernames
    const IGNORED_USERNAMES = new Set(['admin', 'administrator', 'root', 'user', 'test', 'info', 'support', 'contact', 'sales', 'marketing', 'dev', 'developer']);

    for (const r of results) {
        if (!r.data || r.type.includes('error')) continue;
        const d = r.data;

        // 1. Extract domains from standard domain fields
        const domainFields = [d.domain, d.breachDomain];
        domainFields.forEach(val => {
            if (val && typeof val === 'string') {
                const k = normalizeQuery(val);
                if (isDomainValid(k) && !seen.has(k)) {
                    seen.add(k);
                    leads.push({ query: val, type: 'domain', source: `${r.source}:${r.type}`, reason: `Domain found in ${r.type}` });
                }
            }
        });

        // 2. Extract emails
        if (d.email && typeof d.email === 'string' && d.email.includes('@')) {
            const k = normalizeQuery(d.email);
            // Ignore generic role-based emails if we already have leads
            const localPart = k.split('@')[0];
            if (!seen.has(k) && !IGNORED_USERNAMES.has(localPart)) {
                seen.add(k);
                leads.push({ query: d.email, type: 'email', source: `${r.source}:${r.type}`, reason: `Email found in ${r.type}` });
            }
        }

        // 3. Extract subdomains strictly
        const subsToTry = [];
        if (Array.isArray(d.subdomains)) subsToTry.push(...d.subdomains);
        if (Array.isArray(d.activeSubdomains)) subsToTry.push(...d.activeSubdomains.map(s => s.subdomain || s));
        if (Array.isArray(d.hostnames)) subsToTry.push(...d.hostnames);

        subsToTry.forEach(sub => {
            if (typeof sub !== 'string') return;
            const k = normalizeQuery(sub);
            if (isDomainValid(k) && !seen.has(k)) {
                seen.add(k);
                leads.push({ query: sub, type: 'domain', source: `OSINT Discovery`, reason: `Subdomain/Host discovered` });
            }
        });

        // 4. Extract domains from URLs carefully
        const urlFields = [d.url, d.link];
        urlFields.forEach(val => {
            if (val && typeof val === 'string' && val.startsWith('http')) {
                try {
                    const urlDomain = new URL(val).hostname;
                    const k = normalizeQuery(urlDomain);
                    if (isDomainValid(k) && !seen.has(k)) {
                        seen.add(k);
                        leads.push({ query: urlDomain, type: 'domain', source: `${r.source}`, reason: `Domain extracted from URL` });
                    }
                } catch (e) { }
            }
        });

        // 5. Extract strict names from social profiles ONLY if the type was originally an email
        // (If original query was a domain, extracting social usernames leads to massive irrelevant crawling)
        if (d.username && d.platform && (originalType === 'email' || originalType === 'name')) {
            const k = normalizeQuery(d.username);
            if (!seen.has(k) && d.username.length > 3 && !IGNORED_USERNAMES.has(k)) {
                seen.add(k);
                leads.push({ query: d.username, type: 'name', source: `SocialMedia:${d.platform}`, reason: `Username from ${d.platform}` });
            }
        }
    }

    // Limit leads per wave to avoid explosion, prioritizing non-domain leads if hunting people
    return leads.slice(0, 15);
}

function normalizeQuery(q) {
    return (q || '').toLowerCase().trim().replace(/^https?:\/\//, '').replace(/\/$/, '');
}

module.exports = { extractLeads };
