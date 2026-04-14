const axios = require('axios');
const configManager = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms + Math.random() * 500));

// Secret patterns to detect
const SECRET_PATTERNS = [
    { name: 'AWS Key', pattern: /AKIA[0-9A-Z]{16}/gi, severity: 'CRITICAL' },
    { name: 'GitHub Token', pattern: /gh[ps]_[A-Za-z0-9_]{36,}/gi, severity: 'CRITICAL' },
    { name: 'Slack Token', pattern: /xox[baprs]-[0-9A-Za-z-]{10,}/gi, severity: 'HIGH' },
    { name: 'Private Key', pattern: /-----BEGIN (RSA |EC |DSA )?PRIVATE KEY/gi, severity: 'CRITICAL' },
    { name: 'Generic API Key', pattern: /api[_-]?key[\s]*[=:]\s*['"][A-Za-z0-9_\-]{20,}/gi, severity: 'HIGH' },
    { name: 'Generic Secret', pattern: /secret[\s]*[=:]\s*['"][A-Za-z0-9_\-]{10,}/gi, severity: 'HIGH' },
    { name: 'Generic Password', pattern: /password[\s]*[=:]\s*['"][^'"]{6,}/gi, severity: 'HIGH' },
    { name: 'Database URL', pattern: /(postgres|mysql|mongodb):\/\/[^\s'"]+/gi, severity: 'CRITICAL' },
    { name: 'JWT Token', pattern: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/gi, severity: 'HIGH' },
    { name: 'Stripe Key', pattern: /sk_live_[0-9a-zA-Z]{24,}/gi, severity: 'CRITICAL' },
    { name: 'SendGrid Key', pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/gi, severity: 'HIGH' },
    { name: 'Twilio Token', pattern: /SK[0-9a-fA-F]{32}/gi, severity: 'HIGH' },
];

async function githubDeepSearch(query, queryType) {
    const results = [];

    if (queryType !== 'domain' && queryType !== 'email' && queryType !== 'company') return results;

    // Search GitHub code for the target
    const searchTerms = [];
    if (queryType === 'domain') {
        searchTerms.push(query, `@${query}`);
    } else if (queryType === 'email') {
        searchTerms.push(`"${query}"`);
    } else {
        searchTerms.push(`"${query}"`);
    }

    for (const term of searchTerms) {
        await delay(2000);

        try {
            // Use Google to find GitHub results (no API key needed)
            const dorkUrl = `https://www.google.com/search?q=site:github.com+"${encodeURIComponent(term)}"+password+OR+secret+OR+api_key+OR+token&num=15`;
            const res = await axios.get(dorkUrl, {
                headers: { 'User-Agent': UA },
                timeout: 12000,
            });

            const body = res.data;
            const urlRegex = /https:\/\/github\.com\/[^\s"'<>]+/gi;
            const urls = [...new Set((body.match(urlRegex) || []))].slice(0, 15);

            for (const url of urls) {
                // Check if it's a commit or blob URL (higher likelihood of secrets)
                const isCommit = url.includes('/commit/');
                const isBlob = url.includes('/blob/');
                const isIssue = url.includes('/issues/');
                const isGist = url.includes('gist.github.com');

                let secretType = 'code_mention';
                let severity = 'MEDIUM';
                let confidence = 0.5;

                if (isCommit) {
                    secretType = 'commit_exposure';
                    severity = 'HIGH';
                    confidence = 0.7;
                } else if (isBlob) {
                    secretType = 'file_exposure';
                    severity = 'HIGH';
                    confidence = 0.65;
                } else if (isGist) {
                    secretType = 'gist_exposure';
                    severity = 'HIGH';
                    confidence = 0.7;
                }

                results.push({
                    source: 'GitHubDeep',
                    type: secretType,
                    confidence,
                    data: {
                        query: term,
                        url,
                        isCommit,
                        isBlob,
                        isGist,
                        severity,
                        title: `GitHub ${secretType.replace(/_/g, ' ')} for ${term}`,
                        link: url,
                    },
                });
            }
        } catch (e) { }

        // Also search for dotenv and config files
        await delay(3000);
        try {
            const envDork = `https://www.google.com/search?q=site:github.com+"${encodeURIComponent(term)}"+filename:.env+OR+filename:config+OR+filename:credentials&num=10`;
            const res = await axios.get(envDork, {
                headers: { 'User-Agent': UA },
                timeout: 12000,
            });

            const body = res.data;
            const urlRegex = /https:\/\/github\.com\/[^\s"'<>]+/gi;
            const urls = [...new Set((body.match(urlRegex) || []))].slice(0, 10);

            for (const url of urls) {
                results.push({
                    source: 'GitHubDeep',
                    type: 'config_exposure',
                    confidence: 0.75,
                    data: {
                        query: term,
                        url,
                        severity: 'CRITICAL',
                        title: `Exposed config/credentials file for ${term}`,
                        link: url,
                    },
                });
            }
        } catch (e) { }
    }

    // Summary
    if (results.length > 0) {
        const critical = results.filter(r => r.data.severity === 'CRITICAL').length;
        results.unshift({
            source: 'GitHubDeep',
            type: 'github_deep_summary',
            confidence: 0.8,
            data: {
                totalFindings: results.length,
                critical,
                commits: results.filter(r => r.type === 'commit_exposure').length,
                configs: results.filter(r => r.type === 'config_exposure').length,
                gists: results.filter(r => r.type === 'gist_exposure').length,
                severity: critical > 0 ? 'CRITICAL' : 'HIGH',
                link: `https://github.com/search?q=${encodeURIComponent(query)}&type=code`,
            },
        });
    }

    return results;
}

module.exports = { githubDeepSearch };
