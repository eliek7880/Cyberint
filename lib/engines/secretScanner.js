const axios = require('axios');

const SECRETS_REGEX = {
    'Slack Webhook': /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8}\/B[a-zA-Z0-9_]{8,12}\/[a-zA-Z0-9_]{24}/,
    'Slack Token': /(xox[pboa]-[0-9]{10,12}-[0-9]{10,12}(-[0-9]{10,12})?-[a-zA-Z0-9]{24,32})/,
    'AWS Access Key ID': /(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/,
    'Stripe Standard Key': /(sk_live_[0-9a-zA-Z]{24})/,
    'Stripe Restricted Key': /(rk_live_[0-9a-zA-Z]{24})/,
    'Google API Key': /(AIza[0-9A-Za-z\-_]{35})/,
    'MailChimp API Key': /[0-9a-f]{32}-us[0-9]{1,2}/,
    'GitHub Token': /(ghp_[0-9a-zA-Z]{36})/,
    'RSA Private Key': /-----BEGIN RSA PRIVATE KEY-----/,
    'SSH Private Key': /-----BEGIN OPENSSH PRIVATE KEY-----/,
    'SendGrid API Key': /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/,
    'Twilio API Key': /SK[0-9a-fA-F]{32}/,
    'JSON Web Token': /eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*/
};

async function secretScannerSearch(query, queryType) {
    if (!['domain', 'url'].includes(queryType)) return [];
    
    let targetUrl = query;
    if (queryType === 'domain' && !query.startsWith('http')) {
        targetUrl = `https://${query}`;
    }

    const results = [];
    const timeout = 10000;

    // 1. Check for exposed .git/config
    try {
        const gitConfigUrl = `${targetUrl.replace(/\/$/, '')}/.git/config`;
        const res = await axios.get(gitConfigUrl, { timeout, validateStatus: () => true });
        
        if (res.status === 200 && res.data && typeof res.data === 'string' && res.data.includes('[core]')) {
            results.push({
                source: 'SecretScanner',
                type: 'git_exposure',
                confidence: 1.0,
                data: {
                    url: gitConfigUrl,
                    severity: 'CRITICAL',
                    warning: `🚨 EXPOSED .GIT DIRECTORY FOUND! Source code can be downloaded.`
                }
            });
        }
    } catch(e) {}

    // 2. Scan homepage for embedded secrets (API Keys, JWTs, etc.)
    try {
        const res = await axios.get(targetUrl, { timeout, validateStatus: () => true });
        if (res.status === 200 && res.data && typeof res.data === 'string') {
            const content = res.data;
            const foundSecrets = [];
            
            for (const [name, regex] of Object.entries(SECRETS_REGEX)) {
                // To avoid massive JWT matches for empty tokens, enforce length for JWT
                if (name === 'JSON Web Token') {
                    const matches = content.match(new RegExp(regex, 'g')) || [];
                    matches.forEach(m => {
                        if (m.length > 50 && m.split('.').length === 3) foundSecrets.push({ name, value: m.substring(0, 30) + '...' });
                    });
                    continue;
                }
                
                const match = content.match(regex);
                if (match) {
                    foundSecrets.push({ name, value: match[0] });
                }
            }

            if (foundSecrets.length > 0) {
                foundSecrets.forEach(sec => {
                    results.push({
                        source: 'SecretScanner',
                        type: 'leaked_secret',
                        confidence: 0.95,
                        data: {
                            url: targetUrl,
                            secretType: sec.name,
                            secretPreview: sec.value,
                            severity: 'CRITICAL',
                            warning: `🔑 Leaked Secret Found: ${sec.name} at ${targetUrl}`
                        }
                    });
                });
            }
        }
    } catch(e) {}

    return results;
}

module.exports = { secretScannerSearch };
