const { spawn, execSync } = require('child_process');

function binaryExists(name) {
    try { execSync(`which ${name}`, { stdio: 'pipe' }); return true; } catch { return false; }
}

const LOGIN_RE    = /login|signin|sign-in|authenticate|portal|admin|wp-login|wp-admin|cpanel|dashboard/i;
const API_RE      = /\/api\/|\/v[0-9]+\/|graphql|swagger|openapi|rest\//i;
const SENSITIVE_RE = /backup|\.env|\.git|config|setup|install|\.bak|phpmyadmin|adminer|\.sql|dump|debug/i;
const FORM_RE     = /contact|register|signup|checkout|submit|upload|form/i;

async function crawlWithKatana(targets, options = {}) {
    if (!binaryExists('katana')) return [];
    const targetList = Array.isArray(targets) ? targets : [targets];
    if (targetList.length === 0) return [];

    return new Promise((resolve) => {
        const results  = [];
        const seen     = new Set();
        const logins   = [];
        const apis     = [];
        const sensitive = [];
        const forms    = [];
        let stdout = '';

        const args = [
            ...targetList.flatMap(t => ['-u', t]),
            '-jc',            // JS crawling
            '-jsl',           // JS source link extraction
            '-kf', 'robotstxt,sitemapxml',
            '-silent',
            '-depth',   String(options.depth  || 3),
            '-timeout', '5',
            '-c',       '10',
            '-p',       '10',
            '-rl',      '50',
            '-ct',      String(options.timeout ? Math.floor(options.timeout / 1000) : 60),
        ];

        const proc = spawn('katana', args, {
            env: { ...process.env, HOME: process.env.HOME || '/root' }
        });
        proc.stdout.on('data', d => { stdout += d.toString(); });

        const kill = setTimeout(() => proc.kill('SIGKILL'), (options.timeout || 60000) + 5000);

        proc.on('close', () => {
            clearTimeout(kill);

            stdout.split('\n').map(l => l.trim()).filter(l => l.startsWith('http')).forEach(url => {
                if (seen.has(url)) return;
                seen.add(url);

                const isLogin = LOGIN_RE.test(url);
                const isApi   = API_RE.test(url);
                const isSens  = SENSITIVE_RE.test(url);
                const isForm  = FORM_RE.test(url);

                if (isLogin)  logins.push(url);
                if (isApi)    apis.push(url);
                if (isSens)   sensitive.push(url);
                if (isForm)   forms.push(url);

                const sev = isSens ? 'HIGH' : (isLogin || isApi) ? 'MEDIUM' : 'INFO';
                const type = isSens ? 'katana_sensitive' : isLogin ? 'katana_login' : isApi ? 'katana_api' : isForm ? 'katana_form' : 'katana_url';

                results.push({
                    source: 'Katana', type, confidence: 0.85,
                    data: { url, link: url, isLogin, isApi, isSensitive: isSens, isForm, severity: sev, target: targetList[0] }
                });
            });

            if (results.length > 0) {
                results.push({
                    source: 'Katana', type: 'katana_summary', confidence: 0.95,
                    data: {
                        totalUrls:        seen.size,
                        loginPages:       logins.length,
                        apiEndpoints:     apis.length,
                        sensitiveFiles:   sensitive.length,
                        forms:            forms.length,
                        loginPageUrls:    logins.slice(0, 10),
                        apiEndpointUrls:  apis.slice(0, 20),
                        sensitiveFileUrls: sensitive.slice(0, 10),
                        formUrls:         forms.slice(0, 10),
                        severity: sensitive.length > 0 ? 'HIGH' : logins.length > 0 ? 'MEDIUM' : 'INFO',
                    }
                });
            }
            resolve(results);
        });
        proc.on('error', () => { clearTimeout(kill); resolve(results); });
    });
}

async function katanaCrawlSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    if (!binaryExists('katana')) {
        return [{ source: 'Katana', type: 'tool_unavailable', confidence: 0,
            data: { tool: 'katana', severity: 'INFO',
                message: 'katana not installed — run: go install github.com/projectdiscovery/katana/cmd/katana@latest' } }];
    }
    return crawlWithKatana([`https://${query}`, `http://${query}`], { depth: 3, timeout: 60000 });
}

module.exports = { katanaCrawlSearch, crawlWithKatana };
