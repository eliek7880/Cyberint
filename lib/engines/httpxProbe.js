const { spawn, execSync } = require('child_process');

function binaryExists(name) {
    try { execSync(`which ${name}`, { stdio: 'pipe' }); return true; } catch { return false; }
}

const LOGIN_RE    = /login|signin|sign-in|auth|authenticate|portal|admin|wp-login|wp-admin|cpanel/i;
const API_RE      = /\/api\/|\/v[0-9]+\/|graphql|swagger|openapi|rest\//i;
const SENSITIVE_RE = /backup|\.env|\.git|config|setup|install|\.bak|phpmyadmin|adminer/i;

async function probeHosts(hosts, timeoutMs = 90000) {
    if (!binaryExists('httpx')) return [];
    if (!hosts || hosts.length === 0) return [];

    return new Promise((resolve) => {
        const results = [];
        let stdout = '';

        const proc = spawn('httpx', [
            '-title', '-tech-detect', '-status-code', '-content-length',
            '-location', '-json', '-silent',
            '-timeout', '5', '-retries', '1', '-threads', '50', '-rl', '150',
        ], { env: { ...process.env, HOME: process.env.HOME || '/root' } });

        // Feed hosts via stdin — avoids file permission and TTY issues in Node.js spawn
        proc.stdin.write(hosts.join('\n') + '\n');
        proc.stdin.end();

        proc.stdout.on('data', d => { stdout += d.toString(); });

        const kill = setTimeout(() => proc.kill('SIGKILL'), timeoutMs);

        proc.on('close', () => {
            clearTimeout(kill);

            stdout.split('\n').filter(l => l.trim()).forEach(line => {
                try {
                    const d = JSON.parse(line);
                    if (!d.url) return;
                    const isLogin    = LOGIN_RE.test(d.url) || LOGIN_RE.test(d.title || '');
                    const isApi      = API_RE.test(d.url);
                    const isSens     = SENSITIVE_RE.test(d.url);
                    results.push({
                        source: 'HTTPX', type: 'httpx_probe', confidence: 0.95,
                        data: {
                            url: d.url,
                            host: d.host || d.input,
                            statusCode: d['status-code'] || d.status_code,
                            title: d.title || '',
                            contentLength: d['content-length'] || d.content_length,
                            technologies: d.tech || d.technologies || [],
                            ip: d.a ? (Array.isArray(d.a) ? d.a[0] : d.a) : null,
                            location: d.location || null,
                            isAlive: true,
                            isLogin, isApi, isSensitive: isSens,
                            severity: isSens ? 'HIGH' : isLogin ? 'MEDIUM' : 'INFO',
                            link: d.url,
                        }
                    });
                } catch {}
            });

            if (results.length > 0) {
                const loginCount = results.filter(r => r.data.isLogin).length;
                const apiCount   = results.filter(r => r.data.isApi).length;
                const sensCount  = results.filter(r => r.data.isSensitive).length;
                results.push({
                    source: 'HTTPX', type: 'httpx_summary', confidence: 0.95,
                    data: {
                        totalProbed: hosts.length, totalAlive: results.length,
                        loginPanels: loginCount, apiEndpoints: apiCount, sensitiveHosts: sensCount,
                        severity: sensCount > 0 ? 'HIGH' : loginCount > 0 ? 'MEDIUM' : 'INFO',
                    }
                });
            }
            resolve(results);
        });
        proc.on('error', () => { clearTimeout(kill); resolve(results); });
    });
}

async function httpxProbeSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];
    if (!binaryExists('httpx')) {
        return [{ source: 'HTTPX', type: 'tool_unavailable', confidence: 0,
            data: { tool: 'httpx', severity: 'INFO',
                message: 'httpx not installed — run: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest' } }];
    }
    const targets = queryType === 'domain' ? [query, `www.${query}`] : [query];
    return probeHosts(targets, 30000);
}

module.exports = { httpxProbeSearch, probeHosts };
