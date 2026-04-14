const SENSITIVE_PATHS = [
    { path: '/.env',              name: '.env file',          severity: 'CRITICAL' },
    { path: '/.git/config',       name: 'Git config',         severity: 'CRITICAL' },
    { path: '/wp-config.php',     name: 'WordPress config',   severity: 'CRITICAL' },
    { path: '/backup.sql',        name: 'DB backup',          severity: 'CRITICAL' },
    { path: '/dump.sql',          name: 'DB dump',            severity: 'CRITICAL' },
    { path: '/database.sql',      name: 'Database SQL',       severity: 'CRITICAL' },
    { path: '/config.php',        name: 'PHP config',         severity: 'HIGH' },
    { path: '/phpinfo.php',       name: 'PHP info page',      severity: 'HIGH' },
    { path: '/web.config',        name: 'IIS web config',     severity: 'HIGH' },
    { path: '/server.js',         name: 'Node.js server',     severity: 'HIGH' },
    { path: '/.htaccess',         name: '.htaccess',          severity: 'MEDIUM' },
    { path: '/package.json',      name: 'package.json',       severity: 'MEDIUM' },
    { path: '/Dockerfile',        name: 'Dockerfile',         severity: 'MEDIUM' },
    { path: '/docker-compose.yml',name: 'Docker Compose',     severity: 'MEDIUM' },
    { path: '/crossdomain.xml',   name: 'Crossdomain policy', severity: 'MEDIUM' },
    { path: '/composer.json',     name: 'composer.json',      severity: 'LOW' },
    { path: '/.DS_Store',         name: '.DS_Store',          severity: 'LOW' },
    { path: '/robots.txt',        name: 'Robots.txt',         severity: 'INFO' },
    { path: '/sitemap.xml',       name: 'Sitemap',            severity: 'INFO' },
];

const ADMIN_PATHS = [
    '/admin', '/administrator', '/wp-admin', '/wp-login.php',
    '/login', '/phpmyadmin', '/pma', '/cpanel', '/manager/html',
    '/admin.php', '/dashboard', '/backend', '/console', '/panel',
    '/adminer', '/adminer.php',
];

const SECURITY_HEADERS = [
    { name: 'strict-transport-security',  label: 'HSTS',                  severity: 'HIGH',   desc: 'Missing HSTS — site may be vulnerable to SSL stripping / protocol downgrade attacks' },
    { name: 'content-security-policy',    label: 'Content-Security-Policy', severity: 'HIGH',  desc: 'Missing CSP — site may be vulnerable to XSS and data injection attacks' },
    { name: 'x-frame-options',            label: 'X-Frame-Options',        severity: 'MEDIUM', desc: 'Missing X-Frame-Options — site may be vulnerable to clickjacking' },
    { name: 'x-content-type-options',     label: 'X-Content-Type-Options', severity: 'MEDIUM', desc: 'Missing MIME type sniffing protection — can enable XSS via content-type confusion' },
    { name: 'referrer-policy',            label: 'Referrer-Policy',        severity: 'LOW',    desc: 'Missing Referrer-Policy — sensitive URL parameters may leak to third parties' },
    { name: 'permissions-policy',         label: 'Permissions-Policy',     severity: 'LOW',    desc: 'Missing Permissions-Policy — no control over browser feature access (camera, mic, geolocation)' },
];

async function fetchSafe(url, options = {}) {
    const { timeoutMs = 10000, ...fetchOpts } = options;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
        const r = await fetch(url, { ...fetchOpts, signal: ctrl.signal });
        clearTimeout(timer);
        return r;
    } catch (e) {
        clearTimeout(timer);
        throw e;
    }
}

async function aiVulnScan(domain) {
    const results = [];
    const base = domain.startsWith('http') ? domain.replace(/\/$/, '') : `https://${domain}`;
    const httpBase = base.replace(/^https?:\/\//, 'http://');

    let mainHeaders = null;
    try {
        const resp = await fetchSafe(base, { method: 'GET', timeoutMs: 12000, redirect: 'follow' });
        mainHeaders = resp.headers;

        // HTTPS redirect check
        try {
            const httpResp = await fetchSafe(httpBase, { method: 'GET', timeoutMs: 8000, redirect: 'manual' });
            if (httpResp.status === 200) {
                results.push(makeResult('no_https_redirect', 'HIGH', {
                    title: 'No HTTPS Redirect',
                    description: 'HTTP traffic is not redirected to HTTPS, allowing unencrypted connections.',
                    category: 'transport_security',
                    remediation: 'Configure a 301 redirect from HTTP to HTTPS at the server or load-balancer level.',
                }));
            }
        } catch (_) { /* HTTPS-only is fine */ }

        // Security headers
        for (const hdr of SECURITY_HEADERS) {
            if (!mainHeaders.get(hdr.name)) {
                results.push(makeResult('missing_security_header', hdr.severity, {
                    title: `Missing ${hdr.label}`,
                    description: hdr.desc,
                    category: 'security_headers',
                    header: hdr.name,
                    remediation: `Add the ${hdr.label} header to all HTTP responses.`,
                }));
            }
        }

        // Server / X-Powered-By disclosure
        const server = mainHeaders.get('server') || '';
        if (server && /\d/.test(server)) {
            results.push(makeResult('information_disclosure', 'LOW', {
                title: 'Server Version Disclosure',
                description: `Server header reveals software version: "${server}"`,
                category: 'information_disclosure',
                evidence: server,
                remediation: 'Strip or genericise the Server header in your web server configuration.',
            }));
        }
        const xPoweredBy = mainHeaders.get('x-powered-by') || '';
        if (xPoweredBy) {
            results.push(makeResult('information_disclosure', 'LOW', {
                title: 'Technology Disclosure via X-Powered-By',
                description: `X-Powered-By header reveals tech stack: "${xPoweredBy}"`,
                category: 'information_disclosure',
                evidence: xPoweredBy,
                remediation: 'Remove the X-Powered-By header to prevent technology fingerprinting.',
            }));
        }

        // Cookie security flags
        const setCookie = mainHeaders.get('set-cookie') || '';
        if (setCookie) {
            const missing = [];
            if (!/;\s*secure/i.test(setCookie))   missing.push('Secure');
            if (!/;\s*httponly/i.test(setCookie))  missing.push('HttpOnly');
            if (!/;\s*samesite/i.test(setCookie))  missing.push('SameSite');
            if (missing.length) {
                results.push(makeResult('security_misconfiguration', 'MEDIUM', {
                    title: 'Insecure Cookie Configuration',
                    description: `Session cookie is missing security flags: ${missing.join(', ')}`,
                    category: 'cookie_security',
                    evidence: setCookie.substring(0, 200),
                    remediation: `Set ${missing.join(', ')} flags on all session cookies.`,
                }));
            }
        }

        // CORS wildcard check
        try {
            const corsResp = await fetchSafe(base, {
                method: 'GET',
                headers: { 'Origin': 'https://evil-attacker.example' },
                timeoutMs: 8000,
            });
            const acao = corsResp.headers.get('access-control-allow-origin') || '';
            if (acao === '*' || acao.includes('evil-attacker.example')) {
                results.push(makeResult('security_misconfiguration', 'HIGH', {
                    title: 'Overly Permissive CORS Policy',
                    description: `CORS policy allows any origin (ACAO: ${acao}) — attackers can make cross-origin requests on behalf of users.`,
                    category: 'cors',
                    evidence: `Access-Control-Allow-Origin: ${acao}`,
                    remediation: 'Restrict CORS to a whitelist of trusted origins. Never use wildcard * for authenticated endpoints.',
                }));
            }
        } catch (_) { /* skip */ }

    } catch (e) {
        results.push(makeResult('scan_error', 'INFO', {
            title: 'Target Unreachable',
            description: `Cannot connect to target: ${e.message}`,
            category: 'scan_error',
        }, 0));
        return results;
    }

    const fileChecks = await Promise.allSettled(
        SENSITIVE_PATHS.map(async (p) => {
            try {
                const url = `${base}${p.path}`;
                const resp = await fetchSafe(url, { method: 'GET', timeoutMs: 8000 });
                if (resp.status !== 200) return null;
                const text = await resp.text().catch(() => '');
                if (!validateSensitiveFile(p.path, text)) return null;
                return makeResult('exposed_sensitive_file', p.severity, {
                    title: `Exposed File: ${p.name}`,
                    description: `"${p.path}" is publicly accessible — may contain credentials or configuration secrets.`,
                    category: 'sensitive_exposure',
                    url,
                    remediation: `Block access to ${p.path} via web server rules (e.g., Nginx deny, Apache .htaccess) or remove the file.`,
                    link: url,
                });
            } catch (_) { return null; }
        })
    );
    fileChecks.forEach(r => { if (r.status === 'fulfilled' && r.value) results.push(r.value); });

    const adminChecks = await Promise.allSettled(
        ADMIN_PATHS.map(async (p) => {
            try {
                const url = `${base}${p}`;
                const resp = await fetchSafe(url, { method: 'GET', timeoutMs: 6000 });
                if (resp.status !== 200 && resp.status !== 401 && resp.status !== 403) return null;
                return makeResult('admin_panel_found', resp.status === 200 ? 'HIGH' : 'MEDIUM', {
                    title: `Admin Panel Exposed: ${p}`,
                    description: `Administrative interface found at ${p} (HTTP ${resp.status}) — potential brute-force or credential stuffing target.`,
                    category: 'access_control',
                    url,
                    statusCode: resp.status,
                    remediation: 'Restrict admin panel access to trusted IP ranges via firewall rules or put behind VPN.',
                    link: url,
                });
            } catch (_) { return null; }
        })
    );
    adminChecks.forEach(r => { if (r.status === 'fulfilled' && r.value) results.push(r.value); });

    try {
        const optResp = await fetchSafe(base, { method: 'OPTIONS', timeoutMs: 6000 });
        const allow = optResp.headers.get('allow') || optResp.headers.get('Allow') || '';
        if (allow && /TRACE|DELETE|PUT|PATCH/i.test(allow)) {
            results.push(makeResult('security_misconfiguration', /TRACE/i.test(allow) ? 'HIGH' : 'MEDIUM', {
                title: 'Dangerous HTTP Methods Enabled',
                description: `Server responds to dangerous HTTP methods: ${allow}. TRACE enables cross-site tracing (XST) attacks.`,
                category: 'http_methods',
                evidence: `Allow: ${allow}`,
                remediation: 'Disable TRACE and other unused HTTP methods at the web server level.',
            }));
        }
    } catch (_) { /* skip */ }

    return results;
}

function makeResult(type, severity, data, confidence = 0.88) {
    return {
        source: 'WebSecurityScanner',
        type,
        confidence,
        data: { severity, link: '', ...data },
    };
}

function validateSensitiveFile(filePath, content) {
    if (!content || content.length < 15) return false;
    if (filePath === '/.env')          return /[A-Z_]+=/.test(content) || /PASSWORD|SECRET|KEY|TOKEN/i.test(content);
    if (filePath === '/.git/config')   return /\[core\]|\[remote\]/.test(content);
    if (filePath === '/wp-config.php') return /DB_NAME|DB_PASSWORD|table_prefix/.test(content);
    if (filePath === '/phpinfo.php')   return /PHP Version|phpinfo\(/.test(content);
    if (filePath.endsWith('.sql'))     return /INSERT INTO|CREATE TABLE/i.test(content);
    if (filePath.endsWith('.json'))    { try { JSON.parse(content); return content.length > 30; } catch { return false; } }
    if (filePath.endsWith('.yml') || filePath.endsWith('.yaml')) return /version:|services:|image:/i.test(content);
    return true;
}

module.exports = { aiVulnScan };
