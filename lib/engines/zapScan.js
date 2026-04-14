'use strict';

const { execFile } = require('child_process');
const axios = require('axios');

const ZAP_HOST        = 'http://localhost';
const ZAP_PORT        = 8080;
const ZAP_API_BASE    = `${ZAP_HOST}:${ZAP_PORT}/JSON`;
const ZAP_SPIDER_POLL_MS   = 3_000;
const ZAP_SPIDER_MAX_MS    = 60_000;
const ZAP_PASSIVE_POLL_MS  = 2_000;
const ZAP_PASSIVE_MAX_MS   = 30_000;
const HTTP_TIMEOUT_MS = 8_000;

// Risk level → internal severity mapping
const ZAP_RISK_MAP = {
    High:          'HIGH',
    Medium:        'MEDIUM',
    Low:           'LOW',
    Informational: 'INFO',
};

const sleep = ms => new Promise(r => setTimeout(r, ms));

/**
 * Check whether a given CLI binary exists on PATH.
 */
function cliExists(binary) {
    return new Promise(resolve => {
        execFile('which', [binary], { timeout: 5000 }, (err, stdout) => {
            resolve(!err && stdout && stdout.trim().length > 0);
        });
    });
}

/**
 * Make a GET request to the ZAP REST API.
 * Returns parsed JSON or null on error.
 */
async function zapGet(endpoint, params = {}) {
    try {
        const resp = await axios.get(`${ZAP_API_BASE}${endpoint}`, {
            params,
            timeout: HTTP_TIMEOUT_MS,
            validateStatus: () => true,
        });
        if (resp.status === 200 && resp.data) return resp.data;
        return null;
    } catch {
        return null;
    }
}

/**
 * Check whether ZAP's API is reachable on localhost:8080.
 */
async function isZapApiRunning() {
    const resp = await zapGet('/core/view/version/');
    return resp !== null;
}

/**
 * Poll a ZAP scan's progress until 100 % complete or timeout.
 *
 * @param {function} progressFn   Async function that returns a numeric percent string
 * @param {number}   pollMs       Polling interval in milliseconds
 * @param {number}   maxMs        Hard timeout in milliseconds
 */
async function pollUntilComplete(progressFn, pollMs, maxMs) {
    const deadline = Date.now() + maxMs;
    while (Date.now() < deadline) {
        try {
            const pct = await progressFn();
            if (parseInt(pct, 10) >= 100) return true;
        } catch { /* ignore */ }
        await sleep(pollMs);
    }
    return false;
}

// ZAP API — spider + passive scan

/**
 * Run a ZAP spider scan on the target and wait for completion.
 *
 * @param {string} targetUrl
 * @returns {Promise<string|null>}  Spider scan ID or null on error
 */
async function zapSpider(targetUrl) {
    const resp = await zapGet('/spider/action/scan/', { url: targetUrl });
    if (!resp || !resp.scan) return null;
    const scanId = resp.scan;

    await pollUntilComplete(
        async () => {
            const r = await zapGet('/spider/view/status/', { scanId });
            return r ? r.status : '0';
        },
        ZAP_SPIDER_POLL_MS,
        ZAP_SPIDER_MAX_MS,
    );
    return scanId;
}

/**
 * Wait for ZAP's passive scanner to finish processing queued records.
 */
async function waitForPassiveScan() {
    await pollUntilComplete(
        async () => {
            const r = await zapGet('/pscan/view/recordsToScan/');
            if (!r) return '0';
            const remaining = parseInt(r.recordsToScan || '1', 10);
            return remaining === 0 ? '100' : '0';
        },
        ZAP_PASSIVE_POLL_MS,
        ZAP_PASSIVE_MAX_MS,
    );
}

/**
 * Retrieve alerts from ZAP API for a given base URL.
 *
 * @param {string} baseUrl
 * @returns {Promise<Array>}   Array of ZAP alert objects
 */
async function zapGetAlerts(baseUrl) {
    const resp = await zapGet('/alert/view/alerts/', { baseurl: baseUrl });
    if (!resp || !Array.isArray(resp.alerts)) return [];
    return resp.alerts;
}

// ZAP API result builders

function buildZapAlertResult(alert) {
    const severity = ZAP_RISK_MAP[alert.risk] || 'INFO';
    return {
        source: 'ZapScan',
        type: 'zap_alert',
        confidence: alert.confidence === 'High' ? 0.9 : alert.confidence === 'Medium' ? 0.7 : 0.5,
        data: {
            title: alert.name || alert.alert || 'ZAP Alert',
            description: alert.description || '',
            solution: alert.solution || '',
            reference: alert.reference || '',
            url: alert.url || '',
            method: alert.method || 'GET',
            param: alert.param || null,
            evidence: alert.evidence || null,
            cweId: alert.cweid ? `CWE-${alert.cweid}` : null,
            wascId: alert.wascid ? `WASC-${alert.wascid}` : null,
            pluginId: alert.pluginId || null,
            riskLevel: alert.risk || 'Informational',
            confidenceLevel: alert.confidence || 'Low',
            severity,
        },
    };
}

function buildZapSummaryResult(targetUrl, alerts, scanMethod, scanDurationMs) {
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const a of alerts) {
        const sev = ZAP_RISK_MAP[a.risk] || 'INFO';
        counts[sev] = (counts[sev] || 0) + 1;
    }

    let overallSeverity = 'INFO';
    if (counts.HIGH > 0) overallSeverity = 'HIGH';
    else if (counts.MEDIUM > 0) overallSeverity = 'MEDIUM';
    else if (counts.LOW > 0) overallSeverity = 'LOW';

    return {
        source: 'ZapScan',
        type: 'zap_summary',
        confidence: 1.0,
        data: {
            title: 'OWASP ZAP Scan Summary',
            targetUrl,
            totalAlerts: alerts.length,
            high: counts.HIGH,
            medium: counts.MEDIUM,
            low: counts.LOW,
            informational: counts.INFO,
            severity: overallSeverity,
            scanMethod,
            scanDurationMs,
        },
    };
}

// Fallback: passive HTTP security checks

/** Paths to probe for exposed admin panels / debug info */
const ADMIN_PATHS = [
    '/admin', '/administrator', '/wp-admin', '/phpmyadmin',
    '/manager/html', '/console', '/dashboard', '/debug',
    '/actuator', '/actuator/env', '/actuator/health',
];

/** Security-relevant HTTP response headers */
const SECURITY_HEADERS = {
    'strict-transport-security': {
        title: 'Missing HTTP Strict Transport Security (HSTS)',
        description: 'The Strict-Transport-Security header is not set, which means HTTPS is not enforced by policy.',
        severity: 'MEDIUM',
    },
    'x-frame-options': {
        title: 'Missing X-Frame-Options (Clickjacking)',
        description: 'The X-Frame-Options header is absent, leaving the page potentially vulnerable to clickjacking attacks.',
        severity: 'MEDIUM',
    },
    'x-content-type-options': {
        title: 'Missing X-Content-Type-Options',
        description: 'The X-Content-Type-Options: nosniff header is not present, allowing MIME-type sniffing.',
        severity: 'LOW',
    },
    'content-security-policy': {
        title: 'Missing Content Security Policy (CSP)',
        description: 'No Content-Security-Policy header detected. CSP reduces the risk of XSS and data injection attacks.',
        severity: 'MEDIUM',
    },
    'x-xss-protection': {
        title: 'Missing X-XSS-Protection',
        description: 'The X-XSS-Protection header is absent (applies to older browsers).',
        severity: 'LOW',
    },
    'referrer-policy': {
        title: 'Missing Referrer-Policy',
        description: 'No Referrer-Policy header found. This may leak sensitive URL fragments to third parties.',
        severity: 'LOW',
    },
    'permissions-policy': {
        title: 'Missing Permissions-Policy',
        description: 'No Permissions-Policy (formerly Feature-Policy) header detected.',
        severity: 'LOW',
    },
};

/**
 * Perform a lightweight GET and return status + lowercased headers.
 */
async function httpGet(url, timeout = HTTP_TIMEOUT_MS) {
    try {
        const resp = await axios.get(url, {
            timeout,
            maxRedirects: 5,
            validateStatus: () => true,
            headers: {
                'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
                'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
            },
        });

        // Normalise header keys to lowercase
        const headers = {};
        for (const [k, v] of Object.entries(resp.headers || {})) {
            headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
        }

        return {
            status: resp.status,
            headers,
            body: typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data),
        };
    } catch {
        return null;
    }
}

/**
 * Run passive security checks using plain HTTP requests — no ZAP required.
 *
 * @param {string} baseUrl   e.g. "https://example.com"
 * @returns {Promise<Array>} Array of web_security_issue result objects
 */
async function passiveChecks(baseUrl) {
    const results = [];

    const root = await httpGet(`${baseUrl}/`);
    if (!root) return results;

    const headers = root.headers;
    const body    = root.body || '';

    for (const [headerName, meta] of Object.entries(SECURITY_HEADERS)) {
        if (!headers[headerName]) {
            results.push({
                source: 'ZapScan',
                type: 'web_security_issue',
                confidence: 0.9,
                data: {
                    title: meta.title,
                    description: meta.description,
                    url: baseUrl,
                    method: 'GET',
                    missingHeader: headerName,
                    severity: meta.severity,
                    category: 'Security Headers',
                },
            });
        }
    }

    const cors = headers['access-control-allow-origin'];
    if (cors === '*') {
        results.push({
            source: 'ZapScan',
            type: 'web_security_issue',
            confidence: 0.9,
            data: {
                title: 'Overly Permissive CORS Policy',
                description: 'The server responds with Access-Control-Allow-Origin: * which allows any origin to read cross-origin responses.',
                url: baseUrl,
                method: 'GET',
                headerValue: cors,
                severity: 'MEDIUM',
                category: 'CORS',
            },
        });
    }

    const server = headers['server'];
    if (server && /\d/.test(server)) {
        results.push({
            source: 'ZapScan',
            type: 'web_security_issue',
            confidence: 0.8,
            data: {
                title: 'Server Version Disclosure',
                description: `The Server response header discloses version information: "${server}". This can assist attackers in identifying known vulnerabilities.`,
                url: baseUrl,
                method: 'GET',
                headerValue: server,
                severity: 'LOW',
                category: 'Information Disclosure',
            },
        });
    }

    const poweredBy = headers['x-powered-by'];
    if (poweredBy) {
        results.push({
            source: 'ZapScan',
            type: 'web_security_issue',
            confidence: 0.8,
            data: {
                title: 'Technology Disclosure via X-Powered-By',
                description: `The X-Powered-By header reveals technology details: "${poweredBy}".`,
                url: baseUrl,
                method: 'GET',
                headerValue: poweredBy,
                severity: 'LOW',
                category: 'Information Disclosure',
            },
        });
    }

    const adminProbes = await Promise.allSettled(
        ADMIN_PATHS.map(p => httpGet(`${baseUrl}${p}`, 5000).then(r => ({ path: p, resp: r })))
    );

    for (const probe of adminProbes) {
        if (probe.status !== 'fulfilled' || !probe.value.resp) continue;
        const { path: adminPath, resp } = probe.value;
        if ([200, 301, 302, 401, 403].includes(resp.status)) {
            const exposedAuth = resp.status === 401 || resp.status === 403;
            results.push({
                source: 'ZapScan',
                type: 'web_security_issue',
                confidence: exposedAuth ? 0.7 : 0.85,
                data: {
                    title: exposedAuth
                        ? `Admin Path Exists (Auth Required): ${adminPath}`
                        : `Potentially Exposed Admin Panel: ${adminPath}`,
                    description: exposedAuth
                        ? `The path ${adminPath} returned HTTP ${resp.status}, indicating an admin interface exists but is access-controlled.`
                        : `The path ${adminPath} returned HTTP ${resp.status}, suggesting an admin panel may be publicly accessible.`,
                    url: `${baseUrl}${adminPath}`,
                    method: 'GET',
                    httpStatus: resp.status,
                    severity: resp.status === 200 ? 'HIGH' : 'MEDIUM',
                    category: 'Admin Panel Exposure',
                },
            });
        }
    }

    const secTxt = await httpGet(`${baseUrl}/.well-known/security.txt`, 5000);
    if (secTxt && secTxt.status === 200 && secTxt.body && secTxt.body.length > 10) {
        results.push({
            source: 'ZapScan',
            type: 'web_security_issue',
            confidence: 1.0,
            data: {
                title: 'security.txt Found',
                description: 'A security.txt file is present, providing responsible disclosure contact information.',
                url: `${baseUrl}/.well-known/security.txt`,
                method: 'GET',
                httpStatus: secTxt.status,
                severity: 'INFO',
                category: 'Security Policy',
            },
        });
    }

    if (body && /exception|stack trace|debug|traceback|fatal error|php\s+error/i.test(body)) {
        results.push({
            source: 'ZapScan',
            type: 'web_security_issue',
            confidence: 0.7,
            data: {
                title: 'Possible Debug / Error Information Disclosure',
                description: 'The root page body appears to contain debug information or error traces, which may reveal sensitive application internals.',
                url: baseUrl,
                method: 'GET',
                severity: 'MEDIUM',
                category: 'Information Disclosure',
            },
        });
    }

    return results;
}

// Summary builder for fallback passive mode

function buildPassiveSummaryResult(targetUrl, issues, scanDurationMs) {
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const i of issues) counts[i.data.severity] = (counts[i.data.severity] || 0) + 1;

    let overallSeverity = 'INFO';
    if (counts.HIGH > 0) overallSeverity = 'HIGH';
    else if (counts.MEDIUM > 0) overallSeverity = 'MEDIUM';
    else if (counts.LOW > 0) overallSeverity = 'LOW';

    return {
        source: 'ZapScan',
        type: 'zap_summary',
        confidence: 1.0,
        data: {
            title: 'Web Security Passive Scan Summary',
            targetUrl,
            totalAlerts: issues.length,
            high: counts.HIGH,
            medium: counts.MEDIUM,
            low: counts.LOW,
            informational: counts.INFO,
            severity: overallSeverity,
            scanMethod: 'passive_fallback',
            scanDurationMs,
            note: 'ZAP was not available. Results are from lightweight passive HTTP checks only.',
        },
    };
}

async function runZapScan(query, queryType, options = {}) {
    if (queryType !== 'domain') return [];

    const results   = [];
    const startTime = Date.now();

    try {
        const target = query
            .replace(/^https?:\/\//i, '')
            .replace(/\/.*$/, '')
            .trim();

        if (!target) return [];

        const targetUrl = `https://${target}`;

        const zapRunning = await isZapApiRunning().catch(() => false);

        if (zapRunning) {
            await zapSpider(targetUrl).catch(() => null);
            await waitForPassiveScan().catch(() => null);

            const alerts = await zapGetAlerts(targetUrl);
            const scanDurationMs = Date.now() - startTime;

            for (const alert of alerts) {
                results.push(buildZapAlertResult(alert));
            }
            results.push(buildZapSummaryResult(targetUrl, alerts, 'zap_api', scanDurationMs));
            return results;
        }

        const zapCli     = await cliExists('zap-cli').catch(() => false);
        const zapSh      = await cliExists('zap.sh').catch(() => false);
        const zaproxy    = await cliExists('zaproxy').catch(() => false);
        const anyZapCli  = zapCli || zapSh || zaproxy;

        if (anyZapCli) {
            // ZAP CLI is installed but the daemon is not currently listening.
            // We still run the passive fallback and note the situation.
            results.push({
                source: 'ZapScan',
                type: 'web_security_issue',
                confidence: 1.0,
                data: {
                    title: 'ZAP CLI Detected but API Not Running',
                    description: 'OWASP ZAP is installed on this system but the ZAP daemon is not currently listening on localhost:8080. To use the full ZAP scan, start ZAP in daemon mode: zap.sh -daemon -port 8080. Falling back to passive HTTP checks.',
                    severity: 'INFO',
                    category: 'Scanner Configuration',
                },
            });
            // fall through to passive checks below
        }

        const issues = await passiveChecks(targetUrl);
        const scanDurationMs = Date.now() - startTime;

        for (const issue of issues) {
            results.push(issue);
        }

        results.push(buildPassiveSummaryResult(targetUrl, issues, scanDurationMs));

    } catch (err) {
        // Never throw — return whatever was accumulated
    }

    return results;
}

module.exports = { runZapScan };
