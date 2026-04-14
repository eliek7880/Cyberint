'use strict';

const { execFile, spawn } = require('child_process');
const fs   = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const NIKTO_TIMEOUT_MS  = 150_000;   // hard outer limit
const NIKTO_MAXTIME_ARG = '120s';    // passed to nikto itself

// Keywords that indicate a higher-severity finding
const CRITICAL_PATTERNS = /rce|remote\s*code|sql\s*inject|command\s*inject|code\s*exec|exec\s*arb|arbitrary\s*file|upload.*exec/i;
const HIGH_PATTERNS     = /auth.*bypass|default\s*password|default\s*credential|admin\s*interface|admin\s*panel|directory\s*index|traversal|htpasswd|\.htaccess|passwd|shadow\b/i;
const MEDIUM_PATTERNS   = /config\s*file|backup\s*file|debug|phpinfo|server-status|server-info|cors|clickjack|csp|x-frame|x-content/i;

/**
 * Check whether nikto is available on PATH.
 */
function checkNiktoAvailable() {
    return new Promise(resolve => {
        execFile('which', ['nikto'], { timeout: 5000 }, (err, stdout) => {
            resolve(!err && stdout && stdout.trim().length > 0);
        });
    });
}

/**
 * Classify a finding description into a severity tier.
 */
function classifySeverity(description) {
    if (CRITICAL_PATTERNS.test(description)) return 'CRITICAL';
    if (HIGH_PATTERNS.test(description))     return 'HIGH';
    if (MEDIUM_PATTERNS.test(description))   return 'MEDIUM';
    return 'LOW';
}

/**
 * Build an OSVDB hyperlink from an OSVDB reference string, e.g. "OSVDB-561".
 */
function osvdbLink(osvdb) {
    if (!osvdb) return null;
    const m = osvdb.match(/(\d+)/);
    return m ? `https://osvdb.org/${m[1]}` : null;
}

/**
 * Safely delete a temp file/directory — never throws.
 */
function cleanUp(filePath) {
    try { fs.unlinkSync(filePath); } catch { /* ignore */ }
}

// XML parser (cheerio-free, pure regex — avoids dependency on cheerio internals)

/**
 * Strip CDATA wrappers from a string: <![CDATA[text]]> → text
 */
function stripCdata(str) {
    return (str || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').trim();
}

/**
 * Extract the text content of the first matching XML/HTML tag, CDATA-stripped.
 * Returns '' if not found.
 */
function xmlText(xml, tag) {
    const re = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'i');
    const m = xml.match(re);
    return m ? stripCdata(m[1]) : '';
}

/**
 * Extract a named attribute value from an attribute string like: id="123" method="GET"
 */
function xmlAttr(attrStr, name) {
    const m = attrStr.match(new RegExp(`\\b${name}="([^"]*)"`, 'i'));
    return m ? m[1] : '';
}

/**
 * Parse nikto XML output into an array of finding objects.
 * @param {string} xml   Raw XML string from nikto -Format xml
 * @returns {{ serverBanner: string, findings: Array }}
 */
function parseNiktoXml(xml) {
    const findings = [];

    // Server banner
    const serverBanner = xmlText(xml, 'serverip') || '';

    // Extract niktoscan block for server info
    const serverHeaderMatch = xml.match(/server="([^"]+)"/i);
    const serverHeader = serverHeaderMatch ? serverHeaderMatch[1] : '';

    // Each <item> represents one finding.
    // Nikto 2.6+ format: <item id="999106" method="GET"><description><![CDATA[...]]></description>...</item>
    const itemRe = /<item\b([^>]*)>([\s\S]*?)<\/item>/gi;
    let im;
    while ((im = itemRe.exec(xml)) !== null) {
        const attrStr = im[1];   // attributes on the <item> tag
        const block   = im[2];   // inner XML content

        // method is an attribute on <item> in nikto 2.6+ (not a child element)
        const method = xmlAttr(attrStr, 'method') || 'GET';

        const desc = xmlText(block, 'description') || xmlText(block, 'desc') || '';
        const uri  = xmlText(block, 'uri')          || xmlText(block, 'url')  || '';
        const refs = xmlText(block, 'references')   || '';

        if (!desc && !uri) continue;

        const severity = classifySeverity(desc || uri);

        findings.push({
            description: desc,
            path: uri,
            method: method.toUpperCase(),
            references: refs || null,
            severity,
        });
    }

    return { serverBanner: serverHeader || serverBanner, findings };
}

// Nikto runner

/**
 * Spawn a nikto process against a target URL, write XML to a temp file, and
 * resolve with the raw XML string.
 *
 * @param {string} targetUrl   Full URL including scheme, e.g. "http://example.com"
 * @param {string} tmpFile     Absolute path to the temp output XML file
 * @returns {Promise<string>}  Resolves with raw XML (may be empty)
 */
function spawnNikto(targetUrl, tmpFile) {
    return new Promise(resolve => {
        const args = [
            '-h', targetUrl,
            '-Format', 'xml',
            '-output', tmpFile,
            '-maxtime', NIKTO_MAXTIME_ARG,
            '-nointeractive',
        ];

        let done = false;
        const finish = () => {
            if (done) return;
            done = true;
            try {
                if (fs.existsSync(tmpFile)) {
                    resolve(fs.readFileSync(tmpFile, 'utf8'));
                } else {
                    resolve('');
                }
            } catch {
                resolve('');
            }
        };

        let child;
        try {
            child = spawn('nikto', args, {
                stdio: ['ignore', 'pipe', 'pipe'],
            });
        } catch {
            resolve('');
            return;
        }

        const killTimer = setTimeout(() => {
            if (!done && child) {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            finish();
        }, NIKTO_TIMEOUT_MS);

        child.on('close', () => {
            clearTimeout(killTimer);
            finish();
        });

        child.on('error', () => {
            clearTimeout(killTimer);
            finish();
        });
    });
}

// Result builders

function buildFindingResult(finding, targetUrl) {
    return {
        source: 'Nikto',
        type: 'nikto_finding',
        confidence: 0.85,
        data: {
            title: finding.description.substring(0, 120) || `Finding at ${finding.path}`,
            description: finding.description,
            path: finding.path,
            method: finding.method,
            severity: finding.severity,
            references: finding.references || null,
            link: finding.references || null,
            url: finding.path ? `${targetUrl}${finding.path}` : targetUrl,
        },
    };
}

function buildSummaryResult(targetUrl, findings, scanDuration, serverBanner) {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

    let overallSeverity = 'INFO';
    if (counts.CRITICAL > 0) overallSeverity = 'CRITICAL';
    else if (counts.HIGH > 0) overallSeverity = 'HIGH';
    else if (counts.MEDIUM > 0) overallSeverity = 'MEDIUM';
    else if (counts.LOW > 0) overallSeverity = 'LOW';

    return {
        source: 'Nikto',
        type: 'nikto_summary',
        confidence: 1.0,
        data: {
            title: 'Nikto Web Scan Summary',
            targetUrl,
            totalFindings: findings.length,
            critical: counts.CRITICAL,
            high: counts.HIGH,
            medium: counts.MEDIUM,
            low: counts.LOW,
            severity: overallSeverity,
            scanDuration,
            serverBanner: serverBanner || null,
        },
    };
}

async function runNikto(query, queryType, options = {}) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];

    const results = [];
    const startTime = Date.now();

    try {
        const niktoAvailable = await checkNiktoAvailable().catch(() => false);
        if (!niktoAvailable) {
            results.push({
                source: 'Nikto',
                type: 'web_vulnerability',
                confidence: 1.0,
                data: {
                    title: 'Nikto not installed',
                    description: 'The nikto web server scanner is not installed on this system. Install it via your package manager (e.g. "apt install nikto" or "brew install nikto") to enable web vulnerability scanning.',
                    severity: 'INFO',
                },
            });
            return results;
        }

        const target = query
            .replace(/^https?:\/\//i, '')
            .replace(/\/.*$/, '')
            .trim();

        if (!target) return [];

        const httpUrl  = `http://${target}`;
        const httpsUrl = `https://${target}`;

        const tmpFileHttp = path.join('/tmp', `nikto_${uuidv4()}.xml`);
        let xmlHttp = '';
        try {
            xmlHttp = await spawnNikto(httpUrl, tmpFileHttp);
        } finally {
            cleanUp(tmpFileHttp);
        }

        let { serverBanner, findings } = parseNiktoXml(xmlHttp);

        if (findings.length === 0) {
            const tmpFileHttps = path.join('/tmp', `nikto_${uuidv4()}.xml`);
            let xmlHttps = '';
            try {
                xmlHttps = await spawnNikto(httpsUrl, tmpFileHttps);
            } finally {
                cleanUp(tmpFileHttps);
            }
            const parsedHttps = parseNiktoXml(xmlHttps);
            findings     = parsedHttps.findings;
            serverBanner = parsedHttps.serverBanner || serverBanner;
        }

        const scanDuration = `${((Date.now() - startTime) / 1000).toFixed(1)}s`;
        const primaryUrl   = httpUrl;

        for (const finding of findings) {
            results.push(buildFindingResult(finding, primaryUrl));
        }

        results.push(buildSummaryResult(primaryUrl, findings, scanDuration, serverBanner));

    } catch (err) {
        // Never throw — return whatever was accumulated
    }

    return results;
}

module.exports = { runNikto };
