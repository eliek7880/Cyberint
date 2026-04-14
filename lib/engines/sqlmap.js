'use strict';

const { spawn, execFile } = require('child_process');
const fs   = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const SQLMAP_TIMEOUT_MS = 180_000;

// Fallback injection-point paths — only used when target is a bare domain with no path
const INJECTION_PATHS = [
    '/?id=1',
    '/?q=test',
    '/?search=test',
    '/?page=1',
];

/**
 * Check whether sqlmap is available on PATH.
 */
function checkSqlmapAvailable() {
    return new Promise(resolve => {
        execFile('which', ['sqlmap'], { timeout: 5000 }, (err, stdout) => {
            resolve(!err && stdout && stdout.trim().length > 0);
        });
    });
}

/**
 * Safely remove a directory tree — never throws.
 */
function cleanUpDir(dirPath) {
    try {
        if (fs.existsSync(dirPath)) {
            fs.rmSync(dirPath, { recursive: true, force: true });
        }
    } catch { /* ignore */ }
}

// SQLMap runner

/**
 * Spawn sqlmap in detection-only mode and return the full stdout string.
 *
 * @param {string} targetUrl   Full URL to test (may include an injection path)
 * @param {string} outputDir   Absolute path for sqlmap's output directory
 * @returns {Promise<string>}  Combined stdout+stderr text
 */
function spawnSqlmap(targetUrl, outputDir) {
    return new Promise(resolve => {
        const args = [
            '-u', targetUrl,
            '--batch',
            '--level=2',
            '--risk=1',
            '--forms',
            '--crawl=2',
            `--output-dir=${outputDir}`,
            '--timeout=60',
            '--retries=1',
            '--technique=BEUSTQ',
            '--random-agent',
            '--disable-coloring',
        ];

        let output = '';
        let done = false;

        const finish = () => {
            if (done) return;
            done = true;
            resolve(output);
        };

        let child;
        try {
            child = spawn('sqlmap', args, {
                stdio: ['ignore', 'pipe', 'pipe'],
            });
        } catch {
            resolve('');
            return;
        }

        child.stdout.on('data', chunk => { output += chunk.toString(); });
        child.stderr.on('data', chunk => { output += chunk.toString(); });

        const killTimer = setTimeout(() => {
            if (!done && child) {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            finish();
        }, SQLMAP_TIMEOUT_MS);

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

// Output parser

/**
 * Parse sqlmap stdout for injectable parameters, DB type, payloads, and forms.
 *
 * @param {string} output   Raw sqlmap stdout/stderr text
 * @returns {{
 *   injectableParams: string[],
 *   dbType: string|null,
 *   payloads: string[],
 *   formsTested: number,
 *   sqlmapVersion: string|null,
 * }}
 */
function parseSqlmapOutput(output) {
    const injectableParams = [];
    const payloads         = [];
    let dbType             = null;
    let formsTested        = 0;
    let sqlmapVersion      = null;

    if (!output) return { injectableParams, dbType, payloads, formsTested, sqlmapVersion };

    for (const line of output.split('\n')) {
        const trimmed = line.trim();

        // sqlmap version line: "sqlmap/1.7.8#stable"
        if (!sqlmapVersion) {
            const vm = trimmed.match(/sqlmap\/([\d.#a-z]+)/i);
            if (vm) sqlmapVersion = vm[1];
        }

        // Injectable parameter detected
        // "[INFO] Parameter 'id' is injectable"
        // "[INFO] GET parameter 'id' is vulnerable"
        const paramMatch = trimmed.match(/(?:parameter|GET parameter|POST parameter)\s+'([^']+)'\s+(?:is\s+injectable|is\s+vulnerable)/i);
        if (paramMatch && !injectableParams.includes(paramMatch[1])) {
            injectableParams.push(paramMatch[1]);
        }

        // Alternative injectable line: "Parameter: id (GET)"
        const paramAlt = trimmed.match(/^Parameter:\s+(\S+)\s*\(/i);
        if (paramAlt && !injectableParams.includes(paramAlt[1])) {
            injectableParams.push(paramAlt[1]);
        }

        // Database type: "back-end DBMS: MySQL >= 5.0.0"
        if (!dbType) {
            const dbMatch = trimmed.match(/back-end DBMS:\s*(.+)/i);
            if (dbMatch) dbType = dbMatch[1].trim();
        }

        // Payloads used: "Payload: id=1 AND 1=1-- -"
        const payloadMatch = trimmed.match(/^Payload:\s+(.+)/i);
        if (payloadMatch && !payloads.includes(payloadMatch[1].trim())) {
            payloads.push(payloadMatch[1].trim());
        }

        // Forms counted: "[INFO] searching for forms"  /  "found X form(s)"
        const formsMatch = trimmed.match(/found\s+(\d+)\s+form/i);
        if (formsMatch) {
            const n = parseInt(formsMatch[1], 10);
            if (n > formsTested) formsTested = n;
        }
    }

    return { injectableParams, dbType, payloads, formsTested, sqlmapVersion };
}

// Result builders

function buildInjectionResult(param, dbType, payloads, targetUrl) {
    return {
        source: 'SQLMap',
        type: 'sql_injection_found',
        confidence: 0.9,
        data: {
            title: `SQL Injection Found — Parameter: ${param}`,
            description: `Parameter "${param}" on ${targetUrl} is vulnerable to SQL injection. ` +
                         (dbType ? `Backend database identified as: ${dbType}.` : ''),
            parameter: param,
            targetUrl,
            dbType: dbType || null,
            payloads: payloads.slice(0, 5),
            severity: 'CRITICAL',
            remediation: 'Use parameterised queries / prepared statements. Never interpolate user input directly into SQL.',
        },
    };
}

function buildTestedResult(targetUrl, parsed, scanDurationMs) {
    return {
        source: 'SQLMap',
        type: 'sql_injection_tested',
        confidence: 1.0,
        data: {
            title: 'SQLMap Detection Scan Summary',
            targetUrl,
            injectable: parsed.injectableParams.length > 0,
            injectableParams: parsed.injectableParams,
            dbType: parsed.dbType || null,
            formsTested: parsed.formsTested,
            payloadCount: parsed.payloads.length,
            severity: parsed.injectableParams.length > 0 ? 'CRITICAL' : 'INFO',
            scanDurationMs,
            sqlmapVersion: parsed.sqlmapVersion || null,
        },
    };
}

function buildFormsResult(targetUrl, formsTested) {
    return {
        source: 'SQLMap',
        type: 'sqli_forms_tested',
        confidence: 0.7,
        data: {
            title: `SQLMap Forms Discovery`,
            targetUrl,
            formsTested,
            description: `${formsTested} HTML form(s) discovered and tested for SQL injection.`,
            severity: 'INFO',
        },
    };
}

async function runSqlmap(query, queryType, options = {}) {
    if (queryType !== 'domain') return [];

    const results   = [];
    const startTime = Date.now();

    try {
        const available = await checkSqlmapAvailable().catch(() => false);
        if (!available) {
            results.push({
                source: 'SQLMap',
                type: 'sql_injection_tested',
                confidence: 1.0,
                data: {
                    title: 'SQLMap not installed',
                    description: 'The sqlmap tool is not installed on this system. Install it via "pip3 install sqlmap" to enable automated SQL injection detection.',
                    severity: 'INFO',
                    injectable: false,
                    injectableParams: [],
                    formsTested: 0,
                },
            });
            return results;
        }

        // If query is a full URL with a path (e.g. from pipeline's discovered form pages),
        // use it directly. If it's a bare domain, append common injection paths.
        const isFullUrl = /^https?:\/\//i.test(query);
        const hasPath   = isFullUrl && new URL(query).pathname.length > 1;

        let baseUrl;
        let allUrls;

        if (isFullUrl && hasPath) {
            // Specific URL from correlation pipeline — test it directly
            baseUrl = query;
            allUrls = [query];
        } else if (isFullUrl) {
            // URL without path
            baseUrl = query;
            allUrls = [query, ...INJECTION_PATHS.map(p => `${query.replace(/\/$/, '')}${p}`)];
        } else {
            // Bare domain
            const domain = query.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim();
            if (!domain) return [];
            baseUrl = `http://${domain}`;
            allUrls = [baseUrl, ...INJECTION_PATHS.map(p => `${baseUrl}${p}`)];
        }

        let combinedOutput = '';

        for (const url of allUrls) {
            const outputDir = path.join('/tmp', `sqlmap_${uuidv4()}`);
            try {
                const out = await spawnSqlmap(url, outputDir);
                combinedOutput += '\n' + out;
            } finally {
                cleanUpDir(outputDir);
            }
        }

        const scanDurationMs = Date.now() - startTime;
        const parsed         = parseSqlmapOutput(combinedOutput);

        for (const param of parsed.injectableParams) {
            results.push(buildInjectionResult(param, parsed.dbType, parsed.payloads, baseUrl));
        }

        if (parsed.formsTested > 0) {
            results.push(buildFormsResult(baseUrl, parsed.formsTested));
        }

        results.push(buildTestedResult(baseUrl, parsed, scanDurationMs));

    } catch (err) {
        // Never throw — return whatever was accumulated
    }

    return results;
}

module.exports = { runSqlmap };
