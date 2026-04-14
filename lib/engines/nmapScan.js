'use strict';

const { exec } = require('child_process');
const net = require('net');
const https = require('https');
const http = require('http');
const tls = require('tls');
const dns = require('dns').promises;

const OVERALL_TIMEOUT_MS = 90_000;
const TCP_CONNECT_TIMEOUT_MS = 2_000;
const BANNER_TIMEOUT_MS = 3_000;
const HTTP_TITLE_TIMEOUT_MS = 8_000;
const TCP_CONCURRENCY = 50;

/** Full port list passed to nmap */
const NMAP_PORT_LIST =
    '21,22,23,25,53,80,110,135,139,143,389,443,445,465,587,993,995,' +
    '1080,1433,1521,2181,2375,3306,3389,4443,4848,5000,5432,5900,5985,' +
    '6379,7001,7070,8080,8088,8443,8888,9000,9200,9300,9443,9900,10000,' +
    '27017,27018,28017';

/** Same ports as an array for the TCP fallback scanner */
const SCAN_PORTS = NMAP_PORT_LIST.split(',').map(Number);

/**
 * Risk metadata per port number.
 * severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
 */
const PORT_RISK = {
    21:    { service: 'ftp',           severity: 'HIGH',     risk: 'Unencrypted file transfer — credentials sent in cleartext' },
    22:    { service: 'ssh',           severity: 'MEDIUM',   risk: 'Encrypted remote access — verify key-based auth and hardening' },
    23:    { service: 'telnet',        severity: 'CRITICAL', risk: 'Unencrypted remote access — credentials transmitted in cleartext' },
    25:    { service: 'smtp',          severity: 'HIGH',     risk: 'Email server exposed — may allow relay or enumeration' },
    53:    { service: 'dns',           severity: 'MEDIUM',   risk: 'DNS service exposed — check for zone transfer and amplification' },
    80:    { service: 'http',          severity: 'LOW',      risk: 'Unencrypted web server — verify no sensitive data served over HTTP' },
    110:   { service: 'pop3',          severity: 'MEDIUM',   risk: 'Unencrypted email retrieval' },
    135:   { service: 'msrpc',         severity: 'HIGH',     risk: 'Microsoft RPC — common attack surface on Windows hosts' },
    139:   { service: 'netbios-ssn',   severity: 'HIGH',     risk: 'NetBIOS session service — legacy Windows file sharing' },
    143:   { service: 'imap',          severity: 'MEDIUM',   risk: 'Unencrypted email access' },
    389:   { service: 'ldap',          severity: 'HIGH',     risk: 'LDAP directory — may expose AD/user information' },
    443:   { service: 'https',         severity: 'LOW',      risk: 'Encrypted web server — verify TLS configuration' },
    445:   { service: 'smb',           severity: 'CRITICAL', risk: 'SMB file sharing — EternalBlue / ransomware attack surface' },
    465:   { service: 'smtps',         severity: 'MEDIUM',   risk: 'Encrypted SMTP submission' },
    587:   { service: 'submission',    severity: 'MEDIUM',   risk: 'SMTP submission port — verify auth required' },
    993:   { service: 'imaps',         severity: 'LOW',      risk: 'Encrypted IMAP' },
    995:   { service: 'pop3s',         severity: 'LOW',      risk: 'Encrypted POP3' },
    1080:  { service: 'socks',         severity: 'HIGH',     risk: 'SOCKS proxy — may be open proxy or indicator of compromise' },
    1433:  { service: 'mssql',         severity: 'HIGH',     risk: 'Microsoft SQL Server exposed to the internet' },
    1521:  { service: 'oracle',        severity: 'HIGH',     risk: 'Oracle DB exposed — potential for unauthenticated access' },
    2181:  { service: 'zookeeper',     severity: 'HIGH',     risk: 'Apache ZooKeeper — often requires no authentication' },
    2375:  { service: 'docker',        severity: 'CRITICAL', risk: 'Docker daemon API exposed without TLS — full container escape' },
    3306:  { service: 'mysql',         severity: 'HIGH',     risk: 'MySQL/MariaDB database exposed to the internet' },
    3389:  { service: 'rdp',           severity: 'CRITICAL', risk: 'Remote Desktop Protocol exposed — BlueKeep and brute-force target' },
    4443:  { service: 'https-alt',     severity: 'MEDIUM',   risk: 'Alternate HTTPS port' },
    4848:  { service: 'glassfish',     severity: 'HIGH',     risk: 'GlassFish admin console exposed' },
    5000:  { service: 'upnp',          severity: 'MEDIUM',   risk: 'UPnP or application API — verify authentication' },
    5432:  { service: 'postgresql',    severity: 'HIGH',     risk: 'PostgreSQL database exposed to the internet' },
    5900:  { service: 'vnc',           severity: 'CRITICAL', risk: 'VNC remote desktop exposed — often weakly authenticated' },
    5985:  { service: 'winrm',         severity: 'HIGH',     risk: 'Windows Remote Management — lateral movement risk' },
    6379:  { service: 'redis',         severity: 'HIGH',     risk: 'Redis cache exposed — unauthenticated by default in older versions' },
    7001:  { service: 'weblogic',      severity: 'CRITICAL', risk: 'Oracle WebLogic — multiple critical deserialization CVEs' },
    7070:  { service: 'realserver',    severity: 'MEDIUM',   risk: 'RealServer or application streaming port' },
    8080:  { service: 'http-proxy',    severity: 'MEDIUM',   risk: 'Alternate HTTP / proxy port — may expose admin panels' },
    8088:  { service: 'http-alt',      severity: 'MEDIUM',   risk: 'Alternate HTTP port — check for Hadoop/Spark admin UIs' },
    8443:  { service: 'https-alt',     severity: 'MEDIUM',   risk: 'Alternate HTTPS port — often admin or API endpoints' },
    8888:  { service: 'http-alt',      severity: 'MEDIUM',   risk: 'Jupyter Notebook / alternate HTTP — may lack authentication' },
    9000:  { service: 'fastcgi',       severity: 'HIGH',     risk: 'FastCGI / SonarQube / PHP-FPM — check for unauthenticated access' },
    9200:  { service: 'elasticsearch', severity: 'HIGH',     risk: 'Elasticsearch REST API — often unauthenticated, data exposure risk' },
    9300:  { service: 'elasticsearch', severity: 'HIGH',     risk: 'Elasticsearch transport — cluster communication, should not be public' },
    9443:  { service: 'https-alt',     severity: 'MEDIUM',   risk: 'Alternate HTTPS admin port' },
    9900:  { service: 'tipc',          severity: 'MEDIUM',   risk: 'Application or messaging port' },
    10000: { service: 'webmin',        severity: 'HIGH',     risk: 'Webmin admin panel — critical RCE CVEs historically' },
    27017: { service: 'mongodb',       severity: 'HIGH',     risk: 'MongoDB exposed — unauthenticated by default in older versions' },
    27018: { service: 'mongodb',       severity: 'HIGH',     risk: 'MongoDB secondary — unauthenticated access possible' },
    28017: { service: 'mongodb-http',  severity: 'HIGH',     risk: 'MongoDB HTTP interface — deprecated, exposes data over HTTP' },
};

/** Known CVE associations per service/port (illustrative, not exhaustive) */
const KNOWN_CVES = {
    23:    ['CVE-2020-10188'],                                      // Telnet
    445:   ['CVE-2017-0144', 'CVE-2017-0145', 'CVE-2019-0708'],    // EternalBlue, BlueKeep
    3389:  ['CVE-2019-0708', 'CVE-2019-1181', 'CVE-2019-1182'],    // BlueKeep, DejaBlue
    7001:  ['CVE-2020-14882', 'CVE-2020-14750', 'CVE-2019-2725'],  // WebLogic RCE
    2375:  ['CVE-2019-5736'],                                       // Docker runc escape
    6379:  ['CVE-2022-0543'],                                       // Redis Lua sandbox escape
    9200:  ['CVE-2021-44228'],                                      // Log4Shell may affect Elastic
    10000: ['CVE-2022-36446'],                                      // Webmin RCE
    9000:  ['CVE-2019-11043'],                                      // PHP-FPM RCE
    4848:  ['CVE-2011-0807'],                                       // GlassFish path traversal
};

const sleep = ms => new Promise(r => setTimeout(r, ms));

/**
 * Resolve a domain to its first IPv4 address.
 * Returns null on failure.
 */
async function resolveTarget(target) {
    // Already an IP?
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) return target;
    try {
        const addresses = await dns.resolve4(target);
        return addresses[0] || null;
    } catch {
        try {
            const { address } = await dns.lookup(target);
            return address || null;
        } catch {
            return null;
        }
    }
}

/**
 * Check whether nmap is installed and executable on this host.
 */
function checkNmapAvailable() {
    return new Promise(resolve => {
        exec('nmap --version', { timeout: 5000 }, (err, stdout) => {
            resolve(!err && stdout && stdout.includes('Nmap'));
        });
    });
}

/**
 * Run nmap against a target and return raw stdout.
 */
function runNmap(target) {
    return new Promise((resolve, reject) => {
        const cmd =
            `nmap -sV -sC -O --script=banner,http-title,ssl-cert -T4 ` +
            `-p ${NMAP_PORT_LIST} ${target}`;
        exec(cmd, { timeout: 75_000, maxBuffer: 10 * 1024 * 1024 }, (err, stdout, stderr) => {
            if (err && !stdout) return reject(err);
            resolve(stdout || '');
        });
    });
}

// nmap output parser

/**
 * Parse nmap greppable/normal output into structured open-port objects.
 */
function parseNmapOutput(raw, target) {
    const openPorts = [];
    const lines = raw.split('\n');

    // Detect OS guess
    let osGuess = null;
    let osAccuracy = 0;
    for (const line of lines) {
        const m = line.match(/OS details:\s*(.+)/);
        if (m) { osGuess = m[1].trim(); }
        const m2 = line.match(/Aggressive OS guesses:\s*(.+)\s*\((\d+)%\)/);
        if (m2) { osGuess = m2[1].trim(); osAccuracy = parseInt(m2[2], 10); }
        const m3 = line.match(/Running:\s*(.+)/);
        if (m3 && !osGuess) { osGuess = m3[1].trim(); }
    }

    // Parse port lines
    // Example: "22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.1"
    const portLineRe = /^(\d+)\/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)\s*(.*)/;
    let currentPort = null;
    const scriptOutputMap = {};   // port -> accumulated script lines

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        const pm = line.match(portLineRe);
        if (pm) {
            currentPort = parseInt(pm[1], 10);
            const protocol = pm[2];
            const state = pm[3];
            const service = pm[4];
            const versionRaw = pm[5].trim();

            if (state !== 'open') continue;

            const meta = PORT_RISK[currentPort] || { service, severity: 'INFO', risk: 'Non-standard port' };
            openPorts.push({
                port: currentPort,
                protocol,
                state,
                service: meta.service || service,
                version: versionRaw || '',
                banner: '',
                severity: meta.severity,
                risk: meta.risk,
                cves: KNOWN_CVES[currentPort] || [],
                cpes: versionRaw ? extractCpes(service, versionRaw) : [],
                title: '',
                ssl: null,
            });
            continue;
        }

        // Accumulate script output lines for the most recent port
        if (currentPort !== null && line.match(/^\|/)) {
            if (!scriptOutputMap[currentPort]) scriptOutputMap[currentPort] = [];
            scriptOutputMap[currentPort].push(line);
        }
    }

    // Enrich ports with script data
    for (const portObj of openPorts) {
        const scriptLines = scriptOutputMap[portObj.port] || [];
        const scriptText = scriptLines.join('\n');

        // Banner
        const bannerMatch = scriptText.match(/\|_?banner:\s*(.+)/i);
        if (bannerMatch) portObj.banner = bannerMatch[1].trim().substring(0, 300);

        // HTTP title
        const titleMatch = scriptText.match(/\|_?http-title:\s*(.+)/i);
        if (titleMatch) portObj.title = titleMatch[1].trim().substring(0, 200);

        // SSL cert subject
        const sslMatch = scriptText.match(/Subject:\s*(.+)/i);
        if (sslMatch) {
            portObj.ssl = { subject: sslMatch[1].trim() };
            const issuerMatch = scriptText.match(/Issuer:\s*(.+)/i);
            if (issuerMatch) portObj.ssl.issuer = issuerMatch[1].trim();
            const expiryMatch = scriptText.match(/Not valid after:\s*(.+)/i);
            if (expiryMatch) portObj.ssl.notAfter = expiryMatch[1].trim();
        }
    }

    // Detect IP from output
    let detectedIp = null;
    for (const line of lines) {
        const ipMatch = line.match(/Nmap scan report for .+\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)/);
        if (ipMatch) { detectedIp = ipMatch[1]; break; }
        const ipDirect = line.match(/Nmap scan report for (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
        if (ipDirect) { detectedIp = ipDirect[1]; break; }
    }

    return { openPorts, os: osGuess ? { name: osGuess, accuracy: osAccuracy } : null, detectedIp };
}

/**
 * Attempt to generate CPE strings from service name and version string.
 */
function extractCpes(service, version) {
    const cpes = [];
    const v = version.toLowerCase();
    const vNumMatch = version.match(/(\d[\d.]+)/);
    const vNum = vNumMatch ? vNumMatch[1] : '';

    const serviceMap = {
        ssh:    'openssh',
        apache: 'apache:http_server',
        nginx:  'nginx:nginx',
        iis:    'microsoft:iis',
        mysql:  'mysql:mysql',
        postgresql: 'postgresql:postgresql',
        redis:  'redis:redis',
        ftp:    'vsftpd',
    };

    for (const [key, cpe] of Object.entries(serviceMap)) {
        if (v.includes(key) || service.toLowerCase().includes(key)) {
            cpes.push(`cpe:/a:${cpe}${vNum ? ':' + vNum : ''}`);
            break;
        }
    }
    return cpes;
}

// TCP fallback scanner

/**
 * Attempt a TCP connection to host:port.
 * Resolves { port, open: true, banner } or { port, open: false }.
 */
function tcpProbe(host, port) {
    return new Promise(resolve => {
        const sock = new net.Socket();
        let banner = '';
        let done = false;

        const finish = (open) => {
            if (done) return;
            done = true;
            sock.destroy();
            resolve({ port, open, banner: banner.substring(0, 300) });
        };

        sock.setTimeout(TCP_CONNECT_TIMEOUT_MS);
        sock.on('timeout', () => finish(false));
        sock.on('error', () => finish(false));
        sock.on('data', chunk => {
            banner += chunk.toString('utf8', 0, 300);
            finish(true);
        });
        sock.on('connect', () => {
            // Give the server a brief moment to push a banner
            setTimeout(() => finish(true), 500);
        });
        sock.connect(port, host);
    });
}

/**
 * Scan all SCAN_PORTS with capped concurrency.
 * Returns array of { port, open, banner }.
 */
async function tcpScanAll(host) {
    const results = [];
    let idx = 0;

    async function worker() {
        while (idx < SCAN_PORTS.length) {
            const port = SCAN_PORTS[idx++];
            const result = await tcpProbe(host, port);
            results.push(result);
        }
    }

    const workers = [];
    for (let i = 0; i < Math.min(TCP_CONCURRENCY, SCAN_PORTS.length); i++) {
        workers.push(worker());
    }
    await Promise.all(workers);
    return results.filter(r => r.open);
}

// HTTP/HTTPS enrichment helpers

/**
 * Fetch page title and Server header from an HTTP port.
 */
function grabHttpTitle(host, port, useHttps) {
    return new Promise(resolve => {
        const proto = useHttps ? https : http;
        const options = {
            hostname: host,
            port,
            path: '/',
            method: 'GET',
            timeout: HTTP_TITLE_TIMEOUT_MS,
            rejectUnauthorized: false,
            headers: {
                'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
                'Accept': 'text/html,application/xhtml+xml',
            },
        };

        let body = '';
        let serverHeader = '';
        let done = false;

        const finish = () => {
            if (done) return;
            done = true;
            const titleMatch = body.match(/<title[^>]*>([^<]{0,200})<\/title>/i);
            resolve({
                title: titleMatch ? titleMatch[1].trim() : '',
                server: serverHeader,
            });
        };

        try {
            const req = proto.request(options, res => {
                serverHeader = res.headers['server'] || '';
                res.on('data', chunk => { body += chunk.toString(); if (body.length > 8192) req.destroy(); });
                res.on('end', finish);
                res.on('error', finish);
            });
            req.on('error', finish);
            req.on('timeout', () => { req.destroy(); finish(); });
            req.end();
        } catch {
            resolve({ title: '', server: '' });
        }
    });
}

/**
 * Grab SSL certificate details for an HTTPS port.
 */
function grabSslCert(host, port) {
    return new Promise(resolve => {
        const options = {
            host,
            port,
            method: 'GET',
            rejectUnauthorized: false,
            timeout: HTTP_TITLE_TIMEOUT_MS,
        };

        let done = false;
        const finish = (data) => { if (!done) { done = true; resolve(data); } };

        try {
            const req = https.request(options, res => {
                const sock = res.socket;
                if (sock instanceof tls.TLSSocket) {
                    const cert = sock.getPeerCertificate();
                    const protocol = sock.getProtocol();
                    const cipher = sock.getCipher();
                    finish({
                        subject: cert.subject ? (cert.subject.CN || '') : '',
                        issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || '') : '',
                        notBefore: cert.valid_from || '',
                        notAfter: cert.valid_to || '',
                        serialNumber: cert.serialNumber || '',
                        protocol: protocol || '',
                        cipher: cipher ? cipher.name : '',
                        san: cert.subjectaltname
                            ? cert.subjectaltname.split(', ').map(s => s.replace(/^DNS:/, ''))
                            : [],
                    });
                } else {
                    finish(null);
                }
                res.destroy();
            });
            req.on('error', () => finish(null));
            req.on('timeout', () => { req.destroy(); finish(null); });
            req.end();
        } catch {
            resolve(null);
        }
    });
}

/**
 * Send a short probe string to a TCP service and capture the response banner.
 */
function grabBanner(host, port) {
    return new Promise(resolve => {
        const sock = new net.Socket();
        let banner = '';
        let done = false;

        const finish = () => {
            if (done) return;
            done = true;
            sock.destroy();
            resolve(banner.trim().substring(0, 300));
        };

        // Probe strings per service
        const probeMap = {
            21:   'QUIT\r\n',
            22:   '',
            25:   'EHLO scanner\r\n',
            110:  'QUIT\r\n',
            143:  'a1 CAPABILITY\r\n',
            6379: 'PING\r\n',
        };
        const probe = probeMap[port] !== undefined ? probeMap[port] : '';

        sock.setTimeout(BANNER_TIMEOUT_MS);
        sock.on('timeout', finish);
        sock.on('error', finish);
        sock.on('data', chunk => {
            banner += chunk.toString('utf8', 0, 300);
            finish();
        });
        sock.on('connect', () => {
            if (probe) sock.write(probe);
            setTimeout(finish, BANNER_TIMEOUT_MS);
        });
        sock.connect(port, host);
    });
}

// Risk scoring

const SEVERITY_SCORE = { CRITICAL: 40, HIGH: 20, MEDIUM: 8, LOW: 2, INFO: 0 };
const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

function computeRiskScore(openPorts) {
    const raw = openPorts.reduce((sum, p) => sum + (SEVERITY_SCORE[p.severity] || 0), 0);
    return Math.min(100, raw);
}

function overallSeverity(openPorts) {
    for (const sev of SEVERITY_ORDER) {
        if (openPorts.some(p => p.severity === sev)) return sev;
    }
    return 'INFO';
}

function groupBySeverity(openPorts) {
    const grouped = {};
    for (const sev of SEVERITY_ORDER) {
        const ports = openPorts.filter(p => p.severity === sev);
        if (ports.length > 0) grouped[sev] = ports;
    }
    return grouped;
}

// Post-scan enrichment for TCP fallback results

const HTTP_PORTS  = new Set([80, 8080, 8088, 8888, 9000, 9900, 10000, 7070]);
const HTTPS_PORTS = new Set([443, 8443, 4443, 9443, 9200, 9300, 5000, 7001]);

async function enrichOpenPort(host, probeResult) {
    const port = probeResult.port;
    const meta = PORT_RISK[port] || { service: `port-${port}`, severity: 'INFO', risk: 'Non-standard port' };

    const portObj = {
        port,
        protocol: 'tcp',
        state: 'open',
        service: meta.service,
        version: '',
        banner: probeResult.banner || '',
        severity: meta.severity,
        risk: meta.risk,
        cves: KNOWN_CVES[port] || [],
        cpes: [],
        title: '',
        ssl: null,
    };

    // Enhanced banner grab if not already captured
    if (!portObj.banner) {
        portObj.banner = await grabBanner(host, port).catch(() => '');
    }

    // Attempt version detection from banner
    if (portObj.banner) {
        portObj.version = extractVersionFromBanner(portObj.service, portObj.banner);
        portObj.cpes = extractCpes(portObj.service, portObj.version || portObj.banner);
    }

    // HTTP title and server header
    if (HTTP_PORTS.has(port)) {
        const info = await grabHttpTitle(host, port, false).catch(() => ({ title: '', server: '' }));
        portObj.title = info.title;
        if (info.server) portObj.version = portObj.version || info.server;
    } else if (HTTPS_PORTS.has(port)) {
        const [httpInfo, certInfo] = await Promise.all([
            grabHttpTitle(host, port, true).catch(() => ({ title: '', server: '' })),
            grabSslCert(host, port).catch(() => null),
        ]);
        portObj.title = httpInfo.title;
        if (httpInfo.server) portObj.version = portObj.version || httpInfo.server;
        if (certInfo) portObj.ssl = certInfo;
    }

    return portObj;
}

function extractVersionFromBanner(service, banner) {
    // SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
    const sshMatch = banner.match(/SSH-[\d.]+-(\S+)/);
    if (sshMatch) return sshMatch[1].replace(/_/g, ' ');

    // FTP: "220 ProFTPD 1.3.6 ..."
    const ftpMatch = banner.match(/^220[- ](.{1,80})/);
    if (ftpMatch) return ftpMatch[1].trim();

    // SMTP: "220 mail.example.com ESMTP Postfix"
    const smtpMatch = banner.match(/^220[- ].*?(Postfix|Sendmail|Exim|Exchange)[^\r\n]*/i);
    if (smtpMatch) return smtpMatch[0].substring(4, 100).trim();

    // Redis: "+PONG" or "-ERR"
    if (banner === '+PONG') return 'Redis (responding to PING)';

    // HTTP Server header (already extracted separately, but just in case)
    const serverMatch = banner.match(/^Server:\s*(.+)/im);
    if (serverMatch) return serverMatch[1].trim().substring(0, 100);

    return '';
}

// Result builders

function buildPortScanResult(target, ip, openPorts, os, scanMethod) {
    const severity = overallSeverity(openPorts);
    const riskScore = computeRiskScore(openPorts);
    const bySeverity = groupBySeverity(openPorts);
    const allCves = [...new Set(openPorts.flatMap(p => p.cves))];

    return {
        source: 'NmapScan',
        type: 'port_scan',
        confidence: scanMethod === 'nmap' ? 0.95 : 0.85,
        data: {
            target,
            ip: ip || target,
            openPorts,
            openPortCount: openPorts.length,
            os: os || null,
            severity,
            riskScore,
            scanMethod,
            bySeverity,
            knownCves: allCves,
            scannedPorts: SCAN_PORTS.length,
        },
    };
}

function buildServiceDetectionResult(target, ip, openPorts, scanMethod) {
    const services = openPorts.map(p => ({
        port: p.port,
        service: p.service,
        version: p.version,
        banner: p.banner,
        title: p.title || undefined,
        ssl: p.ssl || undefined,
        severity: p.severity,
    }));

    return {
        source: 'NmapScan',
        type: 'service_detection',
        confidence: scanMethod === 'nmap' ? 0.9 : 0.75,
        data: {
            target,
            ip: ip || target,
            services,
            scanMethod,
        },
    };
}

function buildSummaryResult(target, ip, openPorts, scanMethod, scanDurationMs) {
    const criticalPorts = openPorts.filter(p => p.severity === 'CRITICAL');
    const highPorts     = openPorts.filter(p => p.severity === 'HIGH');
    const mediumPorts   = openPorts.filter(p => p.severity === 'MEDIUM');
    const lowPorts      = openPorts.filter(p => p.severity === 'LOW');
    const allCves       = [...new Set(openPorts.flatMap(p => p.cves))];

    const headlines = [];
    if (criticalPorts.length > 0) {
        headlines.push(
            `CRITICAL: ${criticalPorts.map(p => `${p.service}/${p.port}`).join(', ')} — immediate remediation required`
        );
    }
    if (highPorts.length > 0) {
        headlines.push(
            `HIGH: ${highPorts.map(p => `${p.service}/${p.port}`).join(', ')} — review exposure`
        );
    }
    if (allCves.length > 0) {
        headlines.push(`${allCves.length} known CVE(s) may apply: ${allCves.slice(0, 5).join(', ')}`);
    }

    return {
        source: 'NmapScan',
        type: 'port_scan_summary',
        confidence: 0.9,
        data: {
            target,
            ip: ip || target,
            totalOpenPorts: openPorts.length,
            criticalCount: criticalPorts.length,
            highCount:     highPorts.length,
            mediumCount:   mediumPorts.length,
            lowCount:      lowPorts.length,
            riskScore:     computeRiskScore(openPorts),
            severity:      overallSeverity(openPorts),
            headlines,
            knownCves:     allCves,
            scanMethod,
            scanDurationMs,
            scannedPorts:  SCAN_PORTS.length,
        },
    };
}

async function nmapScan(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];

    const results = [];
    const startTime = Date.now();

    // Enforce overall timeout via a race
    let timedOut = false;
    const timeoutHandle = setTimeout(() => { timedOut = true; }, OVERALL_TIMEOUT_MS);

    try {
        const target = query.replace(/^https?:\/\//, '').replace(/[/:].*/g, '').trim();
        if (!target) return [];

        // Resolve target IP (best-effort)
        const ip = await resolveTarget(target).catch(() => null);

        const nmapAvailable = await checkNmapAvailable().catch(() => false);

        let openPorts = [];
        let os = null;
        let scanMethod = 'tcp_connect';

        if (nmapAvailable && !timedOut) {
            try {
                const raw = await runNmap(target);
                if (!timedOut && raw) {
                    const parsed = parseNmapOutput(raw, target);
                    openPorts = parsed.openPorts;
                    os = parsed.os;
                    if (!ip && parsed.detectedIp) {
                        // use nmap-detected IP
                    }
                    scanMethod = 'nmap';
                }
            } catch (nmapErr) {
                // nmap failed — fall through to TCP scanner
                scanMethod = 'tcp_connect';
            }
        }

        if (scanMethod !== 'nmap' && !timedOut) {
            const scanTarget = ip || target;
            const openRaw = await tcpScanAll(scanTarget);

            if (timedOut) {
                clearTimeout(timeoutHandle);
                return [];
            }

            // Enrich open ports (concurrent, capped at 10 at a time)
            const enriched = [];
            let eIdx = 0;
            async function enrichWorker() {
                while (eIdx < openRaw.length && !timedOut) {
                    const probe = openRaw[eIdx++];
                    const portObj = await enrichOpenPort(scanTarget, probe).catch(() => null);
                    if (portObj) enriched.push(portObj);
                }
            }
            const enrichWorkers = [];
            for (let i = 0; i < Math.min(10, openRaw.length); i++) enrichWorkers.push(enrichWorker());
            await Promise.all(enrichWorkers);

            openPorts = enriched;
        }

        if (timedOut || openPorts === undefined) {
            clearTimeout(timeoutHandle);
            return [];
        }

        const scanDurationMs = Date.now() - startTime;

        if (openPorts.length > 0) {
            results.push(buildPortScanResult(target, ip, openPorts, os, scanMethod));
            results.push(buildServiceDetectionResult(target, ip, openPorts, scanMethod));
        }

        // Always emit a summary (even if 0 open ports — useful to confirm scan ran)
        results.push(buildSummaryResult(target, ip, openPorts, scanMethod, scanDurationMs));

    } catch (err) {
        // Never throw — return whatever was accumulated
    } finally {
        clearTimeout(timeoutHandle);
    }

    return results;
}

module.exports = { nmapScan };
