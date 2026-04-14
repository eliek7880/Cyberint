const https = require('https');
const tls = require('tls');

const delay = ms => new Promise(r => setTimeout(r, ms));

async function sslAnalyzerSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    try {
        const certData = await getCertificate(query);
        if (!certData) return [];

        const cert = certData.cert;
        const protocol = certData.protocol;
        const cipher = certData.cipher;

        // Parse certificate details
        const subject = parseDN(cert.subject);
        const issuer = parseDN(cert.issuer);
        const validFrom = new Date(cert.valid_from);
        const validTo = new Date(cert.valid_to);
        const now = new Date();
        const daysLeft = Math.floor((validTo - now) / (1000 * 60 * 60 * 24));
        const expired = daysLeft < 0;
        const expiringSoon = daysLeft < 30;
        const san = cert.subjectaltname ? cert.subjectaltname.split(', ').map(s => s.replace('DNS:', '')) : [];

        // Check for weak configurations
        const issues = [];

        if (expired) issues.push({ issue: 'Certificate EXPIRED', severity: 'CRITICAL' });
        else if (expiringSoon) issues.push({ issue: `Certificate expires in ${daysLeft} days`, severity: 'HIGH' });

        if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
            issues.push({ issue: `Uses deprecated ${protocol}`, severity: 'HIGH' });
        }

        if (cert.bits && cert.bits < 2048) {
            issues.push({ issue: `Weak key size: ${cert.bits} bits`, severity: 'HIGH' });
        }

        if (issuer.O && issuer.O.includes('Let\'s Encrypt')) {
            // Not an issue, just info
        }

        const isWildcard = san.some(s => s.startsWith('*'));
        const isEV = cert.subject && cert.subject.serialNumber;
        const selfSigned = JSON.stringify(cert.subject) === JSON.stringify(cert.issuer);
        if (selfSigned) issues.push({ issue: 'Self-signed certificate', severity: 'HIGH' });

        const severity = issues.some(i => i.severity === 'CRITICAL') ? 'CRITICAL' :
            issues.some(i => i.severity === 'HIGH') ? 'HIGH' :
                issues.length > 0 ? 'MEDIUM' : 'INFO';

        results.push({
            source: 'SSLAnalyzer',
            type: 'ssl_certificate',
            confidence: 0.95,
            data: {
                domain: query,
                subject: subject.CN || query,
                issuer: issuer.O || issuer.CN || 'Unknown',
                issuerCN: issuer.CN,
                validFrom: validFrom.toISOString(),
                validTo: validTo.toISOString(),
                daysRemaining: daysLeft,
                expired,
                expiringSoon,
                serialNumber: cert.serialNumber,
                fingerprint: cert.fingerprint256,
                san,
                sanCount: san.length,
                isWildcard,
                isEV,
                selfSigned,
                protocol,
                cipher: cipher ? { name: cipher.name, version: cipher.version, bits: cipher.bits } : null,
                keySize: cert.bits,
                issues,
                severity,
                grade: issues.length === 0 ? 'A+' : severity === 'CRITICAL' ? 'F' : severity === 'HIGH' ? 'C' : 'B',
                link: `https://www.ssllabs.com/ssltest/analyze.html?d=${query}`,
            },
        });

        // Extract subdomains from SAN
        const subdomains = san.filter(s => s.endsWith(query) && s !== query && !s.startsWith('*'));
        if (subdomains.length > 0) {
            results.push({
                source: 'SSLAnalyzer',
                type: 'ssl_subdomains',
                confidence: 0.9,
                data: {
                    domain: query,
                    subdomains,
                    totalFound: subdomains.length,
                    severity: 'INFO',
                    message: `${subdomains.length} subdomain(s) found in SSL certificate SAN`,
                },
            });
        }

    } catch (e) {
        if (e.code === 'ECONNREFUSED' || e.code === 'ENOTFOUND') {
            results.push({
                source: 'SSLAnalyzer',
                type: 'ssl_error',
                confidence: 0.5,
                data: {
                    domain: query,
                    error: 'No HTTPS server found',
                    severity: 'HIGH',
                    warning: '⚠️ Domain does not appear to support HTTPS',
                },
            });
        }
    }

    return results;
}

function getCertificate(domain) {
    return new Promise((resolve, reject) => {
        const options = {
            host: domain,
            port: 443,
            method: 'GET',
            rejectUnauthorized: false,
            timeout: 10000,
        };

        const req = https.request(options, (res) => {
            const socket = res.socket;
            if (socket instanceof tls.TLSSocket) {
                const cert = socket.getPeerCertificate(true);
                const protocol = socket.getProtocol();
                const cipher = socket.getCipher();
                resolve({ cert, protocol, cipher });
            } else {
                reject(new Error('Not a TLS connection'));
            }
            res.destroy();
        });

        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
        req.end();
    });
}

function parseDN(dn) {
    if (!dn) return {};
    if (typeof dn === 'object') return dn;
    const result = {};
    dn.split(',').forEach(part => {
        const [k, v] = part.trim().split('=');
        if (k && v) result[k.trim()] = v.trim();
    });
    return result;
}

module.exports = { sslAnalyzerSearch };
