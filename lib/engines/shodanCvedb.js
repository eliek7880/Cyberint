const axios = require('axios');
const dns = require('dns').promises;

const API_BASE = 'https://cvedb.shodan.io';

async function lookupCVE(cveId) {
    try {
        const res = await axios.get(`${API_BASE}/cve/${cveId}`, { timeout: 10000 });
        return res.data;
    } catch {
        return null;
    }
}

async function lookupCPE(product, version) {
    try {
        const q = version ? `${product} ${version}` : product;
        const res = await axios.get(`${API_BASE}/cves`, {
            params: { product: q, count: true, is_kev: false, sort_by_epss: true },
            timeout: 10000,
        });
        return res.data;
    } catch {
        return null;
    }
}

async function shodanCvedbSearch(query, queryType) {
    const results = [];

    if (queryType === 'domain' || queryType === 'ip') {
        // For domains, try to identify technologies via HTTP headers
        const target = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
        let technologies = [];

        try {
            const res = await axios.get(`https://${target}`, {
                timeout: 8000,
                validateStatus: () => true,
                maxRedirects: 3,
                headers: { 'User-Agent': 'Mozilla/5.0 OSINT-Scanner/1.0' },
            });
            const headers = res.headers;
            const serverHeader = headers['server'] || '';
            const poweredBy = headers['x-powered-by'] || '';

            // Extract server software & version
            const serverPatterns = [
                { regex: /nginx\/([\d.]+)/i, product: 'nginx' },
                { regex: /Apache\/([\d.]+)/i, product: 'Apache HTTP Server' },
                { regex: /Microsoft-IIS\/([\d.]+)/i, product: 'Microsoft IIS' },
                { regex: /LiteSpeed\/([\d.]+)/i, product: 'LiteSpeed' },
                { regex: /openresty\/([\d.]+)/i, product: 'OpenResty' },
                { regex: /Caddy/i, product: 'Caddy', version: '' },
            ];
            const allHeaders = `${serverHeader} ${poweredBy}`;
            for (const p of serverPatterns) {
                const m = allHeaders.match(p.regex);
                if (m) technologies.push({ product: p.product, version: m[1] || p.version || '' });
            }

            // Check X-Powered-By
            const pbPatterns = [
                { regex: /PHP\/([\d.]+)/i, product: 'PHP' },
                { regex: /Express/i, product: 'Express', version: '' },
                { regex: /ASP\.NET/i, product: 'ASP.NET', version: '' },
                { regex: /Servlet\/([\d.]+)/i, product: 'Java Servlet' },
            ];
            for (const p of pbPatterns) {
                const m = poweredBy.match(p.regex);
                if (m) technologies.push({ product: p.product, version: m[1] || p.version || '' });
            }
        } catch { /* can't reach host */ }

        // Also check via Shodan InternetDB for CPEs
        try {
            let ip = target;
            if (queryType === 'domain') {
                const addrs = await dns.resolve4(target);
                if (addrs.length) ip = addrs[0];
            }
            const idb = await axios.get(`https://internetdb.shodan.io/${ip}`, { timeout: 8000 });
            if (idb.data && Array.isArray(idb.data.cpes)) {
                for (const cpe of idb.data.cpes) {
                    // Parse CPE string: cpe:/a:vendor:product:version
                    const parts = cpe.split(':');
                    if (parts.length >= 4) {
                        const product = parts[3] || '';
                        const version = parts[4] || '';
                        if (product && !technologies.find(t => t.product.toLowerCase() === product.toLowerCase())) {
                            technologies.push({ product, version });
                        }
                    }
                }
            }
            // Also grab vulns directly from InternetDB
            if (idb.data && Array.isArray(idb.data.vulns)) {
                for (const cveId of idb.data.vulns.slice(0, 30)) {
                    const detail = await lookupCVE(cveId);
                    if (detail) {
                        results.push({
                            source: 'ShodanCVEDB',
                            type: 'shodancvedb_cve',
                            confidence: 0.9,
                            data: {
                                cveId: detail.cve_id || cveId,
                                cvss: detail.cvss || detail.cvss_v3 || 0,
                                severity: cvssToSeverity(detail.cvss || detail.cvss_v3 || 0),
                                summary: detail.summary || detail.description || '',
                                published: detail.published_time || '',
                                references: (detail.references || []).slice(0, 5),
                                epss: detail.epss || null,
                                kev: detail.kev || false,
                                product: detail.product || '',
                                cpes: detail.cpes || [],
                            },
                        });
                    }
                }
            }
        } catch { /* InternetDB unreachable */ }

        // For detected technologies, look up CVEs
        for (const tech of technologies.slice(0, 5)) {
            const cveData = await lookupCPE(tech.product, tech.version);
            if (cveData && Array.isArray(cveData.cves)) {
                for (const cve of cveData.cves.slice(0, 10)) {
                    // Skip if already found via InternetDB
                    if (results.find(r => r.data.cveId === cve.cve_id)) continue;
                    results.push({
                        source: 'ShodanCVEDB',
                        type: 'shodancvedb_cve',
                        confidence: tech.version ? 0.85 : 0.6,
                        data: {
                            cveId: cve.cve_id,
                            cvss: cve.cvss || cve.cvss_v3 || 0,
                            severity: cvssToSeverity(cve.cvss || cve.cvss_v3 || 0),
                            summary: cve.summary || '',
                            published: cve.published_time || '',
                            references: (cve.references || []).slice(0, 5),
                            epss: cve.epss || null,
                            kev: cve.kev || false,
                            product: tech.product,
                            version: tech.version,
                        },
                    });
                }
            }
        }

        // Add summary
        const critical = results.filter(r => r.data.severity === 'CRITICAL').length;
        const high = results.filter(r => r.data.severity === 'HIGH').length;
        const kevCount = results.filter(r => r.data.kev).length;
        results.push({
            source: 'ShodanCVEDB',
            type: 'shodancvedb_summary',
            confidence: 1.0,
            data: {
                totalCVEs: results.length,
                critical,
                high,
                kevCount,
                technologies: technologies.map(t => `${t.product}${t.version ? ' ' + t.version : ''}`),
                severity: critical > 0 ? 'CRITICAL' : high > 0 ? 'HIGH' : 'INFO',
            },
        });
    }

    return results;
}

function cvssToSeverity(cvss) {
    if (cvss >= 9.0) return 'CRITICAL';
    if (cvss >= 7.0) return 'HIGH';
    if (cvss >= 4.0) return 'MEDIUM';
    if (cvss > 0) return 'LOW';
    return 'INFO';
}

module.exports = { shodanCvedbSearch };
