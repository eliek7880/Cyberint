const axios = require('axios');
const dns = require('dns').promises;

const delay = ms => new Promise(r => setTimeout(r, ms));

async function shodanFreeSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    // Resolve domain to IP
    let targetIP;
    try {
        const addresses = await dns.resolve4(query);
        targetIP = addresses[0];
    } catch (e) { return []; }

    if (!targetIP) return [];

    // Query Shodan InternetDB (free, no key)
    try {
        const res = await axios.get(`https://internetdb.shodan.io/${targetIP}`, {
            timeout: 10000,
        });

        if (res.data) {
            const data = res.data;
            const openPorts = data.ports || [];
            const vulns = data.vulns || [];
            const cpes = data.cpes || [];
            const hostnames = data.hostnames || [];
            const tags = data.tags || [];

            // Classify port risk
            const criticalPorts = openPorts.filter(p => [21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 9200, 27017].includes(p));
            const severity = vulns.length > 5 ? 'CRITICAL' : vulns.length > 0 ? 'HIGH' : criticalPorts.length > 0 ? 'HIGH' : openPorts.length > 10 ? 'MEDIUM' : 'LOW';

            results.push({
                source: 'ShodanFree',
                type: 'internetdb_scan',
                confidence: 0.95,
                data: {
                    ip: targetIP,
                    domain: query,
                    openPorts,
                    totalPorts: openPorts.length,
                    criticalPorts,
                    vulnerabilities: vulns,
                    totalVulns: vulns.length,
                    cpes,
                    hostnames,
                    tags,
                    severity,
                    link: `https://www.shodan.io/host/${targetIP}`,
                    warning: vulns.length > 0 ? `🚨 ${vulns.length} known vulnerability/ies on this host!` : null,
                },
            });

            // Individual CVE entries for scoring
            if (vulns.length > 0) {
                results.push({
                    source: 'ShodanFree',
                    type: 'cve_findings',
                    confidence: 0.9,
                    data: {
                        ip: targetIP,
                        cves: vulns.map(v => ({
                            id: v,
                            severity: 'HIGH',
                            link: `https://nvd.nist.gov/vuln/detail/${v}`,
                        })),
                        severity: 'HIGH',
                    },
                });
            }

            // Port risk analysis
            const portRisks = [];
            const portDescriptions = {
                21: 'FTP — file transfer (often unencrypted)',
                22: 'SSH — remote shell (check for old versions)',
                23: 'Telnet — INSECURE remote access',
                25: 'SMTP — email (check for open relay)',
                445: 'SMB — file sharing (major attack vector)',
                1433: 'MSSQL — database exposed to internet',
                1521: 'Oracle DB — database exposed',
                3306: 'MySQL — database exposed to internet',
                3389: 'RDP — remote desktop (brute-force target)',
                5432: 'PostgreSQL — database exposed',
                5900: 'VNC — remote desktop (often no auth)',
                6379: 'Redis — in-memory DB (often no auth)',
                8080: 'HTTP Proxy — alternate web server',
                9200: 'Elasticsearch — data store exposed',
                27017: 'MongoDB — NoSQL DB (often no auth)',
            };

            criticalPorts.forEach(p => {
                portRisks.push({
                    port: p,
                    description: portDescriptions[p] || `Port ${p}`,
                    risk: 'HIGH',
                });
            });

            if (portRisks.length > 0) {
                results.push({
                    source: 'ShodanFree',
                    type: 'port_risk_analysis',
                    confidence: 0.9,
                    data: {
                        ip: targetIP,
                        criticalPortsOpen: portRisks,
                        totalOpen: openPorts.length,
                        severity: 'HIGH',
                        warning: `⚠️ ${portRisks.length} high-risk port(s) open on ${targetIP}`,
                    },
                });
            }

            // Technology fingerprinting from CPEs
            if (cpes.length > 0) {
                results.push({
                    source: 'ShodanFree',
                    type: 'technology_cpe',
                    confidence: 0.85,
                    data: {
                        ip: targetIP,
                        technologies: cpes.map(c => {
                            const parts = c.split(':');
                            return {
                                cpe: c,
                                vendor: parts[3] || 'unknown',
                                product: parts[4] || 'unknown',
                                version: parts[5] || 'unknown',
                            };
                        }),
                        severity: 'INFO',
                    },
                });
            }
        }
    } catch (e) {
        // 404 = no data for this IP (fine)
        if (e.response && e.response.status !== 404) {
            results.push({
                source: 'ShodanFree',
                type: 'scan_error',
                confidence: 0,
                data: { error: e.message },
            });
        }
    }

    return results;
}

module.exports = { shodanFreeSearch };
