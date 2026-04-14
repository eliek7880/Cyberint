const axios = require('axios');
const { execSync, exec } = require('child_process');
const path = require('path');
const os = require('os');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms + Math.random() * 300));

// TECHNOLOGY → CPE MAPPING
const TECH_CPE_MAP = {
    'apache': 'apache:http_server', 'nginx': 'nginx:nginx', 'iis': 'microsoft:internet_information_services',
    'tomcat': 'apache:tomcat', 'node.js': 'nodejs:node.js', 'express': 'expressjs:express',
    'wordpress': 'wordpress:wordpress', 'drupal': 'drupal:drupal', 'joomla': 'joomla:joomla',
    'php': 'php:php', 'mysql': 'oracle:mysql', 'postgresql': 'postgresql:postgresql',
    'mongodb': 'mongodb:mongodb', 'redis': 'redis:redis', 'elasticsearch': 'elastic:elasticsearch',
    'openssh': 'openbsd:openssh', 'openssl': 'openssl:openssl', 'jquery': 'jquery:jquery',
    'react': 'facebook:react', 'angular': 'google:angular', 'vue.js': 'vuejs:vue.js',
    'django': 'djangoproject:django', 'flask': 'palletsprojects:flask', 'rails': 'rubyonrails:rails',
    'laravel': 'laravel:laravel', 'spring': 'vmware:spring_framework', 'struts': 'apache:struts',
    'grafana': 'grafana:grafana', 'jenkins': 'jenkins:jenkins', 'gitlab': 'gitlab:gitlab',
    'confluence': 'atlassian:confluence', 'jira': 'atlassian:jira', 'exchange': 'microsoft:exchange_server',
    'sharepoint': 'microsoft:sharepoint_server', 'docker': 'docker:docker', 'kubernetes': 'kubernetes:kubernetes',
    'cloudflare': 'cloudflare:cloudflare', 'varnish': 'varnish-cache:varnish',
    'haproxy': 'haproxy:haproxy', 'envoy': 'envoyproxy:envoy', 'traefik': 'traefik:traefik',
    'postfix': 'postfix:postfix', 'exim': 'exim:exim', 'dovecot': 'dovecot:dovecot',
    'proftpd': 'proftpd:proftpd', 'vsftpd': 'beasts:vsftpd', 'bind': 'isc:bind',
    'citrix': 'citrix:netscaler', 'fortinet': 'fortinet:fortigate', 'paloalto': 'paloaltonetworks:pan-os',
    'sonicwall': 'sonicwall:sma', 'f5': 'f5:big-ip', 'vmware': 'vmware:vcenter_server',
    'cisco': 'cisco:ios', 'mikrotik': 'mikrotik:routeros',
    'nextjs': 'vercel:next.js', 'nuxt': 'nuxt:nuxt', 'svelte': 'svelte:sveltekit',
    'rabbitmq': 'pivotal_software:rabbitmq', 'kafka': 'apache:kafka',
    'solr': 'apache:solr', 'log4j': 'apache:log4j', 'lucene': 'apache:lucene',
};

// DETECT VULNX / CVEMAP BINARY

let _vulnxPath = null;

function findVulnxBinary() {
    if (_vulnxPath !== null) return _vulnxPath;

    const goPath = process.env.GOPATH || path.join(os.homedir(), 'go');
    const candidates = [
        path.join(goPath, 'bin', 'vulnx'),
        path.join(goPath, 'bin', 'cvemap'),
        'vulnx',
        'cvemap',
    ];

    for (const bin of candidates) {
        try {
            execSync(`${bin} version 2>/dev/null`, { timeout: 5000, stdio: 'pipe' });
            _vulnxPath = bin;
            return _vulnxPath;
        } catch (e) { /* not found */ }
    }

    _vulnxPath = false;
    return false;
}

// VULNX CLI SEARCH

async function searchVulnx(product, options = {}) {
    const bin = findVulnxBinary();
    if (!bin) return null;

    const isVulnx = bin.includes('vulnx');
    const args = [];

    if (isVulnx) {
        // vulnx uses subcommands
        args.push('search');
        args.push('--json');
        args.push('--silent');
        args.push('--limit', String(options.limit || 15));
        if (options.severity) args.push('--severity', options.severity);
        if (options.kev) args.push('--kev');
        if (options.poc) args.push('--poc');
        if (options.epssAbove) args.push('--epss-score', `>${options.epssAbove}`);
        args.push(`"product:${product}"`);
    } else {
        // cvemap (legacy)
        args.push('-json');
        args.push('-silent');
        args.push('-limit', String(options.limit || 15));
        if (options.severity) args.push('-severity', options.severity);
        if (options.kev) args.push('-kev');
        args.push('-product', product);
    }

    try {
        return new Promise((resolve) => {
            const cmd = `${bin} ${args.join(' ')}`;
            exec(cmd, { timeout: 30000, maxBuffer: 5 * 1024 * 1024 }, (err, stdout, stderr) => {
                if (err || !stdout.trim()) {
                    resolve(null);
                    return;
                }

                try {
                    // Output can be NDJSON (one JSON object per line)
                    const lines = stdout.trim().split('\n').filter(l => l.trim());
                    const cves = [];
                    for (const line of lines) {
                        try {
                            const obj = JSON.parse(line);
                            cves.push(obj);
                        } catch (e) { /* skip non-JSON lines */ }
                    }
                    resolve(cves.length > 0 ? cves : null);
                } catch (e) {
                    resolve(null);
                }
            });
        });
    } catch (e) {
        return null;
    }
}

// NVD API FALLBACK

async function searchNVD(keyword, maxResults = 10) {
    try {
        const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=${maxResults}`;
        const res = await axios.get(url, {
            headers: { 'User-Agent': UA },
            timeout: 15000,
            validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data && res.data.vulnerabilities) {
            return res.data.vulnerabilities.map(v => {
                const cve = v.cve;
                const metrics = cve.metrics || {};
                const cvssV31 = metrics.cvssMetricV31?.[0]?.cvssData;
                const cvssV2 = metrics.cvssMetricV2?.[0]?.cvssData;
                const cvss = cvssV31 || cvssV2;

                return {
                    cveId: cve.id,
                    description: (cve.descriptions?.find(d => d.lang === 'en')?.value || '').substring(0, 500),
                    published: cve.published,
                    modified: cve.lastModified,
                    cvssScore: cvss?.baseScore || 'N/A',
                    severity: cvss?.baseSeverity || classifySeverity(cvss?.baseScore),
                    attackVector: cvss?.attackVector || 'N/A',
                    attackComplexity: cvss?.attackComplexity || 'N/A',
                    references: (cve.references || []).slice(0, 5).map(r => ({ url: r.url, source: r.source })),
                    exploitability: cvssV31?.exploitabilityScore || 'N/A',
                    impactScore: cvssV31?.impactScore || 'N/A',
                };
            });
        }
    } catch (err) { /* NVD rate-limits */ }
    return [];
}

function classifySeverity(score) {
    if (!score) return 'N/A';
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    return 'LOW';
}

// CISA KEV

async function fetchCISAKEV() {
    try {
        const res = await axios.get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {
            timeout: 15000,
        });
        if (res.data && res.data.vulnerabilities) {
            return res.data.vulnerabilities;
        }
    } catch (err) { }
    return [];
}

// MAIN CVE MAP ENGINE

async function cveMapSearch(query, queryType) {
    const results = [];

    if (queryType !== 'domain') return results;

    const possibleTechs = [];
    try {
        const dorkUrl = `https://www.google.com/search?q=site:${encodeURIComponent(query)}+powered+by+OR+version+OR+server&num=10`;
        const res = await axios.get(dorkUrl, {
            headers: { 'User-Agent': UA }, timeout: 12000,
        });
        const body = res.data.toLowerCase();
        for (const [tech, cpe] of Object.entries(TECH_CPE_MAP)) {
            if (body.includes(tech.toLowerCase())) {
                possibleTechs.push({ name: tech, cpe, product: cpe.split(':')[1] || tech });
            }
        }
    } catch (e) { }

    // Also try HTTP headers for tech detection
    try {
        const headRes = await axios.head(`https://${query}`, {
            headers: { 'User-Agent': UA },
            timeout: 8000,
            validateStatus: () => true,
            maxRedirects: 3,
        });
        const serverHeader = (headRes.headers['server'] || '').toLowerCase();
        const poweredBy = (headRes.headers['x-powered-by'] || '').toLowerCase();
        const allHeaders = serverHeader + ' ' + poweredBy;

        for (const [tech, cpe] of Object.entries(TECH_CPE_MAP)) {
            if (allHeaders.includes(tech.toLowerCase()) && !possibleTechs.some(t => t.name === tech)) {
                possibleTechs.push({ name: tech, cpe, product: cpe.split(':')[1] || tech });
            }
        }
    } catch (e) { }

    const searchTerms = possibleTechs.length > 0
        ? possibleTechs.slice(0, 8)
        : [{ name: query, cpe: null, product: query }];

    const vulnxAvailable = findVulnxBinary();
    let usedVulnx = false;

    if (vulnxAvailable) {
        for (const tech of searchTerms) {
            try {
                // Search for critical/high CVEs with vulnx
                const cveData = await searchVulnx(tech.product, {
                    limit: 15,
                    severity: 'critical,high',
                });

                if (cveData && cveData.length > 0) {
                    usedVulnx = true;
                    const cves = cveData.map(c => ({
                        id: c.cve_id || c.id || c.cveId || 'N/A',
                        description: (c.cve_description || c.description || '').substring(0, 500),
                        cvss: c.cvss_score || c.cvssScore || c.severity_score || 'N/A',
                        severity: (c.severity || classifySeverity(c.cvss_score || c.cvssScore)).toUpperCase(),
                        published: c.published_at || c.published || c.date_published || 'N/A',
                        attackVector: c.attack_vector || c.attackVector || 'N/A',
                        epss: c.epss?.epss_score || c.epss_score || null,
                        epssPercentile: c.epss?.epss_percentile || c.epss_percentile || null,
                        isKEV: c.is_kev || c.kev || false,
                        hasPOC: c.poc || c.has_poc || c.is_poc || false,
                        isRemote: c.is_remote || c.remote || false,
                        exploitMaturity: c.exploit_maturity || (c.poc ? 'PoC Available' : c.is_kev ? 'In-the-Wild' : 'Unknown'),
                        vendorAdvisory: c.vendor_advisory || c.references?.[0]?.url || null,
                        link: `https://nvd.nist.gov/vuln/detail/${c.cve_id || c.id || c.cveId}`,
                    }));

                    const critical = cves.filter(c => c.severity === 'CRITICAL');
                    const high = cves.filter(c => c.severity === 'HIGH');
                    const withPOC = cves.filter(c => c.hasPOC);
                    const withKEV = cves.filter(c => c.isKEV);

                    results.push({
                        source: 'CVEMap',
                        type: 'cve_findings',
                        confidence: 0.85,
                        data: {
                            technology: tech.name,
                            cpe: tech.cpe || 'N/A',
                            totalCVEs: cves.length,
                            criticalCount: critical.length,
                            highCount: high.length,
                            pocAvailable: withPOC.length,
                            kevCount: withKEV.length,
                            cves,
                            severity: critical.length > 0 ? 'CRITICAL' : 'HIGH',
                            source: 'vulnx/cvemap CLI',
                            link: `https://nvd.nist.gov/vuln/search/results?query=${encodeURIComponent(tech.product)}`,
                        },
                    });
                }

                // Also search for KEV-only results
                const kevData = await searchVulnx(tech.product, {
                    limit: 10,
                    kev: true,
                });

                if (kevData && kevData.length > 0) {
                    const kevCves = kevData.map(c => ({
                        cveId: c.cve_id || c.id || 'N/A',
                        product: tech.name,
                        severity: (c.severity || 'CRITICAL').toUpperCase(),
                        description: (c.cve_description || c.description || '').substring(0, 300),
                        epss: c.epss?.epss_score || c.epss_score || null,
                        exploitMaturity: 'In-the-Wild (CISA KEV)',
                        link: `https://nvd.nist.gov/vuln/detail/${c.cve_id || c.id}`,
                    }));

                    results.push({
                        source: 'CVEMap',
                        type: 'kev_alert',
                        confidence: 0.95,
                        data: {
                            message: `🚨 ${kevCves.length} CVE(s) for ${tech.name} are in CISA's Known Exploited Vulnerabilities catalog!`,
                            vulnerabilities: kevCves,
                            severity: 'CRITICAL',
                            link: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                        },
                    });
                }

                // Search PoC-available CVEs
                const pocData = await searchVulnx(tech.product, {
                    limit: 10,
                    poc: true,
                });

                if (pocData && pocData.length > 0) {
                    results.push({
                        source: 'CVEMap',
                        type: 'poc_available',
                        confidence: 0.9,
                        data: {
                            technology: tech.name,
                            totalWithPOC: pocData.length,
                            cves: pocData.map(c => ({
                                id: c.cve_id || c.id || 'N/A',
                                severity: (c.severity || 'N/A').toUpperCase(),
                                description: (c.cve_description || c.description || '').substring(0, 200),
                                epss: c.epss?.epss_score || null,
                                link: `https://nvd.nist.gov/vuln/detail/${c.cve_id || c.id}`,
                            })),
                            severity: 'HIGH',
                            note: `${pocData.length} CVE(s) for ${tech.name} have public Proof-of-Concept exploits`,
                        },
                    });
                }
            } catch (err) { /* continue */ }
        }
    }

    if (!usedVulnx) {
        for (const tech of searchTerms) {
            await delay(6500);
            const keyword = tech.cpe ? tech.cpe.split(':')[1] : tech.name;
            const cves = await searchNVD(keyword, 10);

            if (cves.length > 0) {
                const critical = cves.filter(c => c.severity === 'CRITICAL' || c.severity === 'HIGH');
                const recent = cves.filter(c => {
                    const pub = new Date(c.published);
                    return pub.getFullYear() >= 2023;
                });

                const relevantCVEs = [...new Map([...critical, ...recent].map(c => [c.cveId, c])).values()].slice(0, 10);

                if (relevantCVEs.length > 0) {
                    results.push({
                        source: 'CVEMap',
                        type: 'cve_findings',
                        confidence: 0.75,
                        data: {
                            technology: tech.name,
                            cpe: tech.cpe || 'N/A',
                            totalCVEs: cves.length,
                            criticalCount: critical.filter(c => c.severity === 'CRITICAL').length,
                            cves: relevantCVEs.map(c => ({
                                id: c.cveId,
                                description: c.description,
                                cvss: c.cvssScore,
                                severity: c.severity,
                                published: c.published,
                                attackVector: c.attackVector,
                                link: `https://nvd.nist.gov/vuln/detail/${c.cveId}`,
                            })),
                            severity: critical.length > 0 ? 'CRITICAL' : 'HIGH',
                            source: 'NVD API (fallback)',
                            link: `https://nvd.nist.gov/vuln/search/results?query=${encodeURIComponent(keyword)}`,
                        },
                    });
                }
            }
        }

        // Check CISA KEV cross-reference
        if (results.length > 0) {
            try {
                const kev = await fetchCISAKEV();
                const foundCveIds = results.flatMap(r => (r.data.cves || []).map(c => c.id));
                const kevMatches = kev.filter(k => foundCveIds.includes(k.cveID));

                if (kevMatches.length > 0) {
                    results.push({
                        source: 'CVEMap',
                        type: 'kev_alert',
                        confidence: 0.95,
                        data: {
                            message: `🚨 ${kevMatches.length} CVE(s) are in CISA's Known Exploited Vulnerabilities catalog!`,
                            vulnerabilities: kevMatches.map(k => ({
                                cveId: k.cveID,
                                vendorProject: k.vendorProject,
                                product: k.product,
                                name: k.vulnerabilityName,
                                shortDescription: k.shortDescription,
                                dateAdded: k.dateAdded,
                                dueDate: k.dueDate,
                                requiredAction: k.requiredAction,
                                link: `https://nvd.nist.gov/vuln/detail/${k.cveID}`,
                            })),
                            severity: 'CRITICAL',
                            link: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                        },
                    });
                }
            } catch (e) { }
        }
    }

    if (results.length > 0) {
        const allCVEs = results.filter(r => r.type === 'cve_findings').flatMap(r => r.data.cves || []);
        const critCount = allCVEs.filter(c => c.severity === 'CRITICAL').length;
        const highCount = allCVEs.filter(c => c.severity === 'HIGH').length;
        const medCount = allCVEs.filter(c => c.severity === 'MEDIUM').length;
        const lowCount = allCVEs.filter(c => c.severity === 'LOW').length;
        const withEPSS = allCVEs.filter(c => c.epss && c.epss > 0.5);
        const withPOC = allCVEs.filter(c => c.hasPOC);
        const withKEV = allCVEs.filter(c => c.isKEV);

        // Build technology-to-CVE mapping
        const techCVEMap = {};
        results.filter(r => r.type === 'cve_findings').forEach(r => {
            const tech = r.data.technology || r.data.product || 'Unknown';
            if (!techCVEMap[tech]) techCVEMap[tech] = [];
            (r.data.cves || []).forEach(c => techCVEMap[tech].push(c));
        });

        // Build sorted CVE list (top 30 by severity then CVSS)
        const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
        const topCVEs = [...allCVEs]
            .sort((a, b) => (sevOrder[a.severity] || 9) - (sevOrder[b.severity] || 9) || (b.cvss || 0) - (a.cvss || 0))
            .slice(0, 30)
            .map(c => ({
                id: c.id, cvss: c.cvss, severity: c.severity,
                description: (c.description || '').substring(0, 200),
                published: c.published, epss: c.epss,
                hasPOC: c.hasPOC || false, isKEV: c.isKEV || false,
                technology: Object.keys(techCVEMap).find(t => techCVEMap[t].some(x => x.id === c.id)) || '',
                link: c.link || `https://nvd.nist.gov/vuln/detail/${c.id}`,
            }));

        results.unshift({
            source: 'CVEMap',
            type: 'cve_summary',
            confidence: 0.88,
            data: {
                domain: query,
                totalVulnerabilities: allCVEs.length,
                critical: critCount,
                high: highCount,
                medium: medCount,
                low: lowCount,
                pocAvailable: withPOC.length,
                activelyExploited: withKEV.length,
                highEPSS: withEPSS.length,
                technologiesScanned: searchTerms.length,
                technologies: searchTerms.slice(0, 20),
                techCVEBreakdown: Object.entries(techCVEMap).map(([tech, cves]) => ({
                    technology: tech,
                    total: cves.length,
                    critical: cves.filter(c => c.severity === 'CRITICAL').length,
                    high: cves.filter(c => c.severity === 'HIGH').length,
                })).sort((a, b) => b.critical - a.critical || b.total - a.total),
                topCVEs,
                dataSource: usedVulnx ? 'ProjectDiscovery vulnx/cvemap' : 'NVD API',
                severity: critCount > 0 ? 'CRITICAL' : highCount > 0 ? 'HIGH' : 'MEDIUM',
                link: `https://nvd.nist.gov/vuln/search/results?query=${encodeURIComponent(query)}`,
            },
        });
    }

    return results;
}

module.exports = { cveMapSearch };
