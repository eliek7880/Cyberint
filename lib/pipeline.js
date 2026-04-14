const fs = require('fs');
const path = require('path');

const { probeHosts }        = require('./engines/httpxProbe');
const { scanWithNuclei }    = require('./engines/nucleiScan');
const { crawlWithKatana }   = require('./engines/katanaCrawl');
const { runSqlmap }         = require('./engines/sqlmap');
const { techDetect }        = require('./engines/techDetect');
const { sslAnalyzerSearch } = require('./engines/sslAnalyzer');
const { wafDetect }         = require('./engines/wafDetect');
const { shodanFreeSearch }  = require('./engines/shodanFree');
const { nmapScan }          = require('./engines/nmapScan');
const { runNikto }          = require('./engines/nikto');
const { runZapScan }        = require('./engines/zapScan');
const { hibpSearch }        = require('./engines/hibp');
const { dnsLookup }         = require('./engines/dns');

const ts = () => new Date().toISOString();

const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
function isPublicIP(ip) {
    if (!IP_RE.test(ip)) return false;
    const p = ip.split('.').map(Number);
    return !(p[0] === 10 || p[0] === 127 ||
        (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
        (p[0] === 192 && p[1] === 168) ||
        p[0] === 0 || p[0] >= 224);
}

const SENSITIVE_PATTERNS = [
    'admin', 'administrator', 'panel', 'manager', 'backend', 'dashboard',
    'dev', 'develop', 'development', 'staging', 'stage', 'test', 'uat',
    'vpn', 'remote', 'citrix', 'rdp', 'ssh', 'ftp', 'sftp',
    'api', 'api2', 'v1', 'v2', 'rest', 'graphql', 'gql',
    'db', 'database', 'mysql', 'postgres', 'mongo', 'redis', 'elastic',
    'backup', 'bak', 'old', 'archive', 'legacy',
    'git', 'gitlab', 'github', 'svn', 'repo', 'code', 'ci', 'cd', 'jenkins',
    'jira', 'confluence', 'wiki', 'docs', 'internal', 'intranet', 'corp',
    'mail', 'smtp', 'mx', 'webmail', 'email',
    'login', 'auth', 'oauth', 'sso', 'ldap', 'portal',
    'monitor', 'metrics', 'grafana', 'kibana', 'prometheus', 'zabbix',
    'phpmyadmin', 'adminer', 'wp-admin', 'cpanel', 'plesk', 'webmin',
];
function isSensitiveSubdomain(sub) {
    const label = sub.split('.')[0].toLowerCase();
    return SENSITIVE_PATTERNS.some(p => label === p || label.includes(p));
}

function buildContext(results, rootDomain) {
    const ctx = {
        subdomains:     new Set([rootDomain]),
        ips:            new Set(),
        emails:         new Set(),
        technologies:   new Set(),
        cveIds:         new Set(),
        openPorts:      new Map(),   // ip → Set<portNum>
        services:       new Map(),   // ip → [{port, service, version, banner}]
        registrantEmail: null,
        registrantOrg:   null,
        liveUrls:       new Set(),
        loginUrls:      new Set(),
        formUrls:       new Set(),
        apiUrls:        new Set(),
        sensitiveUrls:  new Set(),
        wafByHost:      new Map(),   // host → {wafName, bypassDifficulty}
        sslByHost:      new Map(),   // host → {grade, expiringSoon, sanSubs}
        techByHost:     new Map(),   // host → Set<techName>
        interestingSubs: new Set(),
        vulnFindings:   [],
        sqliFindings:   [],
        corrInsights:   [],
        newSubsCount: 0,
        newIPsCount: 0
    };

    const addSub = s => {
        if (s && typeof s === 'string' && (s === rootDomain || s.endsWith('.' + rootDomain))) {
            const cleaned = s.toLowerCase().trim().replace(/^\*\./, '');
            if (!ctx.subdomains.has(cleaned)) {
                ctx.subdomains.add(cleaned);
                ctx.newSubsCount++;
            }
            if (isSensitiveSubdomain(cleaned)) ctx.interestingSubs.add(cleaned);
        }
    };
    const addIP = v => { if (isPublicIP(v)) { if(!ctx.ips.has(v)) ctx.newIPsCount++; ctx.ips.add(v); } };
    const addEmail = e => { if (e && typeof e === 'string' && e.includes('@')) ctx.emails.add(e.toLowerCase().trim()); };
    const addTech = t => {
        const name = (typeof t === 'string' ? t : t?.name || '').toLowerCase().trim().replace(/\s+/g, '-');
        if (name.length > 1) ctx.technologies.add(name);
    };
    const addCVE = c => { if (c && typeof c === 'string' && c.toUpperCase().startsWith('CVE-')) ctx.cveIds.add(c.toUpperCase()); };

    results.forEach(r => {
        const d = r.data || {};
        addSub(d.subdomain); addSub(d.domain); addSub(d.host); addSub(d.fqdn);
        if (Array.isArray(d.subdomains)) d.subdomains.forEach(addSub);
        if (Array.isArray(d.activeSubdomains)) d.activeSubdomains.forEach(s => addSub(s.subdomain || s));
        if (Array.isArray(d.subdomainList)) d.subdomainList.forEach(addSub);
        if (r.type === 'cert_subdomain' && d.name) addSub(d.name);
        if (Array.isArray(d.historicalSubdomains)) d.historicalSubdomains.forEach(addSub);
        if (Array.isArray(d.san)) d.san.forEach(addSub);
        if (r.type === 'subdomain_bruteforce' && Array.isArray(d.found)) {
            d.found.forEach(s => typeof s === 'string' ? addSub(s) : addSub(s?.subdomain));
        }
        if (r.type === 'dns_records' && Array.isArray(d.records)) {
            d.records.forEach(rec => { const v = typeof rec === 'string' ? rec : rec?.value; if (v && v.endsWith(rootDomain)) addSub(v); });
        }
        ['url', 'link'].forEach(k => { if (d[k] && typeof d[k] === 'string') { try { addSub(new URL(d[k]).hostname); } catch {} } });

        if (d.ip) addIP(d.ip);
        if (d.resolved_ip) addIP(d.resolved_ip);
        if (Array.isArray(d.addresses)) d.addresses.forEach(a => addIP(typeof a === 'string' ? a : a?.address));
        if (Array.isArray(d.uniqueIPs)) d.uniqueIPs.forEach(addIP);
        if (Array.isArray(d.ips)) d.ips.forEach(addIP);
        if (Array.isArray(d.records)) d.records.forEach(rec => addIP(typeof rec === 'string' ? rec : rec?.value));
        if (Array.isArray(d.hostnames)) { d.hostnames.forEach(h => { if (isPublicIP(h)) addIP(h); else addSub(h); }); }

        addEmail(d.email); addEmail(d.value);
        if (Array.isArray(d.emails)) d.emails.forEach(addEmail);
        if (r.type === 'domain_registration') {
            addEmail(d.registrantEmail);
            if (d.registrantEmail) ctx.registrantEmail = d.registrantEmail;
            if (d.registrantOrg) ctx.registrantOrg = d.registrantOrg;
        }

        if (Array.isArray(d.technologies)) d.technologies.forEach(addTech);
        if (Array.isArray(d.tech)) d.tech.forEach(addTech);
        if (d.serverHeader) addTech(d.serverHeader);

        if (Array.isArray(d.vulnerabilities)) d.vulnerabilities.forEach(addCVE);
        if (Array.isArray(d.cves)) d.cves.forEach(c => addCVE(c?.id || c));
        if (d.cve) String(d.cve).split(',').map(s => s.trim()).forEach(addCVE);

        if ((d.ip || d.target) && Array.isArray(d.openPorts)) {
            const key = d.ip || d.target;
            if (!ctx.openPorts.has(key)) ctx.openPorts.set(key, new Set());
            d.openPorts.forEach(p => { const pn = typeof p === 'number' ? p : (p?.port || null); if (pn) ctx.openPorts.get(key).add(pn); });
        }
    });

    ctx.newSubsCount = 0; // reset counter after build
    ctx.newIPsCount = 0;
    return ctx;
}

async function resolveToIPs(hostnames) {
    const ips = new Set();
    await Promise.allSettled(hostnames.map(async h => {
        try {
            const res = await dnsLookup(h);
            res.forEach(r => {
                const d = r.data || {};
                if (Array.isArray(d.records)) d.records.forEach(rec => { const v = typeof rec === 'string' ? rec : rec?.value; if (isPublicIP(v)) ips.add(v); });
                if (Array.isArray(d.addresses)) d.addresses.forEach(a => { const v = typeof a === 'string' ? a : a?.address; if (isPublicIP(v)) ips.add(v); });
            });
        } catch {}
    }));
    return [...ips];
}

const SERVICE_NUCLEI_TAGS = {
    'http':      ['http', 'web'],
    'https':     ['http', 'ssl', 'web'],
    'ssh':       ['ssh', 'default-login'],
    'ftp':       ['ftp', 'default-login', 'ftp-misconfig'],
    'smtp':      ['smtp', 'email'],
    'dns':       ['dns'],
    'mysql':     ['mysql', 'default-login', 'database'],
    'postgres':  ['postgresql', 'default-login', 'database'],
    'mongodb':   ['mongodb', 'misconfig', 'database'],
    'redis':     ['redis', 'misconfig', 'database'],
    'elasticsearch': ['elasticsearch', 'misconfig', 'database'],
    'jenkins':   ['jenkins', 'default-login', 'misconfig'],
    'tomcat':    ['tomcat', 'default-login', 'misconfig'],
    'jboss':     ['jboss', 'default-login', 'rce'],
    'weblogic':  ['weblogic', 'default-login', 'rce'],
    'iis':       ['iis', 'misconfig'],
    'apache':    ['apache', 'misconfig'],
    'nginx':     ['nginx', 'misconfig'],
    'wordpress': ['wordpress', 'wp-plugin', 'wp-theme'],
    'drupal':    ['drupal'],
    'joomla':    ['joomla'],
    'phpmyadmin':['phpmyadmin', 'default-login'],
    'cpanel':    ['cpanel', 'default-login'],
    'smb':       ['smb', 'misconfig'],
    'rdp':       ['rdp'],
    'vnc':       ['vnc', 'default-login'],
};

function techToNucleiTags(techSet) {
    const tags = new Set();
    techSet.forEach(t => {
        Object.entries(SERVICE_NUCLEI_TAGS).forEach(([key, vals]) => {
            if (t.includes(key)) vals.forEach(v => tags.add(v));
        });
    });
    return [...tags];
}

function makeInsight(title, severity, description, chain, tools, entities, cves = [], remediation = '') {
    return { type: 'correlation_insight', source: 'AutoCorrelator', confidence: 0.92, data: { title, severity, description, chain, tools, entities, cves, remediation, timestamp: ts() } };
}

const TOOL_RUNNERS = {
    'SSL_ANALYZER': async ({ ctx, query, save, log, corr }) => {
        const subsForSSL = [...ctx.subdomains].slice(0, 15);
        if(!subsForSSL.length) return;
        corr(2, 'SSL_ANALYZER', 'SSL Analyzer', `${subsForSSL.length} subdomains`, 'running');
        log('info', `🔐 [SSL_ANALYZER] Expanding attack surface via SSL SANs...`, 'Correlator');
        
        const sslSettled = await Promise.allSettled(subsForSSL.map(s => sslAnalyzerSearch(s, 'domain').catch(() => [])));
        sslSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            r.value.forEach(item => {
                const d = item.data || {};
                if (Array.isArray(d.san)) {
                    d.san.forEach(s => {
                        if (s && (s === query || s.endsWith('.' + query))) {
                            const cleaned = s.replace(/^\*\./, '');
                            if (!ctx.subdomains.has(cleaned)) { ctx.subdomains.add(cleaned); ctx.newSubsCount++; }
                            if (isSensitiveSubdomain(cleaned)) ctx.interestingSubs.add(cleaned);
                        }
                    });
                }
                if (d.domain) {
                    ctx.sslByHost.set(d.domain, { grade: d.grade || '?', expiringSoon: d.expiringSoon || false, expired: d.expired || false, selfSigned: d.selfSigned || false, protocol: d.protocol, sanSubs: Array.isArray(d.san) ? d.san : [] });
                }
            });
            save(r.value);
        });
        corr(2, 'SSL_ANALYZER', 'SSL Analyzer', `+${ctx.newSubsCount} subdomains`, 'done');
    },
    'DNS': async ({ ctx, query, save, log, corr }) => {
        const subs = [...ctx.subdomains].slice(0, 30);
        corr(2, 'DNS', 'DNS Lookup', `${subs.length} subdomains`, 'running');
        const newIPsFromDNS = await resolveToIPs(subs);
        newIPsFromDNS.forEach(ip => { if (!ctx.ips.has(ip)) { ctx.ips.add(ip); ctx.newIPsCount++; } });
        corr(2, 'DNS', 'DNS Lookup', `+${ctx.newIPsCount} IPs`, 'done');
    },
    'SHODAN_FREE': async ({ ctx, query, save, log, corr }) => {
        const ipList = [...ctx.ips].slice(0, 10);
        if(!ipList.length) return;
        corr(3, 'SHODAN_FREE', 'Shodan Free', `${ipList.length} IPs`, 'running');
        log('info', `🔭 [SHODAN_FREE] Shodan InternetDB on ${ipList.length} IPs...`, 'Shodan');
        
        let shodanNew = 0;
        const shodanSettled = await Promise.allSettled(ipList.map(ip => shodanFreeSearch(ip, 'ip').catch(() => [])));
        shodanSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            r.value.forEach(item => {
                const d = item.data || {};
                if (Array.isArray(d.hostnames)) {
                    d.hostnames.forEach(h => { if (h.endsWith(query) && !ctx.subdomains.has(h)) { ctx.subdomains.add(h); shodanNew++; } });
                }
                if (d.ip) {
                    if (!ctx.openPorts.has(d.ip)) ctx.openPorts.set(d.ip, new Set());
                    if (Array.isArray(d.openPorts)) { d.openPorts.forEach(p => { const pn = typeof p === 'number' ? p : p?.port; if (pn) ctx.openPorts.get(d.ip).add(pn); }); }
                    if (Array.isArray(d.vulnerabilities)) { d.vulnerabilities.forEach(cve => ctx.cveIds.add(cve)); }
                }
            });
            save(r.value);
        });
        corr(3, 'SHODAN_FREE', 'Shodan Free', `Checked ${ipList.length} IPs`, 'done');
    },
    'NMAP_SCAN': async ({ ctx, query, save, log, corr }) => {
        const nmapTargets = [...ctx.ips].slice(0, 5);
        if(!nmapTargets.length) return;
        corr(3, 'NMAP_SCAN', 'Nmap Scan', `${nmapTargets.length} IPs`, 'running');
        log('info', `🔭 [NMAP_SCAN] Running Nmap on ${nmapTargets.length} IPs...`, 'NmapScan');
        const nmapSettled = await Promise.allSettled(nmapTargets.map(ip => nmapScan(ip, 'ip').catch(() => [])));
        nmapSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            r.value.forEach(item => {
                const d = item.data || {};
                if (d.ip && Array.isArray(d.openPorts)) {
                    if (!ctx.openPorts.has(d.ip)) ctx.openPorts.set(d.ip, new Set());
                    if (!ctx.services.has(d.ip)) ctx.services.set(d.ip, []);
                    d.openPorts.forEach(p => {
                        const pn = p?.port || p;
                        if (pn) ctx.openPorts.get(d.ip).add(pn);
                        if (p?.service) ctx.services.get(d.ip).push(p);
                        if (p?.service) { const sv = p.service.toLowerCase(); SERVICE_NUCLEI_TAGS[sv]?.forEach(tag => ctx.technologies.add(tag)); }
                        if (p?.version) ctx.technologies.add(p.version.toLowerCase().split(' ')[0]);
                        if (Array.isArray(p?.cves)) p.cves.forEach(c => ctx.cveIds.add(c));
                    });
                }
                if (Array.isArray(d.knownCves)) d.knownCves.forEach(c => ctx.cveIds.add(c));
            });
            save(r.value);
        });
        corr(3, 'NMAP_SCAN', 'Nmap Scan', `Scanned ${nmapTargets.length} IPs`, 'done');
    },
    'WAF_DETECT': async ({ ctx, query, save, log, corr }) => {
        const wafTargets = [...ctx.subdomains].slice(0, 15);
        if(!wafTargets.length) return;
        corr(3, 'WAF_DETECT', 'WAF Detection', `${wafTargets.length} hosts`, 'running');
        const wafSettled = await Promise.allSettled(wafTargets.map(s => wafDetect(s, 'domain').catch(() => [])));
        let wafDetected = 0;
        wafSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            r.value.forEach(item => {
                const d = item.data || {};
                if (d.target && d.wafDetected) { ctx.wafByHost.set(d.target, { wafName: d.wafName, bypassDifficulty: d.bypassDifficulty || 'UNKNOWN' }); wafDetected++; }
            });
            save(r.value);
        });
        corr(3, 'WAF_DETECT', 'WAF Detection', `${wafDetected} WAFs found`, 'done');
    },
    'HTTPX_PROBE': async ({ ctx, query, save, log, corr }) => {
        const httpxTargets = [...ctx.subdomains];
        if(!httpxTargets.length) return;
        corr(4, 'HTTPX_PROBE', 'HTTPX Probe', `${httpxTargets.length} hosts`, 'running');
        log('engine', `⚙️ [HTTPX_PROBE] Probing ${httpxTargets.length} hosts...`, 'HTTPX');
        let httpxResults = [];
        try {
            httpxResults = await probeHosts(httpxTargets, 120000);
            save(httpxResults);
        } catch (e) { log('error', `❌ [HTTPX] ${e.message}`, 'HTTPX'); }
        if (httpxResults.filter(r => r.type === 'httpx_probe').length === 0) {
            const fb = await probeHosts([`https://${query}`, `http://${query}`], 30000).catch(() => []);
            httpxResults.push(...fb); save(fb);
        }
        httpxResults.forEach(r => {
            const d = r.data || {};
            if (r.type !== 'httpx_probe' || !d.url) return;
            ctx.liveUrls.add(d.url);
            if (d.isLogin) ctx.loginUrls.add(d.url);
            if (d.isApi) ctx.apiUrls.add(d.url);
            if (d.isSensitive) ctx.sensitiveUrls.add(d.url);
            if (d.ip) ctx.ips.add(d.ip);
            if (d.host && Array.isArray(d.technologies)) {
                if (!ctx.techByHost.has(d.host)) ctx.techByHost.set(d.host, new Set());
                d.technologies.forEach(t => { const name = (typeof t === 'string' ? t : t?.name || '').toLowerCase(); if (name) { ctx.techByHost.get(d.host).add(name); ctx.technologies.add(name); } });
            }
        });
        corr(4, 'HTTPX_PROBE', 'HTTPX Probe', `${ctx.liveUrls.size} live URLs`, 'done');
    },
    'TECH_DETECT': async ({ ctx, query, save, log, corr }) => {
        const liveList = [...ctx.liveUrls];
        const techTargets = [...new Set(liveList.map(u => { try { return new URL(u).hostname; } catch { return null; } }).filter(Boolean))].slice(0, 15);
        if(!techTargets.length) return;
        corr(5, 'TECH_DETECT', 'Tech Detection', `${techTargets.length} targets`, 'running');
        const techSettled = await Promise.allSettled(techTargets.map(h => techDetect(h, 'domain').catch(() => [])));
        techSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            r.value.forEach(item => {
                const d = item.data || {};
                if (d.domain && Array.isArray(d.technologies)) {
                    if (!ctx.techByHost.has(d.domain)) ctx.techByHost.set(d.domain, new Set());
                    d.technologies.forEach(t => { const n = (typeof t === 'string' ? t : t?.name || '').toLowerCase(); if (n) { ctx.techByHost.get(d.domain).add(n); ctx.technologies.add(n); } });
                }
            });
            save(r.value);
        });
        corr(5, 'TECH_DETECT', 'Tech Detection', `${ctx.technologies.size} technologies`, 'done');
    },
    'KATANA_CRAWL': async ({ ctx, query, save, log, corr }) => {
        const liveList = [...ctx.liveUrls].slice(0, 5);
        if(!liveList.length) return;
        corr(5, 'KATANA_CRAWL', 'Katana Crawler', `${liveList.length} live URLs`, 'running');
        log('engine', `⚙️ [KATANA_CRAWL] Katana crawl (depth 3)...`, 'Katana');
        try {
            const katanaResults = await crawlWithKatana(liveList, { depth: 3, timeout: 120000 });
            save(katanaResults);
            katanaResults.forEach(r => {
                const d = r.data || {};
                if (r.type === 'katana_login' && d.url) ctx.loginUrls.add(d.url);
                if (r.type === 'katana_form'  && d.url) ctx.formUrls.add(d.url);
                if (r.type === 'katana_api'   && d.url) ctx.apiUrls.add(d.url);
                if (r.type === 'katana_sensitive' && d.url) ctx.sensitiveUrls.add(d.url);
                if (d.url) { try { const h = new URL(d.url).hostname; if (h.endsWith(query)) ctx.subdomains.add(h); } catch {} }
            });
        } catch (e) { log('error', `❌ [KATANA] ${e.message}`, 'Katana'); }
        corr(5, 'KATANA_CRAWL', 'Katana Crawler', `${ctx.loginUrls.size} logins | ${ctx.formUrls.size} forms`, 'done');
    },
    'NUCLEI_SCAN': async ({ ctx, query, save, log, corr }) => {
        const liveList = [...ctx.liveUrls].slice(0, 20);
        if(!liveList.length) return;
        corr(6, 'NUCLEI_SCAN', 'Nuclei Scan', `${liveList.length} targets`, 'running');
        log('engine', `⚙️ [NUCLEI_SCAN] Nuclei vulnerability scan...`, 'Nuclei');
        const nucleiTechTags = techToNucleiTags(ctx.technologies);
        
        try {
            const nucleiGen = await scanWithNuclei(liveList, { severity: 'low,medium,high,critical', timeout: 180000 });
            let nucleiTech = [];
            if (nucleiTechTags.length > 0) {
                nucleiTech = await scanWithNuclei(liveList.slice(0, 15), { severity: 'medium,high,critical', tags: nucleiTechTags.slice(0, 8), timeout: 120000 });
            }
            
            const nucleiSeen = new Set();
            const allNuclei = [...nucleiGen, ...nucleiTech].filter(r => {
                if (r.type !== 'nuclei_finding') return true;
                const key = `${r.data?.templateId}|${r.data?.host}`;
                if (nucleiSeen.has(key)) return false;
                nucleiSeen.add(key); return true;
            });
            save(allNuclei);
            allNuclei.forEach(r => {
                if (r.type === 'nuclei_finding') {
                    ctx.vulnFindings.push(r);
                    String(r.data?.cve || '').split(',').map(s => s.trim()).forEach(c => { if (c.startsWith('CVE-')) ctx.cveIds.add(c); });
                }
            });
        } catch(e) {}
        corr(6, 'NUCLEI_SCAN', 'Nuclei Scan', `${ctx.vulnFindings.length} findings`, 'done');
    },
    'ZAP_SCAN': async ({ ctx, query, save, log, corr }) => {
        corr(6, 'ZAP_SCAN', 'OWASP ZAP', `${query}`, 'running');
        try {
            const zapResults = await runZapScan(query, 'domain');
            save(zapResults);
        } catch(e) {}
        corr(6, 'ZAP_SCAN', 'OWASP ZAP', `Scan complete`, 'done');
    },
    'NIKTO': async ({ ctx, query, save, log, corr }) => {
        const niktoTargets = [...ctx.liveUrls].slice(0, 3);
        if(!niktoTargets.length) return;
        corr(6, 'NIKTO', 'Nikto', `${niktoTargets.length} targets`, 'running');
        try {
            const settled = await Promise.allSettled(niktoTargets.map(u => runNikto(u, 'domain').catch(() => [])));
            const niktoResults = settled.flatMap(r => r.status === 'fulfilled' ? r.value : []);
            save(niktoResults);
        } catch(e) {}
        corr(6, 'NIKTO', 'Nikto', `Scan complete`, 'done');
    },
    'SQLMAP': async ({ ctx, query, save, log, corr }) => {
        const authTargets = [...new Set([...ctx.loginUrls, ...ctx.formUrls])].slice(0, 6);
        if(!authTargets.length) return;
        corr(7, 'SQLMAP', 'SQLMap', `${authTargets.length} endpoints`, 'running');
        log('engine', `⚙️ [SQLMAP] Injection testing on ${authTargets.length} endpoints...`, 'SQLMap');
        let injTotal = 0;
        for (const target of authTargets) {
            try {
                const sqlRes = await runSqlmap(target, 'domain');
                save(sqlRes);
                const found = (sqlRes || []).filter(r => r.type === 'sql_injection_found');
                if (found.length > 0) {
                    injTotal += found.length;
                    ctx.sqliFindings.push(...found);
                    log('error', `💉 [SQLMap] SQL INJECTION confirmed at: ${target}`, 'SQLMap');
                }
            } catch (e) {}
        }
        corr(7, 'SQLMAP', 'SQLMap', injTotal > 0 ? `${injTotal} INJECTIONS` : `0 injections`, injTotal > 0 ? 'error' : 'done');
    },
    'HIBP': async ({ ctx, query, save, log, corr }) => {
        const emailTargets = [...ctx.emails].slice(0, 8);
        if(!emailTargets.length) return;
        corr(8, 'HIBP', 'Breach Lookup', `${emailTargets.length} emails`, 'running');
        log('engine', `⚙️ [HIBP] Breach lookup for ${emailTargets.length} emails...`, 'HIBP');
        let breachTotal = 0;
        const hibpSettled = await Promise.allSettled(emailTargets.map(e => hibpSearch(e, 'email').catch(() => [])));
        hibpSettled.forEach(r => {
            if (r.status !== 'fulfilled') return;
            save(r.value);
            breachTotal += r.value.filter(x => x.type === 'breach' || x.type === 'confirmed_breach' || x.type === 'hibp_check').length;
        });
        if (breachTotal > 0) log('warning', `⚠️ [HIBP] ${breachTotal} breach exposure(s) found`, 'HIBP');
        corr(8, 'HIBP', 'Breach Lookup', `${breachTotal} breaches`, 'done');
    },
    'CORRELATE': async ({ ctx, query, save, log, corr }) => {
        corr(9, 'CORRELATE', 'Intelligence Synthesis', 'all findings', 'running');
        log('system', '🧠 Phase 9 — Synthesizing cross-tool intelligence...', 'Correlator');
        const insights = [];

        ctx.sqliFindings.forEach(f => {
            const url  = f.data?.targetUrl || '';
            let host = url; try { host = new URL(url).hostname; } catch {}
            const waf  = ctx.wafByHost.get(host);
            if(waf) insights.push(makeInsight(`SQL Injection Confirmed Behind WAF`, 'CRITICAL', `SQL injection at ${url}. Protected by ${waf.wafName}.`, 'HTTPX -> Katana -> WAFDetect -> SQLMap', ['SQLMap'], [host], [], 'Review WAF rules.'));
        });

        [...ctx.interestingSubs].slice(0, 5).forEach(sub => {
            const waf  = ctx.wafByHost.get(sub);
            const ssl  = ctx.sslByHost.get(sub);
            const isLive = [...ctx.liveUrls].some(u => u.includes(sub));
            if (isLive && !waf?.wafDetected) insights.push(makeInsight(`Exposed Sensitive Subdomain: ${sub}`, ssl?.expired ? 'HIGH' : 'MEDIUM', `${sub} is live and NOT WAF-protected.`, 'DNS -> HTTPX -> WAFDetect', ['HTTPX'], [sub], [], 'Apply WAF.'));
        });

        const criticalCVEPorts = [];
        ctx.services.forEach((services, ip) => { services.forEach(svc => { if (Array.isArray(svc.cves) && svc.cves.length > 0) criticalCVEPorts.push({ ip, port: svc.port, service: svc.service, cves: svc.cves }); }); });
        if (criticalCVEPorts.length > 0) insights.push(makeInsight(`CVE-Linked Service: ${criticalCVEPorts[0].service}`, 'HIGH', `${criticalCVEPorts[0].ip}:${criticalCVEPorts[0].port} has ${criticalCVEPorts[0].cves.join(', ')}`, 'Nmap -> Correlation', ['NmapScan'], [criticalCVEPorts[0].ip], criticalCVEPorts[0].cves));

        save(insights);
        
        // --- AI Executive Summary Generation ---
        log('system', '🤖 Generating AI Executive Summary...', 'Correlator');
        
        let summaryText = `EXECUTIVE SUMMARY FOR ${query}\n\n`;
        summaryText += `Our reconnaissance engines have analyzed the external attack surface for ${query}, discovering ${ctx.subdomains.size} unique subdomains, ${ctx.ips.size} IP addresses, and ${ctx.liveUrls.size} live web endpoints. During the infrastructure mapping phase, we identified ${ctx.openPorts.size} hosts with open ports and confirmed ${ctx.technologies.size} distinct technologies in use.\n\n`;
        
        let riskLvl = 'LOW';
        if (ctx.cveIds.size > 0 || ctx.sqliFindings.length > 0) riskLvl = 'CRITICAL';
        else if (ctx.vulnFindings.length > 0) riskLvl = 'HIGH';
        else if (ctx.apiUrls.size > 3 || insights.length > 2) riskLvl = 'MEDIUM';
        
        summaryText += `SECURITY POSTURE ASSESSMENT: ${riskLvl} RISK\n`;
        if (riskLvl === 'CRITICAL' || riskLvl === 'HIGH') {
            summaryText += `The external posture poses severe risks. We identified ${ctx.cveIds.size} potential CVE exposures, ${ctx.vulnFindings.length} misconfigurations, and ${ctx.sqliFindings.length} critical injection vectors. Immediate remediation is required for highly exposed services.\n\n`;
        } else if (riskLvl === 'MEDIUM') {
            summaryText += `The attack surface is moderately exposed. While no immediately exploitable critical vulnerabilities were found via automated scanning, the presence of ${ctx.apiUrls.size} APIs and multiple login portals warrants a manual penetration test.\n\n`;
        } else {
            summaryText += `The external perimeter appears well-maintained. Limited exposed services and proper WAF protections effectively reduce the attack surface. Standard continuous monitoring is recommended.\n\n`;
        }
        
        summaryText += `Key Findings Correlation yielded ${insights.length} highly contextual insights. `;
        if (insights.length > 0) {
            summaryText += `Notable risk avenues include: ${insights.slice(0,2).map(i => i.data.title).join(', ')}. `;
        }
        summaryText += `We strongly recommend reviewing the correlated insights matrix and patching identified CVEs in the underlying tech stack.`;

        const aiSummaryFinding = {
            type: 'ai_executive_summary',
            source: 'AI-Correlation',
            confidence: 1.0,
            data: {
                title: `AI Executive Summary: ${query}`,
                summary: summaryText,
                riskLevel: riskLvl,
                severity: riskLvl === 'CRITICAL' || riskLvl === 'HIGH' ? 'HIGH' : 'INFO'
            }
        };
        save([aiSummaryFinding]);

        corr(9, 'CORRELATE', 'Intelligence Synthesis', `${insights.length} insights`, 'done');
    }
};

function loadPipelineConfig() {
    try {
        const configPath = path.join(__dirname, '../config/pipelines.json');
        return JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (e) {
        console.error('Failed to load pipelines.json', e);
        return { pipelines: [] };
    }
}

// Builds execution batches based on topological sort of the visual DAG
function buildExecutionDAG(pipeline) {
    if (!pipeline.visual || !pipeline.visual.nodes || !pipeline.visual.connections) {
        // Fallback linearly by phase
        const grouped = {};
        pipeline.steps.forEach(step => {
            const ph = step.phase || 1;
            if(!grouped[ph]) grouped[ph] = [];
            grouped[ph].push(step);
        });
        return Object.keys(grouped).sort((a,b)=>a-b).map(k => grouped[k]);
    }

    const { nodes, connections } = pipeline.visual;
    const inDegree = {};
    const adj = {};
    nodes.forEach(n => { inDegree[n.id] = 0; adj[n.id] = []; });
    connections.forEach(([u, v]) => {
        if(adj[u] && typeof inDegree[v] !== 'undefined') {
            adj[u].push(v);
            inDegree[v]++;
        }
    });

    const levels = [];
    let queue = nodes.filter(n => inDegree[n.id] === 0);
    
    while(queue.length > 0) {
        levels.push(queue);
        const nextQueue = [];
        for(let node of queue) {
            adj[node.id].forEach(v => {
                inDegree[v]--;
                if(inDegree[v] === 0) {
                    const n = nodes.find(x => x.id === v);
                    if(n) nextQueue.push(n);
                }
            });
        }
        queue = nextQueue;
    }
    return levels;
}

async function runCorrelationPipeline(session, aggregator, send) {
    if (!session || session.queryType !== 'domain') return;

    const query   = session.query;
    const log  = (lvl, msg, eng)  => send('log',        { level: lvl, message: msg, engine: eng, timestamp: ts() });
    const corr = (ph, nm, tl, inp, st) => send('corr_phase', { phase: ph, name: nm, tool: tl, input: inp, status: st, timestamp: ts() });
    const save = items => { if (items?.length) aggregator.addResults(session.id, items); };

    const pipelinesConfig = loadPipelineConfig();
    const activePipeline = pipelinesConfig.pipelines.find(p => p.enabled) || pipelinesConfig.pipelines[0];
    if(!activePipeline) {
        log('error', `❌ No active pipeline found in config.`, 'Correlator');
        return;
    }
    
    log('system', `🚀 Loading Pipeline: [${activePipeline.name}]`, 'Correlator');

    // 1. Build initial context from Phase 1 scan results
    corr(1, 'Entity Extraction', 'All Engines → Context', 'scan results', 'running');
    const ctx = buildContext(session.results, query);
    corr(1, 'Entity Extraction', 'All Engines → Context', `${ctx.subdomains.size} hosts · ${ctx.ips.size} IPs · ${ctx.cveIds.size} CVEs`, 'done');

    // 2. Build Execution DAG
    const executionLevels = buildExecutionDAG(activePipeline);
    log('info', `📊 DAG Engine built ${executionLevels.length} execution levels from ${activePipeline.name}`, 'Correlator');

    // 3. Execute DAG level by level
    let executedTools = 0;
    
    for (let i = 0; i < executionLevels.length; i++) {
        const levelNodes = executionLevels[i];
        
        await Promise.allSettled(levelNodes.map(async node => {
            // Find tool mapped to node.key or node.tool
            const toolKey = node.key || node.tool;
            if (!toolKey || toolKey === 'START' || toolKey === 'REPORT') return;

            // Check if tool was already completed in Phase 1 (server.js Search) by tracking engine status
            const engStatus = (session.engines || {})[toolKey];
            if (engStatus && engStatus.status === 'completed') {
                return; // Already ran in Phase 1
            }

            // Check registry
            const runner = TOOL_RUNNERS[toolKey];
            if (runner) {
                try {
                    await runner({ ctx, query, save, log, corr, send });
                    executedTools++;
                } catch(e) {
                    log('error', `❌ [${toolKey}] Task Failed: ${e.message}`, 'Correlator');
                }
            } else {
                // Tool doesn't have a specific handler in the pipeline yet (like NEW OSINT tools)
                log('info', `⏩ Pipeline Node [${toolKey}] skipped (no handler or handled externally)`, 'Correlator');
            }
        }));
        
        // After each level, rebuilding context slightly because new results might be added.
        // E.g. HTTPX probing generates new URLs
        // But context objects are primarily sets which update in memory inside runners.
    }

    // Done
    log('system', `║  ✅  DYNAMIC CORRELATION COMPLETE                        ║`, null);
    log('system', `║      ${executedTools} Post-Scan correlation tools executed successfully   ║`, null);

    send('corr_complete', {
        findings: ctx.vulnFindings.length + ctx.sqliFindings.length,
        cves:     ctx.cveIds.size,
        insights: ctx.corrInsights.length || 0,
        sqli:     ctx.sqliFindings.length,
    });
}

module.exports = { runCorrelationPipeline };
