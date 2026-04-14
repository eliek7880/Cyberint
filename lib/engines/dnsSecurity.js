const dns = require('dns').promises;
const axios = require('axios');

const delay = ms => new Promise(r => setTimeout(r, ms));

async function dnsSecuritySearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    const issues = [];
    let securityScore = 100;

    // 1. MX Records
    try {
        const mx = await dns.resolveMx(query);
        const mxHosts = mx.map(r => ({ priority: r.priority, host: r.exchange })).sort((a, b) => a.priority - b.priority);
        results.push({
            source: 'DNSSecurity',
            type: 'mx_records',
            confidence: 0.95,
            data: {
                domain: query,
                records: mxHosts,
                totalMX: mxHosts.length,
                primaryMX: mxHosts[0]?.host,
                emailProvider: identifyEmailProvider(mxHosts[0]?.host || ''),
                severity: 'INFO',
            },
        });
    } catch (e) {
        issues.push({ check: 'MX Records', status: 'MISSING', severity: 'MEDIUM', desc: 'No MX records — domain cannot receive email' });
        securityScore -= 5;
    }

    // 2. SPF Record
    try {
        const txt = await dns.resolveTxt(query);
        const spf = txt.flat().find(r => r.startsWith('v=spf1'));
        if (spf) {
            const spfAnalysis = analyzeSPF(spf);
            results.push({
                source: 'DNSSecurity',
                type: 'spf_record',
                confidence: 0.95,
                data: {
                    domain: query,
                    record: spf,
                    ...spfAnalysis,
                    severity: spfAnalysis.issues.length > 0 ? 'MEDIUM' : 'INFO',
                },
            });
            if (spfAnalysis.issues.length > 0) {
                issues.push(...spfAnalysis.issues.map(i => ({ check: 'SPF', status: 'WEAK', severity: 'MEDIUM', desc: i })));
                securityScore -= spfAnalysis.issues.length * 5;
            }
        } else {
            issues.push({ check: 'SPF', status: 'MISSING', severity: 'HIGH', desc: 'No SPF record — email spoofing possible' });
            securityScore -= 15;
        }
    } catch (e) {
        issues.push({ check: 'SPF', status: 'ERROR', severity: 'MEDIUM', desc: 'Could not check SPF' });
    }

    // 3. DMARC Record
    try {
        const txt = await dns.resolveTxt(`_dmarc.${query}`);
        const dmarc = txt.flat().find(r => r.startsWith('v=DMARC1'));
        if (dmarc) {
            const dmarcAnalysis = analyzeDMARC(dmarc);
            results.push({
                source: 'DNSSecurity',
                type: 'dmarc_record',
                confidence: 0.95,
                data: {
                    domain: query,
                    record: dmarc,
                    ...dmarcAnalysis,
                    severity: dmarcAnalysis.issues.length > 0 ? 'MEDIUM' : 'INFO',
                },
            });
            if (dmarcAnalysis.issues.length > 0) {
                issues.push(...dmarcAnalysis.issues.map(i => ({ check: 'DMARC', status: 'WEAK', severity: 'MEDIUM', desc: i })));
                securityScore -= dmarcAnalysis.issues.length * 5;
            }
        } else {
            issues.push({ check: 'DMARC', status: 'MISSING', severity: 'HIGH', desc: 'No DMARC record — no email authentication policy' });
            securityScore -= 15;
        }
    } catch (e) {
        issues.push({ check: 'DMARC', status: 'MISSING', severity: 'HIGH', desc: 'No DMARC record found' });
        securityScore -= 15;
    }

    // 4. DKIM (check common selectors)
    const dkimSelectors = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'mail', 'dkim', 's1', 's2', 'mandrill', 'amazonses', 'postmark'];
    let dkimFound = false;
    for (const sel of dkimSelectors) {
        try {
            const txt = await dns.resolveTxt(`${sel}._domainkey.${query}`);
            const dkim = txt.flat().find(r => r.includes('v=DKIM1') || r.includes('p='));
            if (dkim) {
                dkimFound = true;
                results.push({
                    source: 'DNSSecurity',
                    type: 'dkim_record',
                    confidence: 0.9,
                    data: {
                        domain: query,
                        selector: sel,
                        record: dkim.substring(0, 200),
                        keyLength: estimateDKIMKeyLength(dkim),
                        severity: 'INFO',
                    },
                });
                break;
            }
        } catch (e) { }
    }
    if (!dkimFound) {
        issues.push({ check: 'DKIM', status: 'NOT_FOUND', severity: 'MEDIUM', desc: 'No DKIM record found (checked common selectors) — email integrity not verifiable' });
        securityScore -= 10;
    }

    // 5. NS Records
    try {
        const ns = await dns.resolveNs(query);
        const nsProvider = identifyDNSProvider(ns[0] || '');
        results.push({
            source: 'DNSSecurity',
            type: 'ns_records',
            confidence: 0.95,
            data: {
                domain: query,
                nameservers: ns,
                provider: nsProvider,
                totalNS: ns.length,
                severity: ns.length < 2 ? 'MEDIUM' : 'INFO',
            },
        });
        if (ns.length < 2) {
            issues.push({ check: 'NS', status: 'WEAK', severity: 'MEDIUM', desc: 'Only 1 nameserver — single point of failure' });
            securityScore -= 5;
        }
    } catch (e) { }

    // 6. CAA Records (Certificate Authority Authorization)
    try {
        const caa = await dns.resolveCaa(query);
        results.push({
            source: 'DNSSecurity',
            type: 'caa_records',
            confidence: 0.9,
            data: {
                domain: query,
                records: caa.map(r => ({ tag: r.tag || r.critical, value: r.value, flags: r.flags })),
                severity: 'INFO',
            },
        });
    } catch (e) {
        issues.push({ check: 'CAA', status: 'MISSING', severity: 'LOW', desc: 'No CAA records — any CA can issue certificates for this domain' });
        securityScore -= 3;
    }

    // 7. All TXT records (look for sensitive info)
    try {
        const txt = await dns.resolveTxt(query);
        const allTxt = txt.flat();
        const sensitivePatterns = /key|token|secret|password|apikey|api_key|auth/i;
        const sensitiveTxt = allTxt.filter(r => sensitivePatterns.test(r) && !r.startsWith('v=spf') && !r.startsWith('v=DMARC'));

        if (sensitiveTxt.length > 0) {
            results.push({
                source: 'DNSSecurity',
                type: 'sensitive_txt',
                confidence: 0.8,
                data: {
                    domain: query,
                    records: sensitiveTxt,
                    severity: 'HIGH',
                    warning: '⚠️ TXT records may contain sensitive information!',
                },
            });
            issues.push({ check: 'TXT', status: 'EXPOSED', severity: 'HIGH', desc: 'Sensitive-looking data in TXT records' });
            securityScore -= 10;
        }

        // Look for verification records (reveals services used)
        const verifications = allTxt.filter(r => /google-site-verification|facebook-domain|ms=|apple-domain|_github-challenge|blitz=|stripe-/i.test(r));
        if (verifications.length > 0) {
            results.push({
                source: 'DNSSecurity',
                type: 'service_verification',
                confidence: 0.9,
                data: {
                    domain: query,
                    verifications: verifications.map(v => identifyVerification(v)),
                    severity: 'INFO',
                    message: `${verifications.length} service verification(s) reveal tools/services used`,
                },
            });
        }
    } catch (e) { }

    // 8. SOA Record
    try {
        const soa = await dns.resolveSoa(query);
        results.push({
            source: 'DNSSecurity',
            type: 'soa_record',
            confidence: 0.9,
            data: {
                domain: query,
                primaryNS: soa.nsname,
                hostmaster: soa.hostmaster,
                serial: soa.serial,
                refresh: soa.refresh,
                retry: soa.retry,
                expire: soa.expire,
                minttl: soa.minttl,
                severity: 'INFO',
            },
        });
    } catch (e) { }

    // Summary
    results.unshift({
        source: 'DNSSecurity',
        type: 'dns_security_summary',
        confidence: 0.95,
        data: {
            domain: query,
            securityScore: Math.max(0, securityScore),
            grade: securityScore >= 85 ? 'A' : securityScore >= 70 ? 'B' : securityScore >= 50 ? 'C' : securityScore >= 30 ? 'D' : 'F',
            totalIssues: issues.length,
            issues,
            hasSPF: !issues.some(i => i.check === 'SPF' && i.status === 'MISSING'),
            hasDMARC: !issues.some(i => i.check === 'DMARC' && i.status === 'MISSING'),
            hasDKIM: dkimFound,
            severity: securityScore < 50 ? 'HIGH' : securityScore < 70 ? 'MEDIUM' : 'INFO',
        },
    });

    return results;
}

function analyzeSPF(record) {
    const issues = [];
    const mechanisms = record.split(' ').filter(p => p && p !== 'v=spf1');

    if (record.includes('+all')) issues.push('SPF uses +all — allows ALL senders (completely ineffective)');
    else if (record.includes('?all')) issues.push('SPF uses ?all (neutral) — does not enforce rejection');
    else if (!record.includes('-all') && !record.includes('~all')) issues.push('SPF missing -all or ~all — no enforcement');

    if (mechanisms.filter(m => m.startsWith('include:')).length > 10) {
        issues.push('SPF has too many includes (>10) — may exceed DNS lookup limit');
    }

    return { mechanisms, enforcement: record.includes('-all') ? 'reject' : record.includes('~all') ? 'softfail' : 'none', issues };
}

function analyzeDMARC(record) {
    const issues = [];
    const policy = (record.match(/p=(\w+)/) || [])[1] || 'none';
    const subPolicy = (record.match(/sp=(\w+)/) || [])[1] || policy;
    const pct = (record.match(/pct=(\d+)/) || [])[1] || '100';
    const rua = (record.match(/rua=([^;]+)/) || [])[1] || null;

    if (policy === 'none') issues.push('DMARC policy is "none" — no enforcement, only monitoring');
    if (parseInt(pct) < 100) issues.push(`DMARC only applies to ${pct}% of messages`);
    if (!rua) issues.push('No DMARC aggregate report URI (rua) — cannot monitor spoofing attempts');

    return { policy, subPolicy, percentage: parseInt(pct), reportUri: rua, issues };
}

function estimateDKIMKeyLength(record) {
    const pMatch = record.match(/p=([A-Za-z0-9+/=]+)/);
    if (!pMatch) return 'unknown';
    const keyLen = pMatch[1].length;
    if (keyLen > 400) return '2048-bit';
    if (keyLen > 200) return '1024-bit';
    return '512-bit (weak)';
}

function identifyEmailProvider(mx) {
    if (!mx) return 'unknown';
    mx = mx.toLowerCase();
    if (mx.includes('google') || mx.includes('gmail')) return 'Google Workspace';
    if (mx.includes('outlook') || mx.includes('microsoft')) return 'Microsoft 365';
    if (mx.includes('protonmail') || mx.includes('proton')) return 'ProtonMail';
    if (mx.includes('zoho')) return 'Zoho Mail';
    if (mx.includes('mimecast')) return 'Mimecast';
    if (mx.includes('barracuda')) return 'Barracuda';
    if (mx.includes('pphosted') || mx.includes('proofpoint')) return 'Proofpoint';
    return mx.split('.').slice(-2).join('.');
}

function identifyDNSProvider(ns) {
    if (!ns) return 'unknown';
    ns = ns.toLowerCase();
    if (ns.includes('cloudflare')) return 'Cloudflare';
    if (ns.includes('awsdns')) return 'AWS Route53';
    if (ns.includes('google')) return 'Google Cloud DNS';
    if (ns.includes('azure')) return 'Azure DNS';
    if (ns.includes('digitalocean')) return 'DigitalOcean';
    if (ns.includes('godaddy') || ns.includes('domaincontrol')) return 'GoDaddy';
    if (ns.includes('namecheap') || ns.includes('registrar-servers')) return 'Namecheap';
    return ns.split('.').slice(-2).join('.');
}

function identifyVerification(txt) {
    if (txt.includes('google-site-verification')) return { service: 'Google Search Console', record: txt.substring(0, 60) };
    if (txt.includes('facebook-domain')) return { service: 'Facebook', record: txt.substring(0, 60) };
    if (txt.includes('ms=')) return { service: 'Microsoft 365', record: txt.substring(0, 60) };
    if (txt.includes('apple-domain')) return { service: 'Apple', record: txt.substring(0, 60) };
    if (txt.includes('_github-challenge')) return { service: 'GitHub Pages', record: txt.substring(0, 60) };
    if (txt.includes('stripe-')) return { service: 'Stripe', record: txt.substring(0, 60) };
    return { service: 'Unknown', record: txt.substring(0, 60) };
}

module.exports = { dnsSecuritySearch };
