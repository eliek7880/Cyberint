function generateHTMLReport(session, options = {}) {
    const results = session.results || [];
    const summary = session.summary || {};
    const ts = session.threatScore || {};
    const selectedSections = options.sections || null; // null = all

    function shouldInclude(id) {
        if (!selectedSections) return true;
        return selectedSections.includes(id);
    }

    const severityColor = (sev) => {
        const s = (sev || '').toUpperCase();
        if (s === 'CRITICAL') return '#ef4444';
        if (s === 'HIGH') return '#f97316';
        if (s === 'MEDIUM') return '#eab308';
        if (s === 'LOW') return '#22c55e';
        return '#64748b';
    };

    const riskColor = (level) => {
        const l = (level || '').toUpperCase();
        if (l === 'CRITICAL') return '#ef4444';
        if (l === 'HIGH') return '#f97316';
        if (l === 'MEDIUM') return '#eab308';
        return '#22c55e';
    };

    let html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OSINT Report: ${escapeHtml(session.query)}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', Calibri, sans-serif; color: #0a1628; line-height: 1.6; background: #fff; max-width: 900px; margin: 0 auto; padding: 40px 30px; }
  .cover { text-align: center; padding: 80px 0 60px; border-bottom: 4px solid #1d4e89; margin-bottom: 40px; }
  .cover h1 { font-size: 28px; color: #0a1628; margin-bottom: 8px; }
  .cover .subtitle { font-size: 14px; color: #5d6d7e; }
  .cover .target { font-size: 22px; font-weight: 700; color: #1d4e89; margin: 20px 0; }
  .cover .risk-badge { display: inline-block; padding: 6px 20px; border-radius: 4px; font-weight: 700; font-size: 14px; color: white; }
  h2 { font-size: 20px; color: #1d4e89; border-bottom: 2px solid #e5e7eb; padding-bottom: 6px; margin: 30px 0 14px; }
  h3 { font-size: 16px; color: #0a1628; margin: 18px 0 8px; }
  p { margin-bottom: 10px; font-size: 14px; }
  .meta { font-size: 12px; color: #5d6d7e; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th { background: #0a1628; color: white; padding: 8px 10px; text-align: left; font-size: 12px; }
  td { padding: 7px 10px; border-bottom: 1px solid #e5e7eb; }
  tr:nth-child(even) { background: #f8f9fa; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; font-weight: 600; color: white; }
  .finding-card { border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px; margin: 8px 0; }
  .finding-card .source { font-size: 11px; color: #5d6d7e; text-transform: uppercase; }
  .stat-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .stat-box { background: #f1f5f9; border-radius: 6px; padding: 14px; text-align: center; }
  .stat-box .num { font-size: 24px; font-weight: 700; color: #1d4e89; }
  .stat-box .label { font-size: 11px; color: #5d6d7e; }
  .critical-table tr.critical { background: #fef2f2; }
  .critical-table tr.high { background: #fff7ed; }
  .footer { text-align: center; margin-top: 50px; padding-top: 20px; border-top: 2px solid #e5e7eb; font-size: 11px; color: #5d6d7e; }
  @media print { body { padding: 20px; } .no-print { display: none; } }
</style>
</head>
<body>`;

    // Cover page
    if (shouldInclude('cover')) {
        html += `
<div class="cover">
  <h1>CYBER THREAT INTELLIGENCE ASSESSMENT</h1>
  <div class="subtitle">Confidential — For Authorized Use Only</div>
  <div class="target">${escapeHtml(session.query)}</div>
  <div class="risk-badge" style="background:${riskColor(ts.riskLevel)}">${ts.riskLevel || 'UNKNOWN'} RISK — Score: ${ts.score || 'N/A'}/100</div>
  <div class="meta" style="margin-top:16px">
    Generated: ${new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })} |
    Results: ${results.length} findings |
    Type: ${session.queryType || 'N/A'}
  </div>
</div>`;
    }

    // Executive summary
    if (shouldInclude('executive_summary')) {
        html += `<h2>Executive Summary</h2>`;
        html += `<div class="stat-grid">
  <div class="stat-box"><div class="num">${results.length}</div><div class="label">Total Findings</div></div>
  <div class="stat-box"><div class="num">${ts.score || 0}</div><div class="label">Threat Score</div></div>
  <div class="stat-box"><div class="num">${(summary.breaches || []).length}</div><div class="label">Breaches</div></div>
  <div class="stat-box"><div class="num">${(summary.emails || []).length}</div><div class="label">Emails Found</div></div>
</div>`;
        if (summary.criticalFindings > 0 || summary.highFindings > 0) {
            html += `<p style="color:#ef4444;font-weight:600">${summary.criticalFindings || 0} critical and ${summary.highFindings || 0} high severity findings detected.</p>`;
        }
    }

    // Critical findings
    if (shouldInclude('critical_findings')) {
        const critical = results
            .filter(r => r.data && (r.data.severity === 'CRITICAL' || r.data.severity === 'HIGH'))
            .sort((a, b) => (a.data.severity === 'CRITICAL' ? 0 : 1) - (b.data.severity === 'CRITICAL' ? 0 : 1))
            .slice(0, 10);
        if (critical.length > 0) {
            html += `<h2>Top Critical Findings</h2>`;
            html += `<table class="critical-table"><tr><th>#</th><th>Severity</th><th>Category</th><th>Details</th></tr>`;
            critical.forEach((r, i) => {
                const cls = r.data.severity === 'CRITICAL' ? 'critical' : 'high';
                const detail = r.data.email || r.data.domain || r.data.breachName || r.data.title || r.data.ip || r.data.url || '';
                const typeLabel = (r.type || '').replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
                html += `<tr class="${cls}"><td>${i + 1}</td><td><span class="badge" style="background:${severityColor(r.data.severity)}">${r.data.severity}</span></td><td>${escapeHtml(typeLabel)}</td><td>${escapeHtml(String(detail).substring(0, 100))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // AI Analysis
    if (shouldInclude('ai_analysis')) {
        const aiExec = results.find(r => r.type === 'ai_executive_summary');
        const aiAttack = results.find(r => r.type === 'ai_attack_path');
        const aiInsights = results.filter(r => r.type === 'ai_correlation_insight' || r.type === 'correlation_insight');
        const claudeIntel = results.filter(r => (r.type || '').startsWith('claude_') && r.type !== 'claude_leak_error');
        if (aiExec || aiAttack || aiInsights.length > 0 || claudeIntel.length > 0) {
            html += `<h2>AI-Powered Intelligence Analysis</h2>`;
            if (aiExec?.data?.summary) {
                html += `<h3>${escapeHtml(aiExec.data.title || 'AI Executive Assessment')}</h3>`;
                html += `<p>${escapeHtml(aiExec.data.summary)}</p>`;
                if (aiExec.data.topThreats?.length) {
                    html += `<h3>Key Threat Indicators</h3><ul>`;
                    aiExec.data.topThreats.forEach(t => { html += `<li>${escapeHtml(t)}</li>`; });
                    html += `</ul>`;
                }
            }
            if (aiAttack?.data) {
                html += `<h3>Attack Path Analysis</h3>`;
                if (aiAttack.data.attackFeasibility) html += `<p><strong>Feasibility:</strong> ${escapeHtml(aiAttack.data.attackFeasibility)}</p>`;
                if (aiAttack.data.attackPath?.length) {
                    html += `<ol>`;
                    aiAttack.data.attackPath.forEach(s => {
                        const txt = typeof s === 'object' ? (s.step || s.description || JSON.stringify(s)) : String(s);
                        html += `<li>${escapeHtml(txt)}</li>`;
                    });
                    html += `</ol>`;
                }
            }
            if (aiInsights.length > 0) {
                html += `<h3>Cross-Domain Correlations (${aiInsights.length})</h3>`;
                aiInsights.forEach(ins => {
                    const d = ins.data;
                    html += `<p><span class="badge" style="background:${severityColor(d.severity)}">${d.severity || 'HIGH'}</span> <strong>${escapeHtml(d.title || d.insight || '')}</strong></p>`;
                    if (d.description) html += `<p style="margin-left:16px;color:#5d6d7e">${escapeHtml(d.description)}</p>`;
                });
            }
        }
    }

    // Breaches
    if (shouldInclude('breaches')) {
        const breaches = results.filter(r => ['confirmed_breach', 'hibp_breaches', 'credential_leak', 'dehashed_result', 'leak_check_result', 'claude_breach_intel', 'claude_download_intel', 'claude_leak_intel'].includes(r.type));
        if (breaches.length > 0) {
            html += `<h2>Data Breaches & Credential Exposure</h2>`;
            html += `<table><tr><th>Breach/Source</th><th>Severity</th><th>Date</th><th>Details</th></tr>`;
            breaches.forEach(r => {
                const d = r.data;
                const name = d.breachName || d.name || r.source;
                const date = d.breachDate || d.date || '';
                const detail = d.dataClasses ? d.dataClasses.join(', ') : (d.description || d.email || '');
                html += `<tr><td>${escapeHtml(name)}</td><td><span class="badge" style="background:${severityColor(d.severity)}">${d.severity || 'N/A'}</span></td><td>${escapeHtml(date)}</td><td>${escapeHtml(String(detail).substring(0, 150))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // Emails
    if (shouldInclude('emails')) {
        const emails = [...new Set(results.filter(r => r.data && r.data.email).map(r => r.data.email))];
        if (emails.length > 0) {
            html += `<h2>Email Addresses (${emails.length})</h2><ul>`;
            emails.forEach(e => { html += `<li>${escapeHtml(e)}</li>`; });
            html += `</ul>`;
        }
    }

    // Social
    if (shouldInclude('social')) {
        const social = results.filter(r => ['username_match', 'social_profile', 'blackbird_result'].includes(r.type));
        if (social.length > 0) {
            html += `<h2>Social Media & Digital Presence (${social.length})</h2>`;
            html += `<table><tr><th>Platform</th><th>Username</th><th>URL</th><th>Confidence</th></tr>`;
            social.forEach(r => {
                const d = r.data;
                html += `<tr><td>${escapeHtml(d.platform || r.source)}</td><td>${escapeHtml(d.username || d.name || '')}</td><td>${escapeHtml(d.url || d.link || '')}</td><td>${Math.round((r.confidence || 0) * 100)}%</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // Infrastructure
    if (shouldInclude('infrastructure')) {
        const infra = results.filter(r => ['dns_record', 'ip_geo', 'shodan_result', 'censys_result', 'subdomain_found', 'cert_transparency', 'whois_info', 'tech_detected', 'open_port'].includes(r.type));
        if (infra.length > 0) {
            html += `<h2>Infrastructure Intelligence (${infra.length})</h2>`;
            html += `<table><tr><th>Type</th><th>Source</th><th>Details</th></tr>`;
            infra.slice(0, 50).forEach(r => {
                const d = r.data;
                const detail = d.domain || d.subdomain || d.ip || d.record || d.value || JSON.stringify(d).substring(0, 120);
                html += `<tr><td>${escapeHtml(r.type)}</td><td>${escapeHtml(r.source)}</td><td>${escapeHtml(String(detail).substring(0, 120))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // Vulnerabilities
    if (shouldInclude('vulnerabilities')) {
        const vulns = results.filter(r => ['cve_findings', 'nikto_finding', 'nuclei_finding', 'sqlmap_finding', 'zap_finding'].includes(r.type));
        if (vulns.length > 0) {
            html += `<h2>Vulnerabilities (${vulns.length})</h2>`;
            html += `<table><tr><th>CVE/ID</th><th>Severity</th><th>Source</th><th>Description</th></tr>`;
            vulns.forEach(r => {
                const d = r.data;
                html += `<tr><td>${escapeHtml(d.cveId || d.id || 'N/A')}</td><td><span class="badge" style="background:${severityColor(d.severity)}">${d.severity || 'N/A'}</span></td><td>${escapeHtml(r.source)}</td><td>${escapeHtml(String(d.description || d.title || '').substring(0, 150))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // Threat Intel
    if (shouldInclude('threat_intel')) {
        const threats = results.filter(r => ['dark_web_mention', 'telegram_result', 'paste_exposure', 'threat_feed_match', 'abuse_ch_match'].includes(r.type));
        if (threats.length > 0) {
            html += `<h2>Threat Intelligence (${threats.length})</h2>`;
            html += `<table><tr><th>Category</th><th>Severity</th><th>Details</th></tr>`;
            threats.forEach(r => {
                const d = r.data;
                const detail = d.title || d.description || d.url || d.content || '';
                const typeLabel = (r.type || '').replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
                html += `<tr><td>${escapeHtml(typeLabel)}</td><td><span class="badge" style="background:${severityColor(d.severity)}">${d.severity || 'N/A'}</span></td><td>${escapeHtml(String(detail).substring(0, 150))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // MITRE ATT&CK
    if (shouldInclude('mitre') && session.mitre) {
        const techniques = session.mitre.techniques || [];
        if (techniques.length > 0) {
            html += `<h2>MITRE ATT&CK Mapping</h2>`;
            html += `<table><tr><th>Technique</th><th>Tactic</th><th>Evidence</th></tr>`;
            techniques.forEach(t => {
                html += `<tr><td>${escapeHtml(t.id || '')} — ${escapeHtml(t.name || '')}</td><td>${escapeHtml(t.tactic || '')}</td><td>${escapeHtml(String(t.evidence || '').substring(0, 100))}</td></tr>`;
            });
            html += `</table>`;
        }
    }

    // IOCs
    if (shouldInclude('iocs') && session.iocs) {
        const iocs = session.iocs;
        html += `<h2>Indicators of Compromise</h2>`;
        const iocTypes = ['ips', 'domains', 'emails', 'urls', 'hashes', 'cves'];
        for (const t of iocTypes) {
            const arr = iocs[t] || [];
            if (arr.length > 0) {
                html += `<h3>${t.charAt(0).toUpperCase() + t.slice(1)} (${arr.length})</h3><ul>`;
                arr.slice(0, 20).forEach(v => { html += `<li>${escapeHtml(typeof v === 'string' ? v : v.value || JSON.stringify(v))}</li>`; });
                if (arr.length > 20) html += `<li><em>... and ${arr.length - 20} more</em></li>`;
                html += `</ul>`;
            }
        }
    }

    // Score breakdown
    if (shouldInclude('score_breakdown') && ts.factors) {
        html += `<h2>Threat Score Breakdown</h2>`;
        html += `<table><tr><th>Factor</th><th>Points</th><th>Description</th></tr>`;
        (ts.factors || []).forEach(f => {
            html += `<tr><td>${escapeHtml(f.name || f.factor || '')}</td><td>${f.points || f.score || 0}</td><td>${escapeHtml(f.description || f.reason || '')}</td></tr>`;
        });
        html += `</table>`;
    }

    // Correlation insights
    if (shouldInclude('correlations') && session.correlations) {
        html += `<h2>Correlation Insights</h2>`;
        (session.correlations || []).forEach(c => {
            html += `<div class="finding-card"><strong>${escapeHtml(c.title || c.type || 'Insight')}</strong><p>${escapeHtml(c.description || c.insight || '')}</p></div>`;
        });
    }

    // Footer
    html += `
<div class="footer">
  <p>CONFIDENTIAL — CYBER THREAT INTELLIGENCE ASSESSMENT</p>
  <p>Target: ${escapeHtml(session.query)} | Generated: ${new Date().toISOString()} | FOR AUTHORIZED USE ONLY</p>
</div>
<div class="no-print" style="text-align:center;margin-top:30px">
  <button onclick="window.print()" style="padding:10px 24px;background:#1d4e89;color:white;border:none;border-radius:6px;cursor:pointer;font-size:14px">Print / Save as PDF</button>
</div>
</body></html>`;

    return html;
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Available sections for the section picker
const SECTION_REGISTRY = [
    { id: 'cover', name: 'Cover Page', default: true },
    { id: 'executive_summary', name: 'Executive Summary', default: true },
    { id: 'critical_findings', name: 'Top Critical Findings', default: true },
    { id: 'ai_analysis', name: 'AI Intelligence Analysis', default: true },
    { id: 'breaches', name: 'Data Breaches & Credentials', default: true },
    { id: 'emails', name: 'Email Addresses', default: true },
    { id: 'social', name: 'Social Media & Digital Presence', default: true },
    { id: 'infrastructure', name: 'Infrastructure Intelligence', default: true },
    { id: 'vulnerabilities', name: 'Vulnerabilities', default: true },
    { id: 'threat_intel', name: 'Threat Intelligence', default: true },
    { id: 'mitre', name: 'MITRE ATT&CK Mapping', default: true },
    { id: 'iocs', name: 'Indicators of Compromise', default: true },
    { id: 'score_breakdown', name: 'Threat Score Breakdown', default: true },
    { id: 'correlations', name: 'Correlation Insights', default: true },
    { id: 'timeline', name: 'Timeline', default: true },
    { id: 'dns_security', name: 'DNS Security', default: true },
    { id: 'ssl_analysis', name: 'SSL/TLS Analysis', default: true },
    { id: 'dark_web', name: 'Dark Web Monitoring', default: true },
    { id: 'brute_force', name: 'Brute-Force Findings', default: false },
    { id: 'nikto', name: 'Nikto Scan', default: false },
    { id: 'sqlmap', name: 'SQLMap Scan', default: false },
    { id: 'zap', name: 'ZAP Scan', default: false },
    { id: 'nuclei', name: 'Nuclei Scan', default: false },
    { id: 'pipeline', name: 'Pipeline Results', default: false },
    { id: 'threat_profile', name: 'Threat Profile', default: true },
    { id: 'subdomain_takeover', name: 'Subdomain Takeover', default: true },
    { id: 'shodan_cvedb', name: 'Shodan CVEDB', default: true },
    { id: 'email_rep', name: 'Email Reputation', default: true },
    { id: 'ransomware', name: 'Ransomware Intelligence', default: true },
    { id: 'cloud_enum', name: 'Cloud Enumeration', default: true },
    { id: 'abuse_ipdb', name: 'IP Abuse Intelligence', default: true },
    { id: 'waf', name: 'WAF Detection', default: true },
    { id: 'passive_dns', name: 'Passive DNS', default: true },
    { id: 'threat_feeds', name: 'Threat Feeds', default: true },
    { id: 'url_analysis', name: 'URL Analysis', default: true },
    { id: 'secret_scanning', name: 'Secret Scanning', default: true },
    { id: 'metadata', name: 'Metadata Extraction', default: false },
];

module.exports = { generateHTMLReport, SECTION_REGISTRY, escapeHtml };
