const {
    Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell,
    HeadingLevel, AlignmentType, WidthType, BorderStyle, ShadingType,
    PageBreak, Header, Footer, ExternalHyperlink, ImageRun,
} = require('docx');
const fs = require('fs');
const path = require('path');

let aiGenerate, aiLoadConfig;
try {
    const ai = require('./ollamaAI');
    aiGenerate = ai.generate || ai.default?.generate;
    aiLoadConfig = ai.loadAIConfig || ai.default?.loadAIConfig;
} catch { /* AI not available — fallback to static narratives */ }

const COLORS = {
    primary:        '0A1628',
    accent:         '1D4E89',
    accentLight:    '2E6DB4',
    danger:         'C0392B',
    warning:        'D68910',
    success:        '1E8449',
    muted:          '5D6D7E',
    lightBg:        'F2F3F4',
    white:          'FFFFFF',
    black:          '000000',
    tableBorder:    'BDC3C7',
    tableHeader:    '0A1628',
    tableHeaderText:'FFFFFF',
    tableAlt:       'F8F9FA',
    criticalBg:     'FADBD8',
    highBg:         'FDEBD0',
    mediumBg:       'FEF9E7',
    lowBg:          'EAFAF1',
    divider:        '2E6DB4',
    confidential:   'C0392B',
};

function severityColor(sev) {
    const s = (sev || '').toUpperCase();
    if (s === 'CRITICAL') return COLORS.danger;
    if (s === 'HIGH')     return 'E74C3C';
    if (s === 'MEDIUM')   return COLORS.warning;
    if (s === 'LOW')      return COLORS.success;
    return COLORS.muted;
}

function severityBg(sev) {
    const s = (sev || '').toUpperCase();
    if (s === 'CRITICAL') return COLORS.criticalBg;
    if (s === 'HIGH')     return COLORS.highBg;
    if (s === 'MEDIUM')   return COLORS.mediumBg;
    if (s === 'LOW')      return COLORS.lowBg;
    return COLORS.lightBg;
}

// PRIMITIVE BUILDERS
const cellBorders = {
    top:    { style: BorderStyle.SINGLE, size: 1, color: COLORS.tableBorder },
    bottom: { style: BorderStyle.SINGLE, size: 1, color: COLORS.tableBorder },
    left:   { style: BorderStyle.SINGLE, size: 1, color: COLORS.tableBorder },
    right:  { style: BorderStyle.SINGLE, size: 1, color: COLORS.tableBorder },
};

function heading(text, level = HeadingLevel.HEADING_1) {
    return new Paragraph({
        heading: level,
        spacing: { before: 360, after: 140 },
        children: [new TextRun({ text, bold: true, color: COLORS.primary, font: 'Calibri' })],
    });
}
function subHeading(text)     { return heading(text, HeadingLevel.HEADING_2); }
function sectionHeading(text) { return heading(text, HeadingLevel.HEADING_3); }

function bodyText(text, opts = {}) {
    return new Paragraph({
        spacing: { after: 80 },
        children: [new TextRun({
            text,
            size:    opts.size || 20,
            color:   opts.color  || COLORS.primary,
            font:    'Calibri',
            bold:    opts.bold   || false,
            italics: opts.italic || false,
        })],
    });
}

function bulletPoint(text, opts = {}) {
    return new Paragraph({
        bullet: { level: opts.level || 0 },
        spacing: { after: 40 },
        children: [new TextRun({ text, size: 20, color: COLORS.primary, font: 'Calibri' })],
    });
}

function labelValue(label, value) {
    return new Paragraph({
        spacing: { after: 50 },
        children: [
            new TextRun({ text: `${label}: `, size: 20, bold: true, color: COLORS.muted, font: 'Calibri' }),
            new TextRun({ text: String(value ?? 'N/A'), size: 20, color: COLORS.primary, font: 'Calibri' }),
        ],
    });
}

function linkParagraph(label, url) {
    if (!url || url === 'N/A') return bodyText(`${label}: N/A`);
    return new Paragraph({
        spacing: { after: 50 },
        children: [
            new TextRun({ text: `${label}: `, size: 20, bold: true, color: COLORS.muted, font: 'Calibri' }),
            new ExternalHyperlink({
                children: [new TextRun({ text: url, size: 20, color: COLORS.accentLight, underline: {}, font: 'Calibri' })],
                link: url,
            }),
        ],
    });
}

function divider() {
    return new Paragraph({
        spacing: { before: 160, after: 160 },
        border: { bottom: { style: BorderStyle.SINGLE, size: 2, color: COLORS.tableBorder } },
        children: [],
    });
}

function emptyLine() {
    return new Paragraph({ spacing: { after: 120 }, children: [] });
}

function pageBreak() {
    return new Paragraph({ children: [new PageBreak()] });
}

function headerRow(cells, color) {
    return new TableRow({
        tableHeader: true,
        children: cells.map(text => new TableCell({
            borders: cellBorders,
            shading: { type: ShadingType.SOLID, color: color || COLORS.tableHeader },
            children: [new Paragraph({
                spacing: { before: 60, after: 60 },
                children: [new TextRun({ text, bold: true, size: 18, color: COLORS.tableHeaderText, font: 'Calibri' })],
            })],
        })),
    });
}

function dataRow(cells, alt = false) {
    return new TableRow({
        children: cells.map(text => new TableCell({
            borders: cellBorders,
            shading: alt ? { type: ShadingType.SOLID, color: COLORS.tableAlt } : undefined,
            children: [new Paragraph({
                spacing: { before: 50, after: 50 },
                children: [new TextRun({ text: String(text ?? ''), size: 18, color: COLORS.primary, font: 'Calibri' })],
            })],
        })),
    });
}

/** Severity-coded data row — the first cell matching a severity gets a colored background */
function sevRow(cells, sevIndex, alt = false) {
    const sevVal = (cells[sevIndex] || '').toUpperCase();
    return new TableRow({
        children: cells.map((text, i) => new TableCell({
            borders: cellBorders,
            shading: i === sevIndex
                ? { type: ShadingType.SOLID, color: severityBg(sevVal) }
                : (alt ? { type: ShadingType.SOLID, color: COLORS.tableAlt } : undefined),
            children: [new Paragraph({
                spacing: { before: 50, after: 50 },
                children: [new TextRun({
                    text: String(text ?? ''),
                    size: 18,
                    color: i === sevIndex ? severityColor(sevVal) : COLORS.primary,
                    bold: i === sevIndex,
                    font: 'Calibri',
                })],
            })],
        })),
    });
}

function makeTable(headers, rows, opts = {}) {
    if (!rows || rows.length === 0) return null;
    const headerColor = opts.headerColor || COLORS.tableHeader;
    const sevIdx = opts.severityIndex;
    return new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
            headerRow(headers, headerColor),
            ...rows.map((row, i) =>
                sevIdx !== undefined
                    ? sevRow(row, sevIdx, i % 2 === 1)
                    : dataRow(row, i % 2 === 1)
            ),
        ],
    });
}

/**
 * Build a table from an array of rows, enforcing a max row limit.
 * Returns [tableOrNull, omittedNote] — omittedNote is a Paragraph or null.
 */
function limitedTable(headers, allRows, max = 20, opts = {}) {
    if (!allRows || allRows.length === 0) return [null, null];
    const display = allRows.slice(0, max);
    const table = makeTable(headers, display, opts);
    const omitted = allRows.length > max
        ? bodyText(`${allRows.length - max} additional item(s) omitted from this table.`, { italic: true, color: COLORS.muted })
        : null;
    return [table, omitted];
}

// SOURCE NAME SANITIZER — Remove internal tool names
const SOURCE_LABELS = {
    'Shodan':           'Internet Scanning Intelligence',
    'ShodanFree':       'Internet Exposure Analysis',
    'InternetDB':       'Internet-Wide Scan Database',
    'Censys':           'Certificate & Host Intelligence',
    'HIBP':             'Breach Database Intelligence',
    'SecurityTrails':   'DNS & Domain Intelligence',
    'Hunter':           'Email Discovery Intelligence',
    'IntelX':           'Archived Intelligence Records',
    'Dehashed':         'Credential Exposure Database',
    'LeakCheck':        'Credential Verification Service',
    'XposedOrNot':      'Breach Exposure Index',
    'VirusTotal':       'Multi-Engine Threat Analysis',
    'VTDeep':           'Deep File & URL Intelligence',
    'DuckDuckGo':       'Open Web Intelligence',
    'Google':           'Web Intelligence Gathering',
    'DeepDork':         'Advanced Search Intelligence',
    'LinkedIn':         'Professional Network Intelligence',
    'Blackbird':        'Digital Identity Enumeration',
    'WhatsMyName':      'Cross-Platform Account Discovery',
    'Maigret':          'Account Registration Discovery',
    'Gravatar':         'Profile Image Intelligence',
    'DarkWeb':          'Dark Web Intelligence',
    'Telegram':         'Encrypted Channel Intelligence',
    'DNSSecurity':      'DNS Security Assessment',
    'CertTransparency': 'Certificate Transparency Logs',
    'TechDetect':       'Technology Fingerprinting',
    'WebScraper':       'Web Content Analysis',
    'BruteForce':       'Attack Surface Enumeration',
    'Correlator':       'Cross-Domain Correlation',
    'AI-Correlation':   'AI Intelligence Analysis',
    'AI-Orchestrator':  'AI-Driven Assessment',
    'AI-Correlator':    'AI Cross-Reference Analysis',
    'ASNMapper':        'Network Routing Intelligence',
    'GreyNoise':        'IP Reputation Intelligence',
    'DomainSimilarity': 'Brand Impersonation Analysis',
    'ReverseImage':     'Visual Identity Analysis',
    'Wayback':          'Historical Archive Analysis',
    'Nikto':            'Web Server Security Assessment',
    'SQLMap':           'SQL Injection Assessment',
    'ZAPScan':          'Web Application Security Scan',
    'Subfinder':        'Passive Subdomain Discovery',
    'HTTPX':            'Live Host Verification',
    'Nuclei':           'Vulnerability Template Scanning',
    'Katana':           'Web Crawl & Asset Discovery',
    'NmapScan':         'Network Port Scanning',
    'WAFDetect':        'Web Firewall Detection',
    'AbuseIPDB':        'IP Abuse Intelligence',
    'CloudEnum':        'Cloud Service Enumeration',
    'SecretScanner':    'Exposed Secret Detection',
    'ClaudeLeakSearch': 'AI Breach Intelligence',
    'ProxyNovaCOMB':    'COMB Credential Intelligence',
    'BreachDetector':   'Breach Detection Intelligence',
    'FullHunt':         'Full Host Intelligence',
    'Netlas':           'Internet Census Intelligence',
    'URLScan':          'URL Reputation Analysis',
    'WebScreenshot':    'Visual Web Intelligence',
};

function sanitizeSource(source) {
    return SOURCE_LABELS[source] || (source || 'Intelligence Analysis')
        .replace(/([A-Z])/g, ' $1').trim()
        .replace(/\b\w/g, c => c.toUpperCase());
}

function intelligenceCategory(type) {
    if (!type) return 'General Intelligence';
    const map = {
        'confirmed_breach':      'Confirmed Data Breach',
        'hibp_breaches':         'Breach Database Match',
        'credential_leak':       'Credential Exposure',
        'dehashed_result':       'Credential Exposure',
        'leak_check_result':     'Credential Verification',
        'claude_breach_intel':   'AI Breach Intelligence',
        'claude_download_intel': 'Breach Download Intelligence',
        'claude_leak_intel':     'Leak Intelligence',
        'claude_related_leak':   'Related Breach Intelligence',
        'claude_leak_risk':      'Leak Risk Assessment',
        'username_match':        'Account Registration',
        'social_profile':        'Social Media Presence',
        'blackbird_result':      'Digital Identity Match',
        'dns_record':            'DNS Record',
        'ip_geo':                'IP Geolocation',
        'subdomain_found':       'Subdomain Discovery',
        'cert_transparency':     'Certificate Intelligence',
        'whois_info':            'Domain Registration',
        'tech_detected':         'Technology Detection',
        'open_port':             'Open Port/Service',
        'cve_findings':          'Known Vulnerability',
        'nikto_finding':         'Web Server Vulnerability',
        'nuclei_finding':        'Template-Based Detection',
        'sqlmap_finding':        'SQL Injection Finding',
        'zap_finding':           'Web App Vulnerability',
        'dark_web_mention':      'Dark Web Reference',
        'telegram_result':       'Encrypted Channel Mention',
        'paste_exposure':        'Paste Site Exposure',
        'threat_feed_match':     'Threat Feed Match',
        'infostealer_log':       'Infostealer Detection',
        'ai_executive_summary':  'AI Executive Assessment',
        'ai_attack_path':        'AI Attack Path Analysis',
        'ai_correlation_insight':'AI Correlation Insight',
        'correlation_insight':   'Cross-Domain Correlation',
        'host_scan':             'Host Exposure Analysis',
        'exposed_host':          'Exposed Service',
        'security_headers':      'Security Header Assessment',
        'technology_stack':      'Technology Fingerprint',
        'domain_registration':   'Domain Registration Record',
        'ssl_certificate':       'SSL/TLS Assessment',
        'geolocation':           'Geolocation Intelligence',
        'employee_summary':      'Workforce Intelligence',
        'employee_profile':      'Personnel Record',
        'company_page':          'Corporate Intelligence',
        'data_broker_record':    'Data Aggregator Exposure',
        'github_exposure':       'Code Repository Exposure',
        'lookalike_domain':      'Domain Impersonation Threat',
        'kev_alert':             'Actively Exploited Vulnerability',
        'subdomain_takeover_vulnerable': 'Subdomain Takeover Vulnerability',
        'shodancvedb_cve':       'Vulnerability Intelligence',
        'email_reputation':      'Email Reputation Intelligence',
        'email_reputation_alert':'Email Reputation Alert',
        'email_breach_summary':  'Email Breach Summary',
        'email_social_profiles': 'Email-Linked Social Profiles',
        'ransomware_victim':     'Ransomware Victim Listing',
        'ransomware_post':       'Ransomware Group Post',
        'ransomware_summary':    'Ransomware Intelligence Summary',
        'cloud_bucket_public':   'Public Cloud Storage Exposure',
        'cloud_bucket_private':  'Private Cloud Storage Discovery',
        'ip_abuse_report':       'IP Abuse Intelligence',
        'ip_reputation':         'IP Reputation Assessment',
        'waf_detection':         'Web Application Firewall Detection',
        'port_scan':             'Network Port Discovery',
        'internetdb_scan':       'Internet-Wide Scan Match',
        'passive_dns_record':    'Historical DNS Record',
        'leaked_secret':         'Leaked Secret Detection',
        'code_exposure':         'Source Code Exposure',
        'malware_match':         'Malware Identification',
        'phishing_check':        'Phishing Detection',
        'malware_url':           'Malicious URL Detection',
        'url_analysis':          'URL Intelligence',
        'crypto_wallet':         'Cryptocurrency Wallet Intelligence',
        'git_exposure':          'Git Repository Exposure',
        'virustotal_report':     'Antivirus Intelligence',
        'otx_report':            'Threat Pulse Intelligence',
        'gravatar_profile':      'Gravatar Profile Intelligence',
        'behavioral_profile':    'Digital Behavior Profile',
        'linked_account':        'Linked Account Discovery',
        'website_screenshot':    'Website Visual Documentation',
        'comb_summary':          'COMB Credential Intelligence',
        'comb_credential':       'COMB Credential Exposure',
        'comb_exposure':         'COMB Credential Exposure',
        'xposed_check':          'Breach Exposure Verification',
        'phone_analysis':        'Phone Intelligence',
        'carrier_info':          'Carrier Intelligence',
        'passive_dns':           'Passive DNS Intelligence',
        'poc_available':         'Public Exploit Available',
        'port_risk_analysis':    'Port Risk Assessment',
    };
    return map[type] || formatType(type);
}

function formatType(type) {
    if (!type) return 'Unknown';
    return type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

// GLOBAL DEDUPLICATION ENGINE

/**
 * Build a global deduplication key for a result.
 * Normalizes URLs, combines source+type+key_data to ensure the same
 * finding from different engines appears only once.
 */
function globalDedupKey(r) {
    const d = r.data || {};
    const type = r.type || '';

    // Normalize URL
    const rawUrl = d.url || d.link || d.downloadUrl || '';
    const normUrl = rawUrl.replace(/^https?:\/\//, '').replace(/\/+$/, '').toLowerCase();

    // Key data depending on type
    if (type.includes('breach') || type === 'confirmed_breach' || type === 'hibp_breaches') {
        return `breach:${(d.breachName || d.breachTitle || d.title || '').toLowerCase().trim()}`;
    }
    if (type === 'credential_leak' || type === 'dehashed_result' || type === 'leak_check_result') {
        return `cred:${(d.email || d.username || '').toLowerCase()}:${(d.source || d.breachName || '').toLowerCase()}`;
    }
    if (type === 'comb_summary' || type === 'comb_credential' || type === 'comb_exposure') {
        return `comb:${type}:${(d.email || d.username || '').toLowerCase()}:${(d.source || r.source || '')}`;
    }
    if (type === 'username_match' || type === 'social_profile' || type === 'blackbird_result') {
        return `profile:${(d.platform || '').toLowerCase()}:${(d.username || '').toLowerCase()}`;
    }
    if (type === 'cve_findings') {
        return `cvefindings:${(d.technology || d.product || '').toLowerCase()}`;
    }
    if (type === 'cve_summary' || type === 'shodancvedb_summary') {
        return `cvesummary:${r.source}:${(d.technology || d.product || '')}:${(d.totalCVEs || d.total || '')}`;
    }
    if (type.includes('cve') || type === 'nuclei_finding') {
        return `vuln:${(d.cveId || d.templateId || d.id || '').toLowerCase()}:${(d.host || d.ip || '').toLowerCase()}`;
    }
    if (type === 'subdomain_found' || type === 'subdomain') {
        return `sub:${(d.subdomain || d.host || d.value || '').toLowerCase()}`;
    }
    if (type === 'open_port' || type === 'port_scan' || type === 'port_scan_summary' || type === 'service_detection') {
        return `port:${(d.ip || d.host || d.target || '')}:${d.port || ''}:${type}`;
    }
    if (r.source === 'WebSecurityScanner') {
        return `aivuln:${type}:${(d.url || d.path || d.header || '').toLowerCase()}`;
    }
    if (type === 'website_analysis' || type === 'website_screenshot') {
        return `web:${type}:${(d.url || d.domain || '')}`;
    }
    if (type === 'metadata_extraction' || type === 'robots_txt' || type === 'sitemap_analysis' || type === 'page_data') {
        return `meta:${type}:${(d.url || d.domain || '')}`;
    }
    if (type === 'ransomware_summary' || type === 'ransomware_victim' || type === 'ransomware_post') {
        return `ransom:${(d.group || d.gang || '')}:${(d.victim || d.domain || '')}`;
    }
    if (type === 'dns_record' || type === 'passive_dns_record' || type.startsWith('dns_')) {
        const recType = d.recordType || type.replace('dns_', '').toUpperCase();
        const recVal = Array.isArray(d.records) ? d.records.join(',') : (d.rdata || d.value || d.address || d.exchange || '');
        return `dns:${(d.domain || d.rrname || d.name || '')}:${recType}:${recVal}`;
    }
    if (normUrl) {
        return `url:${type}:${normUrl}`;
    }
    // Fallback: type + source + key snippet
    const snippet = (d.title || d.description || d.snippet || d.insight || '').substring(0, 60).toLowerCase().trim();
    return `${type}:${(r.source || '')}:${snippet}`;
}

function globalDedup(results) {
    const seen = new Map();
    const deduped = [];
    for (const r of results) {
        const key = globalDedupKey(r);
        if (seen.has(key)) {
            // Merge: keep the one with higher confidence, merge sources
            const existing = seen.get(key);
            if ((r.confidence || 0) > (existing.confidence || 0)) {
                existing._mergedSources = (existing._mergedSources || [existing.source]);
                existing._mergedSources.push(r.source);
                // Replace with higher-confidence version
                Object.assign(existing, r);
                existing._mergedSources = [...new Set(existing._mergedSources)];
            } else {
                existing._mergedSources = existing._mergedSources || [existing.source];
                if (r.source && !existing._mergedSources.includes(r.source)) {
                    existing._mergedSources.push(r.source);
                }
            }
        } else {
            r._mergedSources = [r.source];
            seen.set(key, r);
            deduped.push(r);
        }
    }
    return deduped;
}

function dedupBy(arr, keyFn) {
    const seen = new Set();
    return arr.filter(item => {
        const k = keyFn(item);
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
    });
}

function dedupStrings(arr) {
    return [...new Set(arr.filter(Boolean))];
}

// SEVERITY RANKING
const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
function sevRank(sev) { return SEV_ORDER[(sev || 'INFO').toUpperCase()] ?? 4; }
function getSev(r) { return (r.data?.severity || r.severity || 'INFO').toUpperCase(); }

// AI NARRATIVE GENERATION
async function generateAINarrative(session) {
    if (!aiGenerate || !aiLoadConfig) return null;
    try {
        const cfg = aiLoadConfig();
        if (!cfg.enabled && cfg.provider !== 'claude') return null;
        const model = cfg.analysisModel || cfg.orchestrationModel || cfg.model;
        if (!model && cfg.provider !== 'claude') return null;

        const results = session.results || [];
        const summary = session.summary || {};
        const ts = session.threatScore;

        const breachCount = (summary.breaches || []).length;
        const emailCount = (summary.emails || []).length;
        const socialCount = (summary.socialProfiles || []).length;
        const subdomainCount = (summary.subdomains || []).length;
        const vulnCount = (summary.vulnerabilities || []).length;
        const critResults = results.filter(r => getSev(r) === 'CRITICAL');
        const highResults = results.filter(r => getSev(r) === 'HIGH');

        const keyBreaches = (summary.breaches || []).slice(0, 8).map(b =>
            `${b.name || b.title}: ${b.date || 'unknown date'}, ${b.pwnCount ? b.pwnCount.toLocaleString() + ' records' : ''}, data: ${(b.dataClasses || []).join(', ')}`
        ).join('\n');

        const keyVulns = (summary.vulnerabilities || []).slice(0, 8).map(v =>
            `${v.id}: ${v.severity} (CVSS ${v.cvss || 'N/A'}) — ${(v.description || '').substring(0, 100)}`
        ).join('\n');

        const aiInsights = results.filter(r =>
            r.type === 'ai_executive_summary' || r.type === 'ai_attack_path' ||
            r.type === 'correlation_insight' || r.type === 'ai_correlation_insight'
        ).map(r => r.data?.insight || r.data?.summary || r.data?.title || '').filter(Boolean).join('\n');

        const darkWebHits = results.filter(r =>
            r.type?.includes('dark') || r.type?.includes('telegram') || r.type?.includes('ransomware')
        ).length;

        const infostealerHits = results.filter(r =>
            r.type === 'infostealer_log' || r.type?.includes('stealer')
        ).length;

        const prompt = `You are a senior cyber threat intelligence analyst writing a professional OSINT assessment report. Generate comprehensive narrative content for a threat intelligence report.

TARGET: "${session.query}" (${session.queryType})
RISK SCORE: ${ts?.score || 'N/A'}/100 (${ts?.riskLevel || 'UNKNOWN'})

DATA SUMMARY:
- Total findings: ${results.length}
- Critical findings: ${critResults.length}
- High findings: ${highResults.length}
- Breaches: ${breachCount}
- Emails exposed: ${emailCount}
- Social profiles: ${socialCount}
- Subdomains: ${subdomainCount}
- Vulnerabilities (CVEs): ${vulnCount}
- Dark web mentions: ${darkWebHits}
- Infostealer detections: ${infostealerHits}

KEY BREACHES:
${keyBreaches || 'None identified'}

KEY VULNERABILITIES:
${keyVulns || 'None identified'}

EXISTING AI INSIGHTS:
${aiInsights || 'None available'}

Generate JSON with these fields:
- "executiveNarrative": A 3-4 paragraph executive narrative summarizing the ENTIRE investigation. Write as if for a CISO. Do NOT mention any tool names. Focus on risks, exposure, business impact, and urgency. Be specific with numbers and findings.
- "breachNarrative": 2-3 paragraphs analyzing the breach exposure landscape. What was compromised, when, how severe, and what's the combined risk of all breaches together.
- "infrastructureNarrative": 2 paragraphs assessing infrastructure exposure (subdomains, open ports, technologies, misconfigurations).
- "threatLandscape": 2 paragraphs on the overall threat landscape — dark web activity, credential exposure, attack surface breadth.
- "immediateActions": Array of 5-8 prioritized, specific remediation actions (not generic — based on actual findings).
- "riskContext": 1-2 paragraphs explaining what the risk score means in business terms.
- "attackScenario": 1-2 paragraphs describing the most likely attack scenario based on findings — how would an attacker chain these findings together.

Write professionally. No markdown. No tool names. Reference specific findings by their content, not their source engine.`;

        const result = await aiGenerate(cfg.ollamaUrl, model, prompt, null, 180000);
        return result;
    } catch (e) {
        console.log(`[ReportGen] AI narrative generation failed: ${e.message}`);
        return null;
    }
}

// SECTION REGISTRY
const REPORT_SECTION_REGISTRY = [
    { id: 'cover',              name: 'Cover Page' },
    { id: 'executive_summary',  name: 'Executive Summary' },
    { id: 'methodology',        name: 'Assessment Methodology' },
    { id: 'critical_findings',  name: 'Critical Findings' },
    { id: 'attack_surface',     name: 'Attack Surface' },
    { id: 'vulnerabilities',    name: 'Vulnerabilities' },
    { id: 'threat_intel',       name: 'Threat Intelligence' },
    { id: 'digital_identity',   name: 'Digital Identity' },
    { id: 'recommendations',    name: 'Recommendations' },
    { id: 'appendix_iocs',      name: 'Appendix: IOCs' },
    { id: 'appendix_mitre',     name: 'Appendix: MITRE ATT&CK' },
    { id: 'appendix_timeline',  name: 'Appendix: Timeline' },
    { id: 'closing',            name: 'Closing Page' },
];

// MAIN REPORT GENERATOR
async function generateReport(session, options = {}) {
    const selectedSections = options.sections || null;
    const branding = options.branding || null;

    if (!session.results) session.results = [];
    if (!session.summary) session.summary = {};
    const s = session.summary;
    s.emails          = s.emails          || [];
    s.phones          = s.phones          || [];
    s.breaches        = s.breaches        || [];
    s.pastes          = s.pastes          || [];
    s.socialProfiles  = s.socialProfiles  || [];
    s.usernames       = s.usernames       || [];
    s.subdomains      = s.subdomains      || [];
    s.domains         = s.domains         || [];
    s.ips             = s.ips             || [];
    s.vulnerabilities = s.vulnerabilities || [];
    s.technologies    = s.technologies    || [];
    s.exposedAssets   = s.exposedAssets   || [];
    s.correlations    = s.correlations    || [];
    s.totalResults    = s.totalResults    || session.results.length;
    if (typeof s.certificates === 'undefined') s.certificates = 0;

    if (s.pastes.length === 0) {
        const pasteResults = session.results.filter(r => r.type === 'paste_exposure' || r.type === 'paste_dump');
        s.pastes = pasteResults.map(r => r.data || {});
    }

    const deduped = globalDedup(session.results);

    function inc(id) {
        if (!selectedSections) return true;
        return selectedSections.includes(id);
    }

    let aiNarrative = null;
    try { aiNarrative = await generateAINarrative(session); } catch { /* proceed without */ }

    const sections = [];

    if (inc('cover'))             sections.push(...buildCoverPage(session, branding));
    if (inc('executive_summary')) sections.push(...buildExecutiveSummary(session, deduped, aiNarrative));
    if (inc('methodology'))       { const m = buildMethodology(session); if (m.length > 0) sections.push(...m); }
    if (inc('critical_findings')) { const c = buildCriticalFindings(deduped); if (c.length > 0) sections.push(...c); }
    if (inc('attack_surface'))    { const a = buildAttackSurface(session, deduped, aiNarrative); if (a.length > 0) sections.push(...a); }
    if (inc('vulnerabilities'))   { const v = buildVulnerabilities(session, deduped); if (v.length > 0) sections.push(...v); }
    if (inc('threat_intel'))      { const t = buildThreatIntel(session, deduped, aiNarrative); if (t.length > 0) sections.push(...t); }
    if (inc('digital_identity'))  { const d = buildDigitalIdentity(session, deduped); if (d.length > 0) sections.push(...d); }
    if (inc('recommendations'))   sections.push(...buildRecommendations(session, deduped, aiNarrative));
    if (inc('appendix_iocs'))     { const i = buildAppendixIOCs(session); if (i.length > 0) sections.push(...i); }
    if (inc('appendix_mitre'))    { const m = buildAppendixMITRE(session); if (m.length > 0) sections.push(...m); }
    if (inc('appendix_timeline')) { const t = buildAppendixTimeline(session); if (t.length > 0) sections.push(...t); }
    if (inc('closing'))           sections.push(...buildClosingPage(session));

    const doc = new Document({
        creator: 'Cyber Threat Intelligence Platform',
        title: `Threat Intelligence Assessment: ${session.query}`,
        description: `Confidential cyber threat intelligence report for ${session.query}`,
        styles: {
            default: {
                document:  { run: { font: 'Calibri', size: 20 } },
                heading1:  { run: { font: 'Calibri', size: 34, bold: true, color: COLORS.primary } },
                heading2:  { run: { font: 'Calibri', size: 26, bold: true, color: COLORS.accent } },
                heading3:  { run: { font: 'Calibri', size: 22, bold: true, color: COLORS.primary } },
            },
        },
        sections: [{
            properties: {
                page: { margin: { top: 1200, right: 1200, bottom: 1200, left: 1400 } },
            },
            headers: {
                default: new Header({
                    children: [new Paragraph({
                        alignment: AlignmentType.RIGHT,
                        border: { bottom: { style: BorderStyle.SINGLE, size: 2, color: COLORS.tableBorder } },
                        spacing: { after: 60 },
                        children: [
                            new TextRun({ text: 'CONFIDENTIAL', size: 16, color: COLORS.confidential, font: 'Calibri', bold: true }),
                            new TextRun({ text: '   |   ', size: 14, color: COLORS.tableBorder, font: 'Calibri' }),
                            new TextRun({ text: 'CYBER THREAT INTELLIGENCE ASSESSMENT', size: 14, color: COLORS.muted, font: 'Calibri', bold: true }),
                        ],
                    })],
                }),
            },
            footers: {
                default: new Footer({
                    children: [new Paragraph({
                        alignment: AlignmentType.CENTER,
                        border: { top: { style: BorderStyle.SINGLE, size: 2, color: COLORS.tableBorder } },
                        spacing: { before: 60 },
                        children: [
                            new TextRun({ text: `Target: ${session.query}`, size: 14, color: COLORS.primary, font: 'Calibri', bold: true }),
                            new TextRun({ text: `   |   ${new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })}`, size: 14, color: COLORS.muted, font: 'Calibri' }),
                            new TextRun({ text: '   |   FOR AUTHORIZED USE ONLY', size: 14, color: COLORS.confidential, font: 'Calibri', bold: true }),
                        ],
                    })],
                }),
            },
            children: sections,
        }],
    });

    return Packer.toBuffer(doc);
}

// COVER PAGE
function buildCoverPage(session, branding) {
    const dur = session.endTime && session.startTime
        ? ((new Date(session.endTime) - new Date(session.startTime)) / 1000).toFixed(1)
        : null;
    const ts = session.threatScore;
    const riskLevel  = ts ? ts.riskLevel : 'UNKNOWN';
    const riskScore  = ts ? ts.score     : 'N/A';

    const items = [];

    // Classification banner
    items.push(new Paragraph({
        alignment: AlignmentType.CENTER,
        spacing: { after: 200 },
        shading: { type: ShadingType.SOLID, color: COLORS.confidential },
        children: [new TextRun({ text: '   CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY   ', size: 22, bold: true, color: COLORS.white, font: 'Calibri' })],
    }));

    items.push(emptyLine(), emptyLine());

    // Logo
    if (branding && branding.logoPath) {
        try {
            const logoData = fs.readFileSync(branding.logoPath);
            items.push(new Paragraph({
                alignment: AlignmentType.CENTER,
                spacing: { after: 120 },
                children: [new ImageRun({ data: logoData, transformation: { width: 180, height: 80 }, type: 'png' })],
            }));
        } catch { /* skip */ }
    }

    const companyName = branding && branding.companyName ? branding.companyName : '';
    const titleText = companyName
        ? `${companyName.toUpperCase()} — THREAT INTELLIGENCE ASSESSMENT`
        : 'CYBER THREAT INTELLIGENCE ASSESSMENT';

    items.push(
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 40 },
            border: { bottom: { style: BorderStyle.THICK, size: 6, color: COLORS.accent } },
            children: [],
        }),
        emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 80 },
            children: [new TextRun({ text: titleText, size: 48, bold: true, color: COLORS.primary, font: 'Calibri' })],
        }),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 200 },
            border: { bottom: { style: BorderStyle.THICK, size: 6, color: COLORS.accent } },
            children: [],
        }),
        emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 60 },
            children: [new TextRun({ text: 'TARGET SUBJECT', size: 20, color: COLORS.muted, font: 'Calibri', bold: true })],
        }),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 200 },
            children: [new TextRun({ text: session.query.toUpperCase(), size: 40, color: COLORS.primary, font: 'Calibri', bold: true })],
        }),
        emptyLine(),
    );

    const metaRows = [
        ['Document Classification', 'CONFIDENTIAL'],
        ['Target Identifier',       session.query],
        ['Assessment Type',         (session.queryType || session.type || 'OSINT').toUpperCase() + ' Intelligence Assessment'],
        ['Report Date',             new Date().toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })],
        ['Report Time (UTC)',       new Date().toUTCString().split(' ').slice(4, 5).join(' ')],
    ];
    if (dur) metaRows.push(['Analysis Duration', `${dur} seconds`]);
    metaRows.push(
        ['Overall Risk Rating', `${riskScore}/100 — ${riskLevel}`],
        ['Total Findings', `${session.results.length}`],
        ['Distribution', 'Need-to-Know Basis Only'],
    );

    items.push(makeTable(['Property', 'Value'], metaRows));

    items.push(
        emptyLine(), emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 40 },
            children: [new TextRun({
                text: 'This document contains sensitive intelligence findings. Unauthorized disclosure is strictly prohibited.',
                size: 16, color: COLORS.muted, font: 'Calibri', italics: true,
            })],
        }),
        pageBreak(),
    );

    return items;
}

// EXECUTIVE SUMMARY
function buildExecutiveSummary(session, deduped, aiNarrative) {
    const s  = session.summary || {};
    const ts = session.threatScore;
    const aiExecResult = session.results.find(r => r.type === 'ai_executive_summary');
    const aiExecData = aiExecResult?.data || {};

    const paras = [heading('1. EXECUTIVE SUMMARY')];

    if (aiNarrative?.executiveNarrative) {
        String(aiNarrative.executiveNarrative).split('\n').filter(l => l.trim()).forEach(line =>
            paras.push(bodyText(line))
        );
    } else if (aiExecData.summary) {
        if (aiExecData.title) {
            paras.push(new Paragraph({
                spacing: { after: 80 },
                children: [new TextRun({ text: aiExecData.title, size: 24, bold: true, color: COLORS.accent, font: 'Calibri', italics: true })],
            }));
        }
        String(aiExecData.summary).split('\n').filter(l => l.trim()).forEach(line =>
            paras.push(bodyText(line))
        );
    } else {
        paras.push(bodyText(
            `This report presents the findings of a comprehensive cyber threat intelligence assessment conducted against "${session.query}" (${session.queryType}). ` +
            `The assessment encompassed open-source intelligence collection, breach database analysis, digital footprint mapping, infrastructure reconnaissance, ` +
            `dark web monitoring, and vulnerability intelligence gathering. All findings were correlated, deduplicated, and analyzed to produce an actionable risk picture.`
        ));
    }
    paras.push(emptyLine());

    if (ts) {
        paras.push(new Paragraph({
            spacing: { after: 100 },
            shading: { type: ShadingType.SOLID, color: severityBg(ts.riskLevel) },
            children: [
                new TextRun({ text: '  OVERALL RISK: ', size: 24, bold: true, color: COLORS.primary, font: 'Calibri' }),
                new TextRun({ text: `${ts.score}/100 — ${ts.riskLevel}  `, size: 28, bold: true, color: severityColor(ts.riskLevel), font: 'Calibri' }),
            ],
        }));

        if (aiNarrative?.riskContext) {
            String(aiNarrative.riskContext).split('\n').filter(l => l.trim()).forEach(line =>
                paras.push(bodyText(line))
            );
        }
        paras.push(emptyLine());
    }

    paras.push(subHeading('Key Metrics'));

    const breachCount = (s.breaches || []).length;
    const emailCount = (s.emails || []).length;
    const socialCount = (s.socialProfiles || []).length;
    const subdomainCount = (s.subdomains || []).length;
    const vulnCount = (s.vulnerabilities || []).length;
    const critCount = deduped.filter(r => getSev(r) === 'CRITICAL').length;
    const highCount = deduped.filter(r => getSev(r) === 'HIGH').length;

    const metricRows = [];
    metricRows.push(['Total Intelligence Findings', String(deduped.length)]);
    if (critCount > 0) metricRows.push(['Critical Severity Findings', String(critCount)]);
    if (highCount > 0) metricRows.push(['High Severity Findings', String(highCount)]);
    if (breachCount > 0) metricRows.push(['Data Breach Exposures', String(breachCount)]);
    if (emailCount > 0) metricRows.push(['Email Addresses Identified', String(emailCount)]);
    if (socialCount > 0) metricRows.push(['Social Media Profiles', String(socialCount)]);
    if (subdomainCount > 0) metricRows.push(['Subdomains Discovered', String(subdomainCount)]);
    if (vulnCount > 0) metricRows.push(['Vulnerabilities (CVEs)', String(vulnCount)]);
    if (s.certificates > 0) metricRows.push(['SSL/TLS Certificates', String(s.certificates)]);
    if ((s.technologies || []).length > 0) metricRows.push(['Technologies Detected', String(s.technologies.length)]);
    if ((s.phones || []).length > 0) metricRows.push(['Phone Numbers', String(s.phones.length)]);

    // COMB exposure metric
    const combExecResults = deduped.filter(r =>
        r.type === 'comb_summary' || r.type === 'comb_credential' ||
        r.type === 'comb_exposure' || r.source === 'ProxyNovaCOMB'
    );
    const combExecSummary = combExecResults.find(r => r.type === 'comb_summary');
    const combExecCreds = combExecResults.filter(r => r.type === 'comb_credential' || r.type === 'comb_exposure');
    if (combExecSummary || combExecCreds.length > 0) {
        const combTotal = combExecSummary?.data?.totalRecords || combExecCreds.length;
        metricRows.push(['COMB Credential Exposures', String(combTotal)]);
    }

    paras.push(makeTable(['Category', 'Count'], metricRows));
    paras.push(emptyLine());

    if (combExecSummary || combExecCreds.length > 0) {
        const combCount = combExecCreds.length || combExecSummary?.data?.totalRecords || 0;
        paras.push(new Paragraph({
            spacing: { after: 80 },
            shading: { type: ShadingType.SOLID, color: COLORS.criticalBg },
            children: [
                new TextRun({ text: '  COMB EXPOSURE: ', size: 22, bold: true, color: COLORS.danger, font: 'Calibri' }),
                new TextRun({
                    text: `${combCount} credential(s) found in the Compilation of Many Breaches (COMB) dataset. ` +
                          'These credentials are widely circulated among threat actors.  ',
                    size: 20, color: COLORS.primary, font: 'Calibri',
                }),
            ],
        }));
        paras.push(emptyLine());
    }

    if (aiExecData.topThreats && aiExecData.topThreats.length > 0) {
        paras.push(bodyText('Key Threat Indicators:', { bold: true, color: COLORS.danger }));
        aiExecData.topThreats.forEach(t => paras.push(bulletPoint(t)));
        paras.push(emptyLine());
    }

    if (ts && ts.factors && ts.factors.length > 0) {
        paras.push(subHeading('Contributing Risk Factors'));
        const factorRows = ts.factors.slice(0, 10).map(f => [f.severity || 'HIGH', f.factor, `+${f.impact} pts`]);
        paras.push(makeTable(['Severity', 'Risk Factor', 'Impact'], factorRows, { severityIndex: 0 }));
        paras.push(emptyLine());
    }

    paras.push(pageBreak());
    return paras;
}

// ASSESSMENT METHODOLOGY
function buildMethodology(session) {
    const pipeline = session.pipeline;
    const results = session.results || [];
    const dur = session.endTime && session.startTime
        ? ((new Date(session.endTime) - new Date(session.startTime)) / 1000).toFixed(1)
        : null;

    // Only include if there is pipeline data or meaningful engine data
    const engineCount = dedupStrings(results.map(r => r.source)).length;
    if (!pipeline && engineCount < 2 && !dur) return [];

    const paras = [heading('2. ASSESSMENT METHODOLOGY')];

    if (pipeline && pipeline.stages && pipeline.stages.length > 0) {
        const STAGE_NAMES = {
            recon: 'Reconnaissance', enrich: 'Enrichment', discover: 'Deep Discovery',
            vuln: 'Vulnerability Assessment', intel: 'Threat Intelligence', social: 'Social & Identity',
            correlate: 'Correlation & Scoring', ai_enrich: 'AI Analysis',
        };

        paras.push(bodyText(
            'This assessment utilized a multi-stage intelligence pipeline. Each stage executes specialized engines in parallel, ' +
            'with findings from earlier stages automatically propagated as additional targets for later stages.'
        ));

        const totalDuration = pipeline.stages.reduce((sum, st) => sum + (st.timing?.duration || 0), 0);
        paras.push(bodyText(
            `The pipeline executed ${pipeline.stages.length} stages in ${(totalDuration / 1000).toFixed(1)} seconds, ` +
            `producing ${results.length} deduplicated intelligence findings.` +
            (dur ? ` Total wall-clock time: ${dur} seconds.` : '')
        ));
        paras.push(emptyLine());

        const stageRows = pipeline.stages.map((st, i) => {
            const name = STAGE_NAMES[st.id] || st.id;
            const duration = st.timing?.duration ? `${(st.timing.duration / 1000).toFixed(1)}s` : 'N/A';
            return [String(i + 1), name, String(st.resultCount || 0), duration];
        });
        paras.push(makeTable(['Stage', 'Phase', 'Findings', 'Duration'], stageRows));
    } else {
        paras.push(bodyText(
            `This assessment utilized ${engineCount} intelligence source(s) to conduct a comprehensive analysis. ` +
            'The investigation covered breach databases, infrastructure reconnaissance, social media enumeration, ' +
            'dark web monitoring, vulnerability intelligence, and cross-domain correlation.' +
            (dur ? ` The assessment completed in ${dur} seconds.` : '')
        ));
    }

    const engineStatus = session.engineStatus || {};
    const engineStatusEntries = Object.entries(engineStatus);
    if (engineStatusEntries.length > 0) {
        paras.push(emptyLine());
        paras.push(subHeading('Engine Coverage Matrix'));
        paras.push(bodyText(
            'The following table provides visibility into which intelligence engines were executed, their completion status, and contribution to the overall findings.'
        ));
        paras.push(emptyLine());

        // Compute per-engine result counts
        const engineResultCounts = {};
        (results || []).forEach(r => {
            const src = r.source || 'Unknown';
            engineResultCounts[src] = (engineResultCounts[src] || 0) + 1;
        });

        const engineRows = engineStatusEntries
            .sort((a, b) => {
                // Sort: failed first, then by result count desc
                const aFail = (a[1].status === 'error' || a[1].status === 'failed') ? 0 : 1;
                const bFail = (b[1].status === 'error' || b[1].status === 'failed') ? 0 : 1;
                if (aFail !== bFail) return aFail - bFail;
                return (engineResultCounts[b[0]] || 0) - (engineResultCounts[a[0]] || 0);
            })
            .map(([name, info]) => {
                const status = info.status || 'unknown';
                const displayStatus = status === 'completed' || status === 'success' ? 'Completed' :
                    status === 'error' || status === 'failed' ? 'FAILED' :
                    status === 'skipped' ? 'Skipped' :
                    status === 'running' ? 'Running' : status;
                const resultCount = engineResultCounts[name] || 0;
                const duration = info.duration ? `${(info.duration / 1000).toFixed(1)}s` :
                    (info.endTime && info.startTime ? `${((info.endTime - info.startTime) / 1000).toFixed(1)}s` : 'N/A');
                const sanitized = sanitizeSource(name);
                return [sanitized, displayStatus, String(resultCount), duration];
            });

        const [tbl, omit] = limitedTable(
            ['Engine', 'Status', 'Results', 'Duration'],
            engineRows, 40
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);

        // Summary stats
        const total = engineStatusEntries.length;
        const completed = engineStatusEntries.filter(([, i]) => i.status === 'completed' || i.status === 'success').length;
        const failed = engineStatusEntries.filter(([, i]) => i.status === 'error' || i.status === 'failed').length;
        const skipped = engineStatusEntries.filter(([, i]) => i.status === 'skipped').length;
        paras.push(emptyLine());
        paras.push(bodyText(
            `Coverage: ${completed}/${total} engines completed successfully` +
            (failed > 0 ? `, ${failed} failed` : '') +
            (skipped > 0 ? `, ${skipped} skipped` : '') + '.'
        ));
    } else {
        // Fallback: build from result sources
        const resultSources = {};
        (results || []).forEach(r => {
            const src = r.source || 'Unknown';
            resultSources[src] = (resultSources[src] || 0) + 1;
        });
        const sourceEntries = Object.entries(resultSources);
        if (sourceEntries.length > 2) {
            paras.push(emptyLine());
            paras.push(subHeading('Intelligence Source Coverage'));
            const srcRows = sourceEntries
                .sort((a, b) => b[1] - a[1])
                .map(([name, count]) => [sanitizeSource(name), String(count)]);
            const [tbl, omit] = limitedTable(['Intelligence Source', 'Findings'], srcRows, 30);
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
    }

    paras.push(pageBreak());
    return paras;
}

// CRITICAL FINDINGS (Top 10)
function buildCriticalFindings(deduped) {
    const critical = deduped
        .filter(r => getSev(r) === 'CRITICAL' || getSev(r) === 'HIGH')
        .sort((a, b) => sevRank(getSev(a)) - sevRank(getSev(b)))
        .slice(0, 10);

    if (critical.length === 0) return [];

    const paras = [heading('3. CRITICAL FINDINGS')];
    paras.push(bodyText(
        `The following ${critical.length} findings represent the highest-severity issues identified during this assessment. ` +
        'Each requires immediate attention and prioritized remediation.',
        { bold: true, color: COLORS.danger }
    ));
    paras.push(emptyLine());

    const rows = critical.map((c, i) => {
        const sev = getSev(c);
        const detail = c.data?.email || c.data?.domain || c.data?.ip || c.data?.breachName ||
                       c.data?.title || c.data?.cveId || c.data?.path || c.data?.url || '';
        const cat = intelligenceCategory(c.type);
        const remediation = c.data?.remediation || c.data?.solution || c.data?.requiredAction || '';
        return [String(i + 1), sev, cat, String(detail).substring(0, 80), remediation.substring(0, 80) || 'See recommendations'];
    });

    paras.push(new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
            headerRow(['#', 'Severity', 'Category', 'Finding', 'Remediation'], COLORS.danger),
            ...rows.map((row, i) => sevRow(row, 1, i % 2 === 1)),
        ],
    }));

    const hasInfostealers = deduped.some(r => r.type === 'infostealer_log' || r.type?.includes('stealer'));
    const hasCombData = deduped.some(r =>
        r.type === 'comb_summary' || r.type === 'comb_credential' ||
        r.type === 'comb_exposure' || r.source === 'ProxyNovaCOMB'
    );
    if (hasInfostealers && hasCombData) {
        paras.push(emptyLine());
        paras.push(new Paragraph({
            spacing: { after: 80 },
            shading: { type: ShadingType.SOLID, color: COLORS.criticalBg },
            children: [
                new TextRun({ text: '  COMPOUND RISK ALERT: ', size: 22, bold: true, color: COLORS.danger, font: 'Calibri' }),
                new TextRun({
                    text: 'Both infostealer malware detections AND COMB credential exposures were identified. ' +
                          'This combination indicates that stolen credentials are actively circulating in underground markets ' +
                          'AND have been compiled into widely-distributed breach databases, dramatically increasing the likelihood ' +
                          'of unauthorized access. Immediate credential rotation and MFA enforcement are critical.  ',
                    size: 20, color: COLORS.primary, font: 'Calibri',
                }),
            ],
        }));
    }

    paras.push(pageBreak());
    return paras;
}

// DOMAIN: ATTACK SURFACE
// Includes: Infrastructure, DNS, Subdomains, Ports,
//           Technology, Security Headers, WAF, Cloud,
//           Web Crawl, Brute-Force, ASN
function buildAttackSurface(session, deduped, aiNarrative) {
    const paras = [];
    let hasContent = false;

    // Gather data
    const whois = deduped.find(r => r.type === 'domain_registration');
    const dns = deduped.filter(r => ['dns_a', 'dns_aaaa', 'dns_mx', 'dns_txt', 'dns_ns', 'dns_soa', 'dns_records', 'dns_resolution', 'mx_records', 'ns_records', 'spf_record', 'dmarc_record', 'dkim_record', 'soa_record'].includes(r.type));
    const dnsSec = deduped.filter(r => r.source === 'DNSSecurity');
    const dnsSummary = dnsSec.find(r => r.type === 'dns_security_summary');
    const geos = deduped.filter(r => r.type === 'geolocation');
    const subs = dedupStrings(session.summary.subdomains);
    const tech = deduped.find(r => r.type === 'technology_stack');
    const secHeaders = deduped.find(r => r.type === 'security_headers');
    const hostScans = dedupBy(deduped.filter(r => r.type === 'host_scan'), r => r.data?.ip);
    const censysHosts = dedupBy(deduped.filter(r => r.type === 'exposed_host'), r => r.data?.ip);
    const internetDb = deduped.find(r => r.type === 'internetdb_scan');
    const ssl = deduped.find(r => r.type === 'ssl_certificate');
    const certSummary = deduped.find(r => r.type === 'cert_summary');
    const waf = deduped.filter(r => r.type === 'waf_detection' || r.type === 'waf_summary' || r.source === 'WAFDetect');
    const cloudBuckets = dedupBy(deduped.filter(r => r.type === 'cloud_bucket_public' || r.type === 'cloud_bucket_private'), r => r.data?.url);
    const asnData = dedupBy(deduped.filter(r => r.source === 'ASNMapper' || r.type?.includes('asn')), r => r.data?.asn);
    const gnData = dedupBy(deduped.filter(r => r.source === 'GreyNoise'), r => r.data?.ip);
    const bf = deduped.filter(r => r.source === 'BruteForce');
    const subTakeover = dedupBy(deduped.filter(r => r.type === 'subdomain_takeover_vulnerable' || r.type === 'subdomain_takeover_summary'), r => r.data?.subdomain || r.data?.domain);
    const lookalikes = dedupBy(deduped.filter(r => r.type === 'lookalike_domain' || r.type === 'registered_lookalike' || r.type === 'similarity_summary' || r.type === 'related_domains'), r => r.data?.domain);
    const httpxResults = dedupBy(deduped.filter(r => r.source === 'HTTPX'), r => r.data?.url || r.data?.host);
    const katanaResults = deduped.filter(r => r.source === 'Katana');
    const passiveDns = dedupBy(deduped.filter(r => r.type === 'passive_dns_record' || r.type === 'passive_dns' || r.type === 'passiveDns'), r => `${r.data?.rrname || r.data?.domain || ''}-${r.data?.rrtype || r.data?.type || ''}-${r.data?.rdata || r.data?.value || ''}`);
    const portScans = deduped.filter(r => r.type === 'port_scan' || r.type === 'port_scan_summary' || r.type === 'port_risk_analysis');
    const abuseReports = dedupBy(deduped.filter(r => r.type === 'ip_abuse_report' || r.source === 'AbuseIPDB'), r => r.data?.ip);
    const metaResults = deduped.filter(r => r.type === 'metadata_extraction' || r.type === 'robots_discovery' || r.type === 'robots_txt' || r.type === 'security_txt_found' || r.type === 'page_data' || r.type === 'sitemap_analysis');
    const waybackSummary = deduped.find(r => r.type === 'wayback_summary');
    const sensitiveArchives = deduped.filter(r => r.type === 'sensitive_archive');

    const hasAny = whois || dns.length > 0 || dnsSummary || geos.length > 0 || subs.length > 0 ||
                   tech || secHeaders || hostScans.length > 0 || censysHosts.length > 0 || internetDb ||
                   ssl || certSummary || waf.length > 0 || cloudBuckets.length > 0 || asnData.length > 0 ||
                   gnData.length > 0 || bf.length > 0 || subTakeover.length > 0 || lookalikes.length > 0 ||
                   httpxResults.length > 0 || katanaResults.length > 0 || passiveDns.length > 0 ||
                   portScans.length > 0 || abuseReports.length > 0 || metaResults.length > 0 ||
                   waybackSummary || sensitiveArchives.length > 0;

    if (!hasAny) return [];

    paras.push(heading('4. ATTACK SURFACE ASSESSMENT'));

    if (aiNarrative?.infrastructureNarrative) {
        String(aiNarrative.infrastructureNarrative).split('\n').filter(l => l.trim()).forEach(line =>
            paras.push(bodyText(line))
        );
        paras.push(emptyLine());
    }

    if (whois) {
        hasContent = true;
        paras.push(subHeading('4.1 Domain Registration'));
        const d = whois.data;
        const regRows = [];
        if (d.domain)         regRows.push(['Domain', d.domain]);
        if (d.registrar)      regRows.push(['Registrar', d.registrar]);
        if (d.creationDate)   regRows.push(['Created', d.creationDate]);
        if (d.expirationDate) regRows.push(['Expires', d.expirationDate]);
        if (d.updatedDate)    regRows.push(['Updated', d.updatedDate]);
        if (d.nameServers)    regRows.push(['Name Servers', Array.isArray(d.nameServers) ? d.nameServers.join(', ') : d.nameServers]);
        if (regRows.length > 0) paras.push(makeTable(['Property', 'Value'], regRows));
        paras.push(emptyLine());
    }

    if (dnsSummary) {
        hasContent = true;
        paras.push(subHeading('4.2 DNS Security Assessment'));
        paras.push(new Paragraph({
            spacing: { after: 80 },
            children: [
                new TextRun({ text: 'DNS Security Grade: ', size: 22, bold: true, color: COLORS.primary, font: 'Calibri' }),
                new TextRun({
                    text: dnsSummary.data.grade,
                    size: 28, bold: true,
                    color: dnsSummary.data.securityScore >= 70 ? COLORS.success :
                           dnsSummary.data.securityScore >= 40 ? COLORS.warning : COLORS.danger,
                    font: 'Calibri',
                }),
                new TextRun({ text: `  (${dnsSummary.data.securityScore}/100)`, size: 22, color: COLORS.muted, font: 'Calibri' }),
            ],
        }));
        paras.push(makeTable(
            ['Email Security Control', 'Status'],
            [
                ['SPF (Sender Policy Framework)',       dnsSummary.data.hasSPF   ? 'Configured' : 'MISSING'],
                ['DMARC (Domain-based Authentication)', dnsSummary.data.hasDMARC ? 'Configured' : 'MISSING'],
                ['DKIM (DomainKeys Identified Mail)',   dnsSummary.data.hasDKIM  ? 'Detected'   : 'Not Detected'],
            ]
        ));
        if (dnsSummary.data.issues && dnsSummary.data.issues.length > 0) {
            paras.push(emptyLine());
            const [tbl, omit] = limitedTable(
                ['Check', 'Status', 'Severity', 'Description'],
                dnsSummary.data.issues.map(i => [i.check, i.status, i.severity, i.desc]),
                20, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
        paras.push(emptyLine());
    }

    if (dns.length > 0) {
        hasContent = true;
        if (!dnsSummary) paras.push(subHeading('4.2 DNS Records'));
        else paras.push(sectionHeading('DNS Records Detail'));
        const dnsRows = dns.map(r => {
            const d = r.data || {};
            let records;
            if (Array.isArray(d.records)) {
                records = d.records.map(rec => {
                    if (typeof rec === 'string') return rec;
                    if (rec && typeof rec === 'object') {
                        // MX records: {exchange, priority} or {host, priority}
                        if ('exchange' in rec || 'host' in rec) { const mx = rec.exchange || rec.host || ''; return mx ? `${mx} (priority: ${rec.priority ?? 'N/A'})` : '(null MX — no mail server)'; }
                        // SRV records: {name, port, priority, weight}
                        if (rec.name && rec.port != null) return `${rec.name}:${rec.port} (pri: ${rec.priority ?? 0}, w: ${rec.weight ?? 0})`;
                        // Fallback for other object records
                        return JSON.stringify(rec);
                    }
                    return String(rec);
                }).join(', ');
            } else {
                records = d.value || d.address || d.exchange || '';
            }
            return [d.recordType || r.type.replace('dns_', '').toUpperCase(), d.domain || '', records.substring(0, 80)];
        });
        if (dnsRows.length > 0) {
            paras.push(makeTable(['Type', 'Domain', 'Records'], dnsRows));
            paras.push(emptyLine());
        }
    }

    if (ssl) {
        hasContent = true;
        paras.push(subHeading('4.3 SSL/TLS Certificate'));
        paras.push(new Paragraph({
            spacing: { after: 80 },
            children: [
                new TextRun({ text: 'SSL Grade: ', size: 22, bold: true, color: COLORS.primary, font: 'Calibri' }),
                new TextRun({
                    text: ssl.data.grade || 'N/A', size: 28, bold: true,
                    color: ['A+', 'A'].includes(ssl.data.grade) ? COLORS.success :
                            ssl.data.grade === 'F' ? COLORS.danger : COLORS.warning,
                    font: 'Calibri',
                }),
            ],
        }));
        const sslRows = [
            ['Subject (CN)', ssl.data.subject || 'N/A'],
            ['Issuer', ssl.data.issuer || 'N/A'],
            ['Valid Until', ssl.data.validTo || 'N/A'],
            ['Expired', ssl.data.expired ? 'YES — CRITICAL' : 'No'],
            ['Protocol', ssl.data.protocol || 'N/A'],
            ['Key Strength', ssl.data.keySize ? `${ssl.data.keySize} bits` : 'N/A'],
            ['Self-Signed', ssl.data.selfSigned ? 'YES — Untrusted' : 'No'],
        ];
        paras.push(makeTable(['Property', 'Value'], sslRows));
        if (ssl.data.issues && ssl.data.issues.length > 0) {
            paras.push(emptyLine());
            ssl.data.issues.forEach(i => paras.push(bulletPoint(`[${i.severity}] ${i.issue}`)));
        }
        paras.push(emptyLine());
    }

    if (subs.length > 0) {
        hasContent = true;
        paras.push(subHeading(`4.4 Subdomain Inventory (${subs.length} discovered)`));
        // Show as 3-column compact table
        const sorted = subs.sort();
        const cols = 3;
        const compactRows = [];
        for (let i = 0; i < Math.min(sorted.length, 60); i += cols) {
            compactRows.push([sorted[i] || '', sorted[i + 1] || '', sorted[i + 2] || '']);
        }
        paras.push(makeTable(['Subdomain (1)', 'Subdomain (2)', 'Subdomain (3)'], compactRows));
        if (subs.length > 60) {
            paras.push(bodyText(`${subs.length - 60} additional subdomain(s) omitted.`, { italic: true, color: COLORS.muted }));
        }
        paras.push(emptyLine());
    }

    if (subTakeover.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.5 Subdomain Takeover Vulnerabilities'));
        paras.push(bodyText(
            `${subTakeover.length} subdomain(s) vulnerable to takeover. An attacker can claim these subdomains and serve malicious content under your brand.`,
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['Subdomain', 'CNAME Target', 'Service', 'Status'],
            subTakeover.map(r => [
                r.data.subdomain || '', r.data.cname || '', r.data.service || '',
                r.data.isDangling ? 'DANGLING (NXDOMAIN)' :
                r.data.matchesFingerprint ? 'VULNERABLE (Fingerprint)' : 'Potential Risk',
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const allHosts = [...hostScans, ...censysHosts];
    if (allHosts.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.6 Internet-Facing Hosts'));
        const hostRows = allHosts.map(h => [
            h.data.ip || 'N/A',
            (h.data.ports || h.data.services?.map(s => s.port) || []).join(', ') || 'N/A',
            h.data.organization || h.data.org || 'N/A',
            h.data.os || h.data.operatingSystem || 'N/A',
            h.data.vulns ? String(h.data.vulns.length) : '0',
        ]);
        const [tbl, omit] = limitedTable(['IP Address', 'Open Ports', 'Organization', 'OS', 'CVEs'], hostRows, 20);
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (internetDb) {
        hasContent = true;
        paras.push(subHeading('4.7 Internet Exposure Profile'));
        const iRows = [
            ['IP Address', internetDb.data.ip || 'N/A'],
            ['Open Ports', (internetDb.data.openPorts || []).join(', ') || 'None'],
            ['Known CVEs', String(internetDb.data.totalVulns || 0)],
            ['Hostnames', (internetDb.data.hostnames || []).join(', ') || 'None'],
            ['Tags', (internetDb.data.tags || []).join(', ') || 'None'],
        ];
        paras.push(makeTable(['Property', 'Value'], iRows));
        paras.push(emptyLine());
    }

    if (tech && tech.data.technologies && tech.data.technologies.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.8 Technology Fingerprint'));
        const [tbl, omit] = limitedTable(
            ['Technology', 'Category', 'Version'],
            tech.data.technologies.map(t => [t.name, t.category || 'N/A', t.version || 'N/A']),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (secHeaders) {
        hasContent = true;
        paras.push(subHeading('4.9 HTTP Security Headers'));
        paras.push(labelValue('Security Grade', secHeaders.data.grade));
        paras.push(labelValue('Score', `${secHeaders.data.securityScore}/100`));
        if (secHeaders.data.headers) {
            const hdrRows = Object.entries(secHeaders.data.headers).map(([name, info]) => [
                name, info.present ? 'Present' : 'MISSING', info.value || 'N/A',
            ]);
            paras.push(makeTable(['Header', 'Status', 'Value'], hdrRows));
        }
        paras.push(emptyLine());
    }

    const wafDetection = waf.find(r => r.data?.wafDetected !== undefined);
    // Extract WAF findings embedded in BruteForce results
    const bfWafNames = new Set();
    bf.forEach(r => {
        const items = r.data?.paths || r.data?.files || r.data?.endpoints || r.data?.routes || r.data?.entries || [];
        items.forEach(item => { if (item.waf) bfWafNames.add(item.waf); });
    });
    if (wafDetection || bfWafNames.size > 0) {
        hasContent = true;
        paras.push(subHeading('4.10 Web Application Firewall'));
        if (wafDetection) {
            const wd = wafDetection.data;
            paras.push(labelValue('WAF Detected', wd.wafDetected ? 'Yes' : 'No'));
            if (wd.wafName) paras.push(labelValue('Provider', wd.wafName));
            if (wd.cdnDetected) paras.push(labelValue('CDN', wd.cdnName || 'Detected'));
        }
        if (bfWafNames.size > 0) {
            const bfWafList = [...bfWafNames];
            // Filter out WAFs already reported by the dedicated detector
            const dedupedBfWafs = wafDetection?.data?.wafName
                ? bfWafList.filter(w => w.toLowerCase() !== wafDetection.data.wafName.toLowerCase())
                : bfWafList;
            if (dedupedBfWafs.length > 0) {
                paras.push(labelValue('Additional WAFs (via Enumeration)', dedupedBfWafs.join(', ')));
            } else if (!wafDetection) {
                paras.push(labelValue('WAF Detected (via Enumeration)', bfWafList.join(', ')));
            }
        }
        paras.push(emptyLine());
    }

    if (cloudBuckets.length > 0) {
        hasContent = true;
        const pubCount = cloudBuckets.filter(r => r.type === 'cloud_bucket_public').length;
        paras.push(subHeading('4.11 Cloud Storage Exposure'));
        if (pubCount > 0) {
            paras.push(bodyText(`${pubCount} publicly accessible cloud bucket(s) found.`, { bold: true, color: COLORS.danger }));
        }
        const [tbl, omit] = limitedTable(
            ['Provider', 'Bucket', 'Access', 'Severity'],
            cloudBuckets.map(r => [
                r.data.provider || '', r.data.bucket || '',
                r.type === 'cloud_bucket_public' ? 'PUBLIC' : 'Private',
                r.type === 'cloud_bucket_public' ? 'CRITICAL' : 'INFO',
            ]),
            20, { severityIndex: 3 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (lookalikes.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.12 Domain Impersonation Threats'));
        const [tbl, omit] = limitedTable(
            ['Lookalike Domain', 'Similarity', 'Active', 'IP'],
            lookalikes.map(r => [
                r.data.domain || '',
                r.data.similarity ? `${Math.round(r.data.similarity * 100)}%` : 'N/A',
                r.data.active ? 'Yes' : 'No',
                r.data.ip || 'N/A',
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (asnData.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.13 Network Routing (ASN)'));
        const [tbl] = limitedTable(
            ['ASN', 'Organization', 'Country', 'Prefixes'],
            asnData.map(r => [
                r.data.asn || 'N/A', r.data.org || r.data.name || 'N/A',
                r.data.country || 'N/A',
                r.data.prefixes ? String(r.data.prefixes.length) : 'N/A',
            ]),
            10
        );
        if (tbl) paras.push(tbl);
        paras.push(emptyLine());
    }

    if (gnData.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.14 IP Reputation'));
        const [tbl] = limitedTable(
            ['IP', 'Noise', 'Classification', 'Intent'],
            gnData.map(r => [
                r.data.ip || '', r.data.noise ? 'Yes' : 'No',
                r.data.classification || 'N/A', r.data.intent || 'N/A',
            ]),
            10
        );
        if (tbl) paras.push(tbl);
        paras.push(emptyLine());
    }

    const bfSummary = bf.find(r => r.type === 'bruteforce_summary');
    const dirBf = bf.find(r => r.type === 'directory_bruteforce');
    const apiBf = bf.find(r => r.type === 'api_bruteforce');
    const backBf = bf.find(r => r.type === 'backup_bruteforce');
    const hidBf = bf.find(r => r.type === 'hidden_route_bruteforce');
    const subBf = bf.find(r => r.type === 'subdomain_bruteforce');
    const fileBf = bf.find(r => r.type === 'file_bruteforce');
    const vhostBf = bf.find(r => r.type === 'vhost_bruteforce');
    const numBf = bf.find(r => r.type === 'numeric_id_bruteforce');
    const techBf = bf.find(r => r.type === 'tech_specific_bruteforce');

    if (bfSummary || dirBf || apiBf || backBf || hidBf || subBf || fileBf || vhostBf || numBf || techBf) {
        hasContent = true;
        paras.push(subHeading('4.15 Attack Surface Enumeration'));
        if (bfSummary) {
            paras.push(labelValue('Total Findings', bfSummary.data.totalFindings));
            paras.push(labelValue('Risk Level', bfSummary.data.severity));
            paras.push(emptyLine());
        }
        if (backBf?.data?.files) {
            paras.push(bodyText(`Backup Files Exposed: ${backBf.data.totalFound}`, { bold: true, color: COLORS.danger }));
            const [tbl, omit] = limitedTable(
                ['File Path', 'Status', 'Size'],
                backBf.data.files.map(f => [f.path, String(f.statusCode), String(f.size || 0)]),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (hidBf?.data?.routes) {
            paras.push(bodyText(`Hidden Routes Discovered: ${hidBf.data.totalFound}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['Route', 'Category', 'Status', 'Risk'],
                hidBf.data.routes.map(r => [r.path, r.category || 'N/A', String(r.statusCode), r.severity || 'INFO']),
                15, { severityIndex: 3 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (dirBf?.data?.paths) {
            paras.push(bodyText(`Directories Discovered: ${dirBf.data.totalFound}`));
            const [tbl, omit] = limitedTable(
                ['Path', 'Status', 'Size', 'Type'],
                dirBf.data.paths.map(p => [p.path, String(p.statusCode), String(p.size || 0), p.contentType || 'N/A']),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (apiBf?.data?.endpoints) {
            paras.push(bodyText(`API Endpoints: ${apiBf.data.totalFound} (${apiBf.data.openEndpoints || 0} unauthenticated)`));
            const [tbl, omit] = limitedTable(
                ['Endpoint', 'Status', 'Auth Required'],
                apiBf.data.endpoints.map(e => [e.path, String(e.statusCode), e.requiresAuth ? 'Yes' : 'No']),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (subBf?.data?.subdomains) {
            paras.push(bodyText(`Subdomains Brute-Forced: ${subBf.data.totalFound || subBf.data.subdomains.length}`, { bold: true }));
            const [tbl, omit] = limitedTable(
                ['Subdomain', 'IP Address(es)', 'Status'],
                subBf.data.subdomains.map(s => [s.subdomain || s.host || 'N/A', (s.ips || [s.ip]).join(', '), s.status || 'Resolved']),
                20
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (fileBf?.data?.files) {
            paras.push(bodyText(`Sensitive Files Discovered: ${fileBf.data.totalFound || fileBf.data.files.length}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['File Path', 'Status', 'Size', 'Content Type'],
                fileBf.data.files.map(f => [f.path, String(f.statusCode || ''), String(f.size || 0), (f.contentType || 'N/A').substring(0, 30)]),
                15, { severityIndex: -1 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (vhostBf?.data?.vhosts) {
            paras.push(bodyText(`Virtual Hosts Discovered: ${vhostBf.data.totalFound || vhostBf.data.vhosts.length}`, { bold: true }));
            const [tbl, omit] = limitedTable(
                ['VHost', 'Status', 'Size', 'Title'],
                vhostBf.data.vhosts.map(v => [v.host || v.vhost || 'N/A', String(v.statusCode || ''), String(v.size || 0), (v.title || 'N/A').substring(0, 40)]),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (numBf?.data?.entries) {
            paras.push(bodyText(`Numeric/ID Endpoints: ${numBf.data.totalFound || numBf.data.entries.length}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['Path', 'Status', 'Size', 'Severity'],
                numBf.data.entries.map(e => [e.path || e.url, String(e.statusCode || ''), String(e.size || 0), e.severity || 'MEDIUM']),
                15, { severityIndex: 3 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (techBf?.data?.paths) {
            const techs = (techBf.data.technologies || []).join(', ') || 'Unknown';
            paras.push(bodyText(`Technology-Specific Findings: ${techBf.data.totalFound} [${techs}]`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['Path', 'Technology', 'Status', 'Size'],
                techBf.data.paths.map(p => [p.path, p.technology || 'N/A', String(p.statusCode || ''), String(p.size || 0)]),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    if (httpxResults.length > 0) {
        hasContent = true;
        const alive = httpxResults.filter(r => r.data?.statusCode && r.data.statusCode < 500);
        const logins = httpxResults.filter(r => (r.data?.title || '').toLowerCase().match(/login|admin|dashboard/));
        paras.push(subHeading('4.16 Live Host Verification'));
        paras.push(labelValue('Total Probed', String(httpxResults.length)));
        paras.push(labelValue('Live (2xx/3xx)', String(alive.length)));
        if (logins.length > 0) paras.push(labelValue('Login Panels', String(logins.length)));
        paras.push(emptyLine());
        const [tbl, omit] = limitedTable(
            ['URL', 'Status', 'Title', 'Technologies'],
            alive.map(r => [
                (r.data.url || r.data.host || '').substring(0, 75),
                String(r.data.statusCode || ''),
                (r.data.title || '').substring(0, 40),
                (Array.isArray(r.data.technologies) ? r.data.technologies.join(', ') : (r.data.tech || '')).substring(0, 40),
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const katanaSensitive = katanaResults.filter(r => r.type === 'katana_sensitive');
    const katanaLogin     = katanaResults.filter(r => r.type === 'katana_login');
    const katanaApi       = katanaResults.filter(r => r.type === 'katana_api');
    const katanaForms     = katanaResults.filter(r => r.type === 'katana_form');
    const katanaSummary   = katanaResults.find(r => r.type === 'katana_summary');
    const katanaAll       = [...katanaSensitive, ...katanaLogin, ...katanaApi, ...katanaForms];
    if (katanaAll.length > 0 || katanaSummary) {
        hasContent = true;
        paras.push(subHeading('4.17 Web Crawl Discovery (Katana)'));
        if (katanaSummary) {
            const ks = katanaSummary.data || {};
            paras.push(labelValue('Total URLs Crawled', String(ks.totalUrls || 0)));
            paras.push(labelValue('Unique Endpoints', String(ks.uniqueEndpoints || ks.totalUrls || 0)));
            paras.push(emptyLine());
        }
        if (katanaLogin.length > 0) {
            paras.push(bodyText(`Login / Authentication Pages: ${katanaLogin.length}`, { bold: true, color: COLORS.danger }));
            const [tbl, omit] = limitedTable(
                ['URL', 'Title', 'Severity'],
                katanaLogin.map(r => [
                    (r.data?.url || '').substring(0, 70),
                    (r.data?.title || 'Login Page').substring(0, 40),
                    r.data?.severity || 'HIGH',
                ]),
                15, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (katanaApi.length > 0) {
            paras.push(bodyText(`API Endpoints Discovered: ${katanaApi.length}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['URL', 'Method', 'Severity'],
                katanaApi.map(r => [
                    (r.data?.url || '').substring(0, 70),
                    r.data?.method || 'GET',
                    r.data?.severity || 'MEDIUM',
                ]),
                15, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (katanaSensitive.length > 0) {
            paras.push(bodyText(`Sensitive Files / Paths: ${katanaSensitive.length}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['URL', 'Category', 'Severity'],
                katanaSensitive.map(r => [
                    (r.data?.url || '').substring(0, 70),
                    r.data?.category || 'Sensitive',
                    r.data?.severity || 'MEDIUM',
                ]),
                15, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (katanaForms.length > 0) {
            paras.push(bodyText(`Forms Discovered: ${katanaForms.length}`));
            const [tbl, omit] = limitedTable(
                ['URL', 'Action', 'Method'],
                katanaForms.map(r => [
                    (r.data?.url || '').substring(0, 60),
                    (r.data?.action || '').substring(0, 50),
                    r.data?.method || 'POST',
                ]),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    if (passiveDns.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.18 Passive DNS Intelligence'));
        paras.push(bodyText(
            `${passiveDns.length} historical DNS resolution(s) discovered through passive DNS collection. ` +
            'These records reveal previously associated infrastructure and hosting changes.'
        ));
        const [tbl, omit] = limitedTable(
            ['Record Name', 'Type', 'Resolution', 'First Seen', 'Last Seen'],
            passiveDns.map(r => {
                const d = r.data || {};
                return [
                    (d.rrname || d.domain || d.name || '').substring(0, 40),
                    d.rrtype || d.type || d.recordType || 'A',
                    (d.rdata || d.value || d.address || '').substring(0, 40),
                    (d.firstSeen || d.time_first || '').substring(0, 10) || 'N/A',
                    (d.lastSeen || d.time_last || '').substring(0, 10) || 'N/A',
                ];
            }),
            25
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (portScans.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.19 Port Scan Intelligence'));

        const riskAnalysis = portScans.find(r => r.type === 'port_risk_analysis');
        const scanSummary = portScans.find(r => r.type === 'port_scan_summary');
        const portDetails = portScans.filter(r => r.type === 'port_scan');

        if (riskAnalysis) {
            const rd = riskAnalysis.data || {};
            if (rd.riskLevel) {
                paras.push(new Paragraph({
                    spacing: { after: 60 },
                    shading: { type: ShadingType.SOLID, color: rd.riskLevel === 'CRITICAL' ? COLORS.criticalBg : rd.riskLevel === 'HIGH' ? COLORS.highBg : COLORS.mediumBg },
                    children: [
                        new TextRun({ text: '  PORT RISK: ', size: 22, bold: true, color: COLORS.primary, font: 'Calibri' }),
                        new TextRun({ text: `${rd.riskLevel}  `, size: 22, bold: true, color: severityColor(rd.riskLevel), font: 'Calibri' }),
                    ],
                }));
            }
            if (rd.totalPorts !== undefined) paras.push(labelValue('Total Open Ports', String(rd.totalPorts)));
            if (rd.riskyPorts !== undefined) paras.push(labelValue('High-Risk Ports', String(rd.riskyPorts)));
            if (rd.findings) {
                rd.findings.forEach(f => paras.push(bulletPoint(`[${f.severity || 'INFO'}] ${f.port || ''}: ${f.description || f.finding || ''}`)));
            }
            paras.push(emptyLine());
        }

        if (scanSummary) {
            const sd = scanSummary.data || {};
            const summaryRows = [];
            if (sd.target) summaryRows.push(['Target', sd.target]);
            if (sd.totalPorts !== undefined) summaryRows.push(['Total Open Ports', String(sd.totalPorts)]);
            if (sd.tcpPorts !== undefined) summaryRows.push(['TCP Ports', String(sd.tcpPorts)]);
            if (sd.udpPorts !== undefined) summaryRows.push(['UDP Ports', String(sd.udpPorts)]);
            if (summaryRows.length > 0) paras.push(makeTable(['Property', 'Value'], summaryRows));
            paras.push(emptyLine());
        }

        if (portDetails.length > 0) {
            const [tbl, omit] = limitedTable(
                ['IP/Host', 'Port', 'Protocol', 'Service', 'State'],
                portDetails.map(r => {
                    const d = r.data || {};
                    return [
                        d.ip || d.host || d.target || 'N/A',
                        String(d.port || 'N/A'),
                        d.protocol || 'tcp',
                        d.service || d.product || 'unknown',
                        d.state || 'open',
                    ];
                }),
                25
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    if (waybackSummary || sensitiveArchives.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.20 Historical Web Archives'));
        if (waybackSummary) {
            paras.push(labelValue('Total Snapshots', String(waybackSummary.data.totalSnapshots)));
            paras.push(labelValue('Unique URLs', String(waybackSummary.data.uniqueUrls)));
            paras.push(labelValue('Date Range', `${waybackSummary.data.oldestSnapshot || '?'} — ${waybackSummary.data.newestSnapshot || '?'}`));
        }
        if (sensitiveArchives.length > 0) {
            paras.push(bodyText(`${sensitiveArchives.length} sensitive archived file(s) found.`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['File', 'Archived Date', 'Archive URL'],
                sensitiveArchives.map(s => [
                    (s.data.url || '').split('/').pop() || 'Unknown',
                    s.data.timestamp || 'N/A',
                    (s.data.archivedUrl || '').substring(0, 60),
                ]),
                10
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
        paras.push(emptyLine());
    }

    const waybackFindings = deduped.filter(r => r.source === 'Wayback' && r.type === 'wayback_finding');
    if (waybackFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('4.21 Historical URL Discoveries'));
        const critical = waybackFindings.filter(r => ['CRITICAL', 'HIGH'].includes((r.data?.severity || '').toUpperCase()));
        if (critical.length > 0) {
            const [tbl, omit] = limitedTable(
                ['URL', 'Category', 'Severity', 'Archived Date'],
                critical.map(r => [
                    (r.data?.url || r.data?.path || '').substring(0, 60),
                    r.data?.category || 'N/A',
                    r.data?.severity || 'HIGH',
                    (r.data?.timestamp || '').substring(0, 10),
                ]),
                20, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
        if (waybackFindings.length > critical.length) {
            paras.push(bodyText(`${waybackFindings.length - critical.length} additional low/info wayback finding(s) omitted.`, { italic: true, color: COLORS.muted }));
        }
        paras.push(emptyLine());
    }

    const websiteAnalysis = deduped.find(r => r.type === 'website_analysis');
    if (websiteAnalysis) {
        hasContent = true;
        paras.push(subHeading('4.22 Website Intelligence'));
        const d = websiteAnalysis.data || {};
        const waRows = [];
        if (d.domain) waRows.push(['Domain', d.domain]);
        if (d.ip) waRows.push(['IP Address', d.ip]);
        if (d.server) waRows.push(['Server', d.server]);
        if (d.country) waRows.push(['Country', d.country]);
        if (d.technologies && d.technologies.length) waRows.push(['Technologies', d.technologies.slice(0, 10).map(t => typeof t === 'string' ? t : t.name || '').join(', ')]);
        if (waRows.length > 0) paras.push(makeTable(['Property', 'Value'], waRows));
        paras.push(emptyLine());
    }

    if (!hasContent) return [];
    paras.push(pageBreak());
    return paras;
}

// DOMAIN: VULNERABILITIES
// Includes: CVEs, Nikto, Nuclei, SQLMap, ZAP,
//           KEV alerts, Shodan CVEDB, Secrets
function validationLabel(confidence) {
    const c = Number(confidence);
    if (isNaN(c) || c === 0) return 'Unverified';
    if (c > 0.7) return 'Verified';
    if (c >= 0.4) return 'Likely';
    return 'Unverified';
}

function buildVulnerabilities(session, deduped) {
    const paras = [];
    let hasContent = false;

    const allValidated = deduped.filter(r => r.data?.aiValidation);
    const confirmedCVEs = allValidated.filter(r => r.data.aiValidation.isValid === true || r.data.aiValidation.status === 'confirmed');
    const uncertainCVEs = allValidated.filter(r => r.data.aiValidation.status === 'uncertain');
    const falsePosCVEs  = allValidated.filter(r => r.data.aiValidation.isValid === false && r.data.aiValidation.status !== 'uncertain');
    // Set of false-positive CVE IDs to exclude from raw tables
    const fpCveIds = new Set(falsePosCVEs.map(r => r.data?.cveId || r.data?.id).filter(Boolean));

    const cveSummary = deduped.find(r => r.type === 'cve_summary');
    const cveFindings = deduped.filter(r => r.type === 'cve_findings');
    const kevAlert = deduped.find(r => r.type === 'kev_alert');
    const shodanCveSummary = deduped.find(r => r.type === 'shodancvedb_summary');
    // Filter out false positives from ShodanCVEDB
    const shodanCves = dedupBy(deduped.filter(r => r.type === 'shodancvedb_cve' && !fpCveIds.has(r.data?.cveId)), r => r.data?.cveId);
    const nucleiFindings = dedupBy(deduped.filter(r => r.type === 'nuclei_finding'), r => (r.data?.templateId || '') + (r.data?.host || ''));
    const nucleiSummary = deduped.find(r => r.type === 'nuclei_summary');
    const niktoFindings = dedupBy(deduped.filter(r => r.source === 'Nikto' && r.type === 'web_vulnerability'), r => r.data?.path + r.data?.title);
    const niktoSummary = deduped.find(r => r.source === 'Nikto' && r.type === 'nikto_summary');
    const sqlFindings = dedupBy(deduped.filter(r => r.source === 'SQLMap' && r.type === 'sql_injection_found'), r => r.data?.parameter + r.data?.technique);
    const sqlSummary = deduped.find(r => r.source === 'SQLMap' && r.type === 'sql_injection_tested');
    const zapAlerts = dedupBy(deduped.filter(r => (r.source === 'ZAPScan' || r.source === 'ZapScan') && (r.type === 'zap_alert' || r.type === 'web_security_issue')), r => (r.data?.alert || r.data?.title || '') + (r.data?.url || ''));
    const zapSummary = deduped.find(r => (r.source === 'ZAPScan' || r.source === 'ZapScan') && r.type === 'zap_summary');
    const secrets = dedupBy(deduped.filter(r => r.type === 'code_exposure' || r.type === 'leaked_secret' || r.type === 'git_exposure' || r.source === 'SecretScanner'), r => r.data?.url || r.data?.file || r.data?.snippet);

    const pocPrelim = deduped.filter(r => r.type === 'poc_available');
    const hasAny = cveSummary || cveFindings.length > 0 || kevAlert || shodanCveSummary || shodanCves.length > 0 ||
                   nucleiFindings.length > 0 || niktoFindings.length > 0 || sqlFindings.length > 0 ||
                   zapAlerts.length > 0 || secrets.length > 0 || pocPrelim.length > 0 || allValidated.length > 0;

    if (!hasAny) return [];

    paras.push(heading('5. VULNERABILITY ASSESSMENT'));

    if (allValidated.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.1 AI Vulnerability Validation Summary'));
        paras.push(bodyText(
            `${allValidated.length} CVE(s) were cross-validated using AI analysis. ` +
            `${confirmedCVEs.length} confirmed as true positive, ${uncertainCVEs.length} uncertain, ` +
            `${falsePosCVEs.length} classified as false positive and excluded from this report.`
        ));
        paras.push(makeTable(
            ['Status', 'Count', 'Action'],
            [
                ['TRUE POSITIVE', String(confirmedCVEs.length), 'Remediation required'],
                ['UNCERTAIN', String(uncertainCVEs.length), 'Manual verification recommended'],
                ['FALSE POSITIVE', String(falsePosCVEs.length), 'Excluded from report'],
            ],
            { severityIndex: 0 }
        ));
        paras.push(emptyLine());

        if (confirmedCVEs.length > 0) {
            paras.push(sectionHeading('Confirmed Vulnerabilities (True Positives)'));
            const [tbl, omit] = limitedTable(
                ['CVE ID', 'CVSS', 'Severity', 'Confidence', 'AI Analysis', 'Recommendation'],
                confirmedCVEs.sort((a, b) => (b.data?.cvss || 0) - (a.data?.cvss || 0)).map(r => {
                    const v = r.data?.aiValidation || {};
                    return [
                        r.data?.cveId || r.data?.id || 'N/A',
                        String(r.data?.cvss || 'N/A'),
                        r.data?.severity || 'HIGH',
                        `${Math.round((v.confidence || 0) * 100)}%`,
                        (v.analysis || v.reasoning || '').substring(0, 80),
                        (v.recommendation || r.data?.remediation || '').substring(0, 60),
                    ];
                }),
                20, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }

        if (uncertainCVEs.length > 0) {
            paras.push(sectionHeading('Uncertain Findings (Manual Review Required)'));
            const [tbl, omit] = limitedTable(
                ['CVE ID', 'CVSS', 'Severity', 'Confidence', 'AI Analysis'],
                uncertainCVEs.map(r => {
                    const v = r.data?.aiValidation || {};
                    return [
                        r.data?.cveId || r.data?.id || 'N/A',
                        String(r.data?.cvss || 'N/A'),
                        r.data?.severity || 'MEDIUM',
                        `${Math.round((v.confidence || 0) * 100)}%`,
                        (v.analysis || v.reasoning || '').substring(0, 100),
                    ];
                }),
                15, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    if (kevAlert && kevAlert.data.vulnerabilities) {
        hasContent = true;
        paras.push(subHeading('5.2 Actively Exploited Vulnerabilities (CISA KEV)'));
        paras.push(bodyText(
            'The following CVEs are listed in CISA\'s Known Exploited Vulnerabilities catalog and are being actively exploited in the wild.',
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['CVE ID', 'Product', 'Description', 'Required Action'],
            kevAlert.data.vulnerabilities.map(v => [
                v.cveId, `${v.vendorProject || ''} ${v.product || ''}`.trim(),
                (v.shortDescription || v.name || '').substring(0, 80),
                (v.requiredAction || '').substring(0, 60),
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (cveSummary) {
        hasContent = true;
        paras.push(subHeading('5.3 Vulnerability Distribution'));
        const cvd = cveSummary.data || {};

        // Severity distribution table
        paras.push(makeTable(
            ['Severity', 'Count'],
            [
                ['CRITICAL', String(cvd.critical || 0)],
                ['HIGH',     String(cvd.high || 0)],
                ['MEDIUM',   String(cvd.medium || 0)],
                ['LOW',      String(cvd.low || 0)],
            ], { severityIndex: 0 }
        ));
        paras.push(emptyLine());

        // PoC and KEV callouts
        const pocCount = cvd.pocCount || cvd.pocAvailable || 0;
        const kevCount = cvd.kevCount || 0;
        if (pocCount > 0 || kevCount > 0) {
            if (pocCount > 0) {
                paras.push(new Paragraph({
                    spacing: { after: 60 },
                    shading: { type: ShadingType.SOLID, color: COLORS.criticalBg },
                    children: [
                        new TextRun({ text: '  PUBLIC EXPLOITS: ', size: 22, bold: true, color: COLORS.danger, font: 'Calibri' }),
                        new TextRun({ text: `${pocCount} CVE(s) have publicly available Proof-of-Concept exploits  `, size: 22, color: COLORS.primary, font: 'Calibri' }),
                    ],
                }));
            }
            if (kevCount > 0) {
                paras.push(new Paragraph({
                    spacing: { after: 60 },
                    shading: { type: ShadingType.SOLID, color: COLORS.criticalBg },
                    children: [
                        new TextRun({ text: '  CISA KEV: ', size: 22, bold: true, color: COLORS.danger, font: 'Calibri' }),
                        new TextRun({ text: `${kevCount} CVE(s) are in CISA's Known Exploited Vulnerabilities catalog  `, size: 22, color: COLORS.primary, font: 'Calibri' }),
                    ],
                }));
            }
            paras.push(emptyLine());
        }

        // Technology-to-CVE breakdown table
        const techBreakdown = cvd.techCVEBreakdown || cvd.technologyBreakdown || [];
        if (techBreakdown.length > 0) {
            paras.push(sectionHeading('Technology-to-CVE Breakdown'));
            const [tbTech, omTech] = limitedTable(
                ['Technology', 'Total CVEs', 'Critical', 'High'],
                techBreakdown.map(t => [
                    t.technology || t.name || 'Unknown',
                    String(t.total || t.totalCVEs || 0),
                    String(t.critical || 0),
                    String(t.high || 0),
                ]),
                20, { severityIndex: 2 }
            );
            if (tbTech) paras.push(tbTech);
            if (omTech) paras.push(omTech);
            paras.push(emptyLine());
        }

        // Full CVE list from topCVEs — exclude false positives
        const topCVEs = (cvd.topCVEs || []).filter(c => !fpCveIds.has(c.id || c.cveId));
        if (topCVEs.length > 0) {
            paras.push(sectionHeading('Top CVEs (False Positives Excluded)'));
            const [tbCve, omCve] = limitedTable(
                ['CVE ID', 'CVSS', 'Severity', 'Technology', 'Description'],
                topCVEs.map(c => [
                    c.id || c.cveId || '',
                    String(c.cvss || 'N/A'),
                    c.severity || 'N/A',
                    c.technology || c.product || 'N/A',
                    (c.description || '').substring(0, 100),
                ]),
                30, { severityIndex: 2 }
            );
            if (tbCve) paras.push(tbCve);
            if (omCve) paras.push(omCve);
            paras.push(emptyLine());
        }
    }

    if (cveFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.4 CVE Details by Technology'));
        cveFindings.forEach(cf => {
            if (!cf.data.cves || cf.data.cves.length === 0) return;
            // Filter out false positives from individual CVE lists
            const filteredCves = cf.data.cves.filter(c => !fpCveIds.has(c.id));
            if (filteredCves.length === 0) return;
            paras.push(sectionHeading(`Technology: ${cf.data.technology}`));
            const [tbl, omit] = limitedTable(
                ['CVE ID', 'CVSS', 'Severity', 'Published', 'Description'],
                filteredCves.sort((a, b) => (b.cvss || 0) - (a.cvss || 0)).map(c => [
                    c.id, String(c.cvss || 'N/A'), c.severity || 'N/A',
                    (c.published || '').substring(0, 10),
                    (c.description || '').substring(0, 80),
                ]),
                20, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        });
    }

    if (shodanCves.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.5 Additional Vulnerability Intelligence'));
        if (shodanCveSummary) {
            paras.push(bodyText(
                `${shodanCveSummary.data.totalCVEs} CVEs identified across detected technologies. ` +
                `${shodanCveSummary.data.critical || 0} critical, ${shodanCveSummary.data.high || 0} high severity.` +
                (shodanCveSummary.data.kevCount > 0 ? ` ${shodanCveSummary.data.kevCount} in CISA KEV catalog.` : '')
            ));
        }
        const [tbl, omit] = limitedTable(
            ['CVE ID', 'CVSS', 'Severity', 'Product', 'KEV', 'Validation', 'Description'],
            shodanCves.sort((a, b) => (b.data.cvss || 0) - (a.data.cvss || 0)).map(r => [
                r.data.cveId || '', String(r.data.cvss || 'N/A'), r.data.severity || '',
                r.data.product || '', r.data.kev ? 'YES' : 'No',
                validationLabel(r.confidence),
                (r.data.summary || '').slice(0, 80),
            ]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (nucleiFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.6 Template-Based Vulnerability Scan'));
        if (nucleiSummary) {
            paras.push(makeTable(['Severity', 'Count'], [
                ['Critical', String(nucleiSummary.data?.critical ?? 0)],
                ['High', String(nucleiSummary.data?.high ?? 0)],
                ['Medium', String(nucleiSummary.data?.medium ?? 0)],
                ['Low', String(nucleiSummary.data?.low ?? 0)],
            ], { severityIndex: 0 }));
            paras.push(emptyLine());
        }
        const critHigh = nucleiFindings.filter(r => ['CRITICAL', 'HIGH'].includes((r.data?.severity || '').toUpperCase()));
        if (critHigh.length > 0) {
            const [tbl, omit] = limitedTable(
                ['Template', 'Severity', 'Host', 'Validation', 'Description'],
                critHigh.map(r => [
                    (r.data.templateId || r.data.template || '').substring(0, 40),
                    (r.data.severity || '').toUpperCase(),
                    (r.data.host || r.data.url || '').substring(0, 40),
                    validationLabel(r.confidence),
                    (r.data.description || r.data.name || '').substring(0, 60),
                ]),
                20, { severityIndex: 1 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
        paras.push(emptyLine());
    }

    if (sqlFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.7 SQL Injection Vulnerabilities'));
        paras.push(bodyText(
            `${sqlFindings.length} injectable parameter(s) confirmed. Immediate remediation required.`,
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['Parameter', 'Injection Type', 'Database', 'URL'],
            sqlFindings.map(r => [
                r.data.parameter || 'N/A', r.data.technique || r.data.injectionType || 'N/A',
                r.data.dbms || r.data.database || 'Unknown',
                (r.data.url || r.data.targetUrl || '').substring(0, 50),
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (niktoFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.8 Web Server Vulnerabilities'));
        const critNikto = niktoFindings.filter(r => ['CRITICAL', 'HIGH'].includes((r.data?.severity || '').toUpperCase()));
        if (critNikto.length > 0) {
            const [tbl, omit] = limitedTable(
                ['Finding', 'Path', 'Severity', 'Validation'],
                critNikto.map(r => [
                    (r.data.title || '').substring(0, 50), r.data.path || 'N/A', r.data.severity || 'HIGH',
                    validationLabel(r.confidence),
                ]),
                20, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
        }
        paras.push(emptyLine());
    }

    if (zapAlerts.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.9 Web Application Vulnerabilities'));
        paras.push(bodyText(`${zapAlerts.length} web application security issue(s) identified.`));
        const sortedZap = zapAlerts.sort((a, b) => sevRank(getSev(a)) - sevRank(getSev(b)));
        const [tbl, omit] = limitedTable(
            ['Finding', 'Severity', 'URL', 'Validation', 'Description'],
            sortedZap.map(r => [
                (r.data.alert || r.data.title || r.type.replace(/_/g, ' ')).substring(0, 40),
                r.data.severity || r.data.risk || 'MEDIUM',
                (r.data.url || '').substring(0, 40),
                validationLabel(r.confidence),
                (r.data.description || r.data.solution || '').substring(0, 60),
            ]),
            20, { severityIndex: 1 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (secrets.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.10 Exposed Secrets & Credentials'));
        paras.push(bodyText(
            `${secrets.length} secret(s) or credential(s) found in public repositories or web assets. Immediate rotation required.`,
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['Type', 'Location', 'Severity', 'Validation'],
            secrets.map(r => [
                r.data?.secretType || r.data?.type || intelligenceCategory(r.type),
                (r.data?.url || r.data?.file || r.data?.repo || '').substring(0, 60),
                r.data?.severity || 'HIGH',
                validationLabel(r.confidence),
            ]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const pocResults = dedupBy(
        deduped.filter(r => r.type === 'poc_available'),
        r => r.data?.cveId || r.data?.id || ''
    );
    if (pocResults.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.11 CVEs with Public Exploits'));
        paras.push(bodyText(
            `${pocResults.length} CVE(s) have publicly available proof-of-concept exploits. These vulnerabilities are significantly more likely to be exploited.`,
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['CVE ID', 'CVSS', 'Severity', 'Exploit Source', 'Validation', 'Description'],
            pocResults.map(r => [
                r.data?.cveId || r.data?.id || '',
                String(r.data?.cvss || 'N/A'),
                r.data?.severity || 'HIGH',
                (r.data?.exploitSource || r.data?.source || r.data?.url || '').substring(0, 40),
                validationLabel(r.confidence),
                (r.data?.description || r.data?.title || '').substring(0, 60),
            ]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const aiVulnFindings = deduped.filter(r => r.source === 'WebSecurityScanner');
    if (aiVulnFindings.length > 0) {
        hasContent = true;
        paras.push(subHeading('5.12 AI-Detected Security Issues'));
        const adminPanels = aiVulnFindings.filter(r => r.type === 'admin_panel_found');
        const exposedFiles = aiVulnFindings.filter(r => r.type === 'exposed_sensitive_file');
        const missingHeaders = aiVulnFindings.filter(r => r.type === 'missing_security_header');
        const misconfigs = aiVulnFindings.filter(r => r.type === 'security_misconfiguration');
        if (adminPanels.length > 0) {
            paras.push(bodyText(`Admin Panels Found: ${adminPanels.length}`, { bold: true, color: COLORS.danger }));
            const [tbl, omit] = limitedTable(
                ['URL', 'Title', 'Severity'],
                adminPanels.map(r => [(r.data?.url || '').substring(0, 60), r.data?.title || 'Admin Panel', r.data?.severity || 'HIGH']),
                10, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (exposedFiles.length > 0) {
            paras.push(bodyText(`Exposed Sensitive Files: ${exposedFiles.length}`, { bold: true, color: COLORS.warning }));
            const [tbl, omit] = limitedTable(
                ['File Path', 'Description', 'Severity'],
                exposedFiles.map(r => [(r.data?.url || r.data?.path || '').substring(0, 60), (r.data?.description || '').substring(0, 50), r.data?.severity || 'MEDIUM']),
                10, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (missingHeaders.length > 0) {
            paras.push(bodyText(`Missing Security Headers: ${missingHeaders.length}`));
            const [tbl, omit] = limitedTable(
                ['Header', 'URL', 'Impact'],
                missingHeaders.map(r => [r.data?.header || r.data?.title || '', (r.data?.url || '').substring(0, 50), (r.data?.description || r.data?.impact || '').substring(0, 50)]),
                10
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        if (misconfigs.length > 0) {
            paras.push(bodyText(`Security Misconfigurations: ${misconfigs.length}`));
            const [tbl, omit] = limitedTable(
                ['Issue', 'URL', 'Severity'],
                misconfigs.map(r => [(r.data?.title || r.data?.description || '').substring(0, 50), (r.data?.url || '').substring(0, 50), r.data?.severity || 'MEDIUM']),
                10, { severityIndex: 2 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    // NmapScan Service Fingerprinting removed — already in Attack Surface section 4.19

    if (!hasContent) return [];
    paras.push(pageBreak());
    return paras;
}

// DOMAIN: THREAT INTELLIGENCE
// Includes: Breaches, Dark Web, Ransomware,
//           Infostealers, Threat Feeds, AI Intel,
//           Correlations, URL/Phishing
function buildThreatIntel(session, deduped, aiNarrative) {
    const paras = [];
    let hasContent = false;

    const breaches = dedupBy(
        deduped.filter(r =>
            r.type === 'confirmed_breach' || r.type?.includes('breach') || r.type === 'hibp_breaches'
        ).filter(r => (r.confidence || 0) > 0),
        r => (r.data?.breachName || r.data?.breachTitle || r.data?.title || '').toLowerCase()
    );
    const pastes = dedupBy(
        deduped.filter(r => r.type?.includes('paste')),
        r => r.data?.link || r.data?.url || r.data?.title
    );
    const credLeaks = dedupBy(
        deduped.filter(r => r.type === 'credential_leak' || r.type === 'dehashed_result' || r.type === 'leak_check_result' || r.type === 'comb_exposure'),
        r => (r.data?.email || '') + ':' + (r.data?.source || r.data?.breachName || '') + ':' + (r.type || '')
    );
    const infostealers = dedupBy(
        deduped.filter(r => r.type === 'infostealer_log' || r.type?.includes('stealer')),
        r => r.data?.link || r.data?.date + r.data?.snippet
    );
    const darkResults = dedupBy(
        deduped.filter(r =>
            r.source === 'DarkWeb' || r.source === 'Telegram' ||
            r.type?.includes('dark') || r.type?.includes('telegram')
        ).filter(r => (r.confidence || 0) > 0),
        r => r.data?.title || r.data?.link || r.data?.url
    );
    const ransomware = dedupBy(
        deduped.filter(r => r.type === 'ransomware_victim' || r.type === 'ransomware_post' || r.type === 'ransomware_summary'),
        r => `${r.data?.victim}-${r.data?.group}`
    );
    const threatFeeds = dedupBy(
        deduped.filter(r => r.type === 'threat_feed_match' || r.type === 'urlhaus_host' ||
            r.type === 'threatfox_iocs' || r.type === 'virustotal_report' || r.type === 'otx_report'),
        r => r.data?.source || r.type
    );
    const correlations = deduped.filter(r => r.type === 'correlation_insight' || r.type === 'ai_correlation_insight');
    const claudeIntel = dedupBy(
        deduped.filter(r => r.type?.startsWith('claude_') && r.type !== 'claude_leak_error'),
        r => r.data?.breachName || r.data?.title || r.data?.description?.substring(0, 50) || r.type
    );
    const aiAttackPath = deduped.find(r => r.type === 'ai_attack_path');
    const urlAnalysis = dedupBy(
        deduped.filter(r => r.type === 'url_analysis' || r.type === 'phishing_check' || r.type === 'malware_url'),
        r => r.data?.url || r.type
    );
    const abuseReports = dedupBy(deduped.filter(r => r.type === 'ip_abuse_report'), r => r.data?.ip);

    const combPrelim = deduped.filter(r =>
        r.type === 'comb_summary' || r.type === 'comb_credential' ||
        r.type === 'comb_exposure' || r.source === 'ProxyNovaCOMB'
    );
    const hasAny = breaches.length > 0 || pastes.length > 0 || credLeaks.length > 0 ||
                   infostealers.length > 0 || darkResults.length > 0 || ransomware.length > 0 ||
                   threatFeeds.length > 0 || correlations.length > 0 || claudeIntel.length > 0 ||
                   aiAttackPath || urlAnalysis.length > 0 || abuseReports.length > 0 ||
                   combPrelim.length > 0;

    if (!hasAny) return [];

    paras.push(heading('6. THREAT INTELLIGENCE'));

    if (aiNarrative?.threatLandscape) {
        String(aiNarrative.threatLandscape).split('\n').filter(l => l.trim()).forEach(line =>
            paras.push(bodyText(line))
        );
        paras.push(emptyLine());
    }

    if (breaches.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.1 Data Breach Exposure'));
        if (aiNarrative?.breachNarrative) {
            String(aiNarrative.breachNarrative).split('\n').filter(l => l.trim()).forEach(line =>
                paras.push(bodyText(line))
            );
            paras.push(emptyLine());
        }
        const confirmed = breaches.filter(r => r.type === 'confirmed_breach');
        if (confirmed.length > 0) {
            const [tbl, omit] = limitedTable(
                ['Breach Name', 'Date', 'Records', 'Compromised Data', 'Verified'],
                confirmed.map(r => [
                    r.data.breachTitle || r.data.breachName || 'Unknown',
                    r.data.breachDate || 'Unknown',
                    r.data.pwnCount ? Number(r.data.pwnCount).toLocaleString() : 'N/A',
                    (r.data.dataClasses || []).join(', ').substring(0, 60),
                    r.data.isVerified ? 'Yes' : 'No',
                ]),
                20
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        // Other breach refs
        const otherBreaches = breaches.filter(r => r.type !== 'confirmed_breach');
        if (otherBreaches.length > 0) {
            const [tbl, omit] = limitedTable(
                ['Category', 'Severity', 'Finding', 'Reference'],
                otherBreaches.map(r => [
                    intelligenceCategory(r.type), r.data?.severity || 'HIGH',
                    (r.data?.title || r.data?.snippet || r.data?.breachName || '').substring(0, 60),
                    (r.data?.link || r.data?.url || '').substring(0, 50),
                ]),
                20, { severityIndex: 1 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
    }

    if (credLeaks.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.2 Credential Exposure'));
        const [tbl, omit] = limitedTable(
            ['Email / Username', 'Source', 'Severity', 'Details'],
            credLeaks.map(r => [
                r.data?.email || r.data?.username || 'N/A',
                r.data?.source || r.data?.breachName || 'N/A',
                r.data?.severity || 'HIGH',
                (r.data?.exposedData || r.data?.snippet || '').substring(0, 50),
            ]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const xposedResults = dedupBy(
        deduped.filter(r => r.type === 'xposed_check' || r.type === 'xposed_result'),
        r => r.data?.email || r.data?.domain || ''
    );
    if (xposedResults.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.3 Breach Exposure Verification'));
        paras.push(bodyText('Independent breach exposure verification through cross-referenced breach databases.'));
        const [tbl, omit] = limitedTable(
            ['Email / Domain', 'Breaches Found', 'Severity', 'Details'],
            xposedResults.map(r => {
                const d = r.data || {};
                return [
                    d.email || d.domain || 'N/A',
                    String(d.breachCount || d.breaches?.length || 'N/A'),
                    d.severity || (d.breachCount > 5 ? 'HIGH' : 'MEDIUM'),
                    (d.breaches || []).slice(0, 5).join(', ').substring(0, 60) || d.summary || 'N/A',
                ];
            }),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (infostealers.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.4 Infostealer Detections'));
        paras.push(bodyText(
            `${infostealers.length} infostealer log entry(s) detected. This indicates compromised endpoints with stolen credentials, cookies, and financial data.`,
            { bold: true, color: COLORS.danger }
        ));

        // Render enriched infostealer data (HudsonRock summary or detailed records)
        infostealers.forEach(r => {
            const d = r.data || {};
            const hasMachine = d.computer_name && d.computer_name !== 'N/A';
            const hasSummary = d.employees_compromised || d.users_compromised || d.total_records;

            if (hasMachine) {
                // Detailed machine record
                const details = [`Computer: ${d.computer_name}`, `OS: ${d.operating_system || 'N/A'}`];
                if (d.stealer_family && d.stealer_family !== 'Unknown') details.push(`Malware: ${d.stealer_family}`);
                if (d.date_compromised && d.date_compromised !== 'N/A') details.push(`Date: ${d.date_compromised}`);
                if (d.ip && d.ip !== 'N/A') details.push(`IP: ${d.ip}`);
                if (d.malware_path && d.malware_path !== 'N/A') details.push(`Path: ${d.malware_path}`);
                if (d.credentials_count > 0) details.push(`Credentials: ${d.credentials_count} stolen`);
                paras.push(bodyText(details.join(' | '), { color: COLORS.danger }));
            } else if (hasSummary) {
                // HudsonRock summary intelligence
                const lines = [];
                if (d.total_records) lines.push(`Total compromised records: ${d.total_records}`);
                if (d.employees_compromised > 0) lines.push(`Employees compromised: ${d.employees_compromised}`);
                if (d.users_compromised > 0) lines.push(`Users compromised: ${d.users_compromised}`);
                if (d.third_parties_compromised > 0) lines.push(`Third-party services exposed: ${d.third_parties_compromised}`);
                if (d.last_employee_compromised && d.last_employee_compromised !== 'N/A') lines.push(`Last employee breach: ${d.last_employee_compromised}`);
                if (d.last_user_compromised && d.last_user_compromised !== 'N/A') lines.push(`Last user breach: ${d.last_user_compromised}`);
                paras.push(bodyText(lines.join(' | '), { color: COLORS.danger }));

                // Compromised URLs table
                if (d.compromised_urls) {
                    const urls = d.compromised_urls.split('\n').filter(Boolean);
                    if (urls.length) {
                        const [urlTbl] = limitedTable(
                            ['Compromised URL', 'Details'],
                            urls.map(u => {
                                const match = u.match(/^(.+?)\s*\((.+)\)$/);
                                return match ? [match[1].trim(), match[2].trim()] : [u, ''];
                            }),
                            15
                        );
                        if (urlTbl) paras.push(urlTbl);
                    }
                }
            } else {
                // Minimal fallback
                paras.push(bodyText(d.note || d.snippet || d.description || 'Infostealer detection', { color: COLORS.danger }));
            }
        });
        paras.push(emptyLine());
    }

    if (ransomware.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.5 Ransomware Intelligence'));
        paras.push(bodyText(
            'Ransomware victim listings indicate confirmed or claimed compromise by ransomware operators.',
            { bold: true, color: COLORS.danger }
        ));
        const [tbl, omit] = limitedTable(
            ['Victim', 'Group', 'Date', 'Sector', 'Severity'],
            ransomware.map(r => [
                r.data.victim || '', r.data.group || 'Unknown',
                r.data.date || 'N/A', r.data.sector || 'N/A', r.data.severity || 'CRITICAL',
            ]),
            20, { severityIndex: 4 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (darkResults.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.6 Dark Web & Underground Intelligence'));
        const [tbl, omit] = limitedTable(
            ['Category', 'Severity', 'Description', 'Reference'],
            darkResults.map(r => [
                r.data.category || intelligenceCategory(r.type),
                r.data.severity || 'HIGH',
                (r.data.title || r.data.snippet || '').substring(0, 60),
                (r.data.link || r.data.url || '').substring(0, 50),
            ]),
            20, { severityIndex: 1 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (pastes.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.7 Paste Site Exposures'));
        const [tbl, omit] = limitedTable(
            ['Title', 'Severity', 'Reference'],
            pastes.map(r => [
                (r.data.pasteTitle || r.data.title || 'Untitled').substring(0, 60),
                r.data.severity || 'HIGH',
                (r.data.link || r.data.url || '').substring(0, 50),
            ]),
            20, { severityIndex: 1 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (threatFeeds.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.8 Threat Feed Matches'));
        threatFeeds.forEach(r => {
            const d = r.data;
            paras.push(bodyText(d.title || d.source || intelligenceCategory(r.type), { bold: true }));
            if (d.malicious !== undefined) paras.push(labelValue('Malicious Detections', `${d.malicious}/${d.totalEngines || 'N/A'}`));
            if (d.pulseCount !== undefined) paras.push(labelValue('Threat Pulses', String(d.pulseCount)));
            if (d.tags?.length) paras.push(labelValue('Tags', d.tags.join(', ')));
        });
        paras.push(emptyLine());
    }

    if (abuseReports.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.9 IP Abuse Intelligence'));
        const [tbl] = limitedTable(
            ['IP', 'Abuse Score', 'Reports', 'ISP', 'Tor'],
            abuseReports.map(r => [
                r.data.ip || '', `${r.data.abuseScore || 0}%`,
                String(r.data.totalReports || 0), r.data.isp || 'N/A',
                r.data.isTor ? 'YES' : 'No',
            ]),
            10
        );
        if (tbl) paras.push(tbl);
        paras.push(emptyLine());
    }

    if (aiAttackPath?.data) {
        hasContent = true;
        const ap = aiAttackPath.data;
        paras.push(subHeading('6.10 Attack Path Analysis'));
        if (ap.attackFeasibility) {
            paras.push(new Paragraph({
                spacing: { after: 80 },
                children: [
                    new TextRun({ text: 'Attack Feasibility: ', size: 22, bold: true, color: COLORS.primary, font: 'Calibri' }),
                    new TextRun({
                        text: ap.attackFeasibility, size: 22, bold: true,
                        color: ['TRIVIAL', 'EASY'].includes(ap.attackFeasibility) ? COLORS.danger : COLORS.warning,
                        font: 'Calibri',
                    }),
                ],
            }));
        }
        if (ap.attackPath && ap.attackPath.length > 0) {
            paras.push(bodyText('Exploitation Chain:', { bold: true }));
            ap.attackPath.forEach((step, i) => {
                const txt = typeof step === 'object' ? (step.action || step.description || step.phase || JSON.stringify(step)) : String(step);
                paras.push(bulletPoint(`Step ${i + 1}: ${txt}`));
            });
        }
        if (ap.mitigations && ap.mitigations.length > 0) {
            paras.push(emptyLine());
            paras.push(bodyText('Mitigations:', { bold: true, color: COLORS.success }));
            ap.mitigations.forEach(m => {
                const txt = typeof m === 'object' ? (m.action || m.description || JSON.stringify(m)) : String(m);
                paras.push(bulletPoint(txt));
            });
        }
        paras.push(emptyLine());
    }

    if (claudeIntel.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.11 AI Breach Intelligence'));
        const [tbl, omit] = limitedTable(
            ['Category', 'Severity', 'Finding'],
            claudeIntel.map(r => [
                intelligenceCategory(r.type), r.data?.severity || 'HIGH',
                (r.data?.title || r.data?.breachName || r.data?.description || '').substring(0, 80),
            ]),
            20, { severityIndex: 1 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const combResults = deduped.filter(r =>
        r.type === 'comb_summary' || r.type === 'comb_credential' ||
        r.type === 'comb_exposure' || r.source === 'ProxyNovaCOMB'
    );
    const combSummary = combResults.find(r => r.type === 'comb_summary');
    const combCreds = dedupBy(
        combResults.filter(r => r.type === 'comb_credential' || r.type === 'comb_exposure'),
        r => (r.data?.email || r.data?.username || '') + ':' + (r.data?.password || r.data?.hash || '')
    );
    if (combSummary || combCreds.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.12 COMB Credential Intelligence'));
        paras.push(bodyText(
            'The Compilation of Many Breaches (COMB) is a massive aggregated credential database. ' +
            'Exposure in COMB indicates credentials have been compiled from multiple breaches and are widely circulated among threat actors.',
            { color: COLORS.danger }
        ));
        paras.push(emptyLine());

        if (combSummary) {
            const cd = combSummary.data || {};
            const summaryRows = [];
            if (cd.totalRecords !== undefined) summaryRows.push(['Total Records in COMB', String(cd.totalRecords).replace(/\B(?=(\d{3})+(?!\d))/g, ',')]);
            if (cd.plaintextCount !== undefined) summaryRows.push(['Plaintext Passwords', String(cd.plaintextCount)]);
            if (cd.hashedCount !== undefined) summaryRows.push(['Hashed Passwords', String(cd.hashedCount)]);
            if (cd.emailsExposed !== undefined) summaryRows.push(['Emails Exposed', String(cd.emailsExposed)]);
            if (cd.uniqueDomains !== undefined) summaryRows.push(['Unique Domains', String(cd.uniqueDomains)]);
            if (cd.oldestRecord) summaryRows.push(['Oldest Record', cd.oldestRecord]);
            if (cd.newestRecord) summaryRows.push(['Newest Record', cd.newestRecord]);
            if (summaryRows.length > 0) {
                paras.push(makeTable(['Metric', 'Value'], summaryRows));
                paras.push(emptyLine());
            }
        }

        if (combCreds.length > 0) {
            paras.push(bodyText(`${combCreds.length} credential pair(s) found in COMB dataset:`, { bold: true }));
            const [tbl, omit] = limitedTable(
                ['Email', 'Password (Masked)', 'Length', 'Type'],
                combCreds.map(r => {
                    const d = r.data || {};
                    const email = d.email || d.username || 'N/A';
                    const pw = d.password || d.hash || '';
                    const masked = pw.length > 2 ? pw.substring(0, 2) + '*'.repeat(Math.min(pw.length - 2, 12)) : '***';
                    const pwType = d.type || (d.hash ? 'Hash' : (d.password ? 'Plaintext' : 'Unknown'));
                    return [email, masked, String(pw.length || 'N/A'), pwType];
                }),
                25, { severityIndex: 3 }
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }

        // Link to ProxyNova search
        const searchEmail = combCreds.length > 0
            ? (combCreds[0].data?.email || combCreds[0].data?.username || '')
            : (session.query || '');
        if (searchEmail) {
            paras.push(linkParagraph('ProxyNova COMB Search', `https://www.proxynova.com/tools/comb?email=${encodeURIComponent(searchEmail)}`));
        }
        paras.push(emptyLine());
    }

    if (correlations.length > 0) {
        hasContent = true;
        paras.push(subHeading('6.13 Cross-Domain Correlations'));
        correlations.sort((a, b) => sevRank(getSev(a)) - sevRank(getSev(b)));
        correlations.slice(0, 10).forEach((ins, i) => {
            const d = ins.data;
            const sev = (d.severity || 'HIGH').toUpperCase();
            paras.push(new Paragraph({
                spacing: { after: 60 },
                children: [
                    new TextRun({ text: `[${sev}] `, size: 20, bold: true, color: severityColor(sev), font: 'Calibri' }),
                    new TextRun({ text: d.title || d.insight || `Correlation ${i + 1}`, size: 20, bold: true, color: COLORS.primary, font: 'Calibri' }),
                ],
            }));
            if (d.description) paras.push(bodyText(d.description));
            if (d.remediation) paras.push(bodyText(`Remediation: ${d.remediation}`, { color: COLORS.accent }));
            paras.push(emptyLine());
        });
        if (correlations.length > 10) {
            paras.push(bodyText(`${correlations.length - 10} additional correlation(s) omitted.`, { italic: true, color: COLORS.muted }));
        }
    }

    if (!hasContent) return [];
    paras.push(pageBreak());
    return paras;
}

// DOMAIN: DIGITAL IDENTITY
// Includes: Emails, Social, Username Enum,
//           LinkedIn, Gravatar, Email Rep
function buildDigitalIdentity(session, deduped) {
    const paras = [];
    let hasContent = false;

    const emails = dedupStrings(session.summary.emails);
    const profiles = dedupBy(session.summary.socialProfiles || [], p => p.url || p.platform + p.username);
    const usernameMatches = dedupBy(deduped.filter(r => r.type === 'username_match'), r => r.data?.url || r.data?.platform + r.data?.username);
    const gravatar = deduped.find(r => r.type === 'gravatar_profile');
    const bbProfile = deduped.find(r => r.source === 'Blackbird' && r.type === 'behavioral_profile');
    const linkedin = deduped.filter(r => r.source === 'LinkedIn');
    const employeeSummary = linkedin.find(r => r.type === 'employee_summary');
    const employees = linkedin.filter(r => r.type === 'employee_profile');
    const companies = linkedin.filter(r => r.type === 'company_page');
    const emailReps = dedupBy(deduped.filter(r => r.type === 'email_reputation'), r => r.data?.email);
    const webResults = dedupBy(
        deduped.filter(r =>
            (r.source === 'Google' || r.source === 'DeepDork' || r.source === 'WebScraper' ||
             (r.source === 'DuckDuckGo' && !r.type?.includes('breach')))
            && (r.confidence || 0) > 0
        ),
        r => r.data?.link || r.data?.url || r.data?.title
    );

    const phonePrelim = deduped.filter(r => r.type === 'phone_analysis' || r.type === 'carrier_info' || r.type === 'phone_lookup');
    const hasAny = emails.length > 0 || profiles.length > 0 || usernameMatches.length > 0 ||
                   gravatar || bbProfile || linkedin.length > 0 || emailReps.length > 0 ||
                   webResults.length > 0 || phonePrelim.length > 0;

    if (!hasAny) return [];

    paras.push(heading('7. DIGITAL IDENTITY & EXPOSURE'));

    if (emails.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.1 Email Addresses'));
        const byDomain = {};
        emails.forEach(e => {
            const domain = e.split('@')[1] || 'unknown';
            if (!byDomain[domain]) byDomain[domain] = [];
            byDomain[domain].push(e);
        });
        const emailRows = [];
        Object.entries(byDomain).sort((a, b) => b[1].length - a[1].length).forEach(([domain, addrs]) => {
            addrs.sort().forEach(a => emailRows.push([a, domain]));
        });
        const [tbl, omit] = limitedTable(['Email Address', 'Domain'], emailRows, 20);
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (emailReps.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.2 Email Reputation'));
        const [tbl, omit] = limitedTable(
            ['Email', 'Score', 'Breached', 'Spoofable', 'Disposable'],
            emailReps.map(r => [
                r.data.email || 'N/A',
                r.data.reputation || 'N/A',
                r.data.credentialsLeaked ? `Yes (${r.data.breachCount || 0})` : 'No',
                r.data.spoofable ? 'YES' : 'No',
                r.data.disposable ? 'YES' : 'No',
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    const phoneResults = dedupBy(
        deduped.filter(r => r.type === 'phone_analysis' || r.type === 'carrier_info' || r.type === 'phone_lookup'),
        r => r.data?.phone || r.data?.number || ''
    );
    if (phoneResults.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.3 Phone Intelligence'));
        const phoneRows = phoneResults.map(r => {
            const d = r.data || {};
            return [
                d.phone || d.number || 'N/A',
                d.carrier || d.provider || 'N/A',
                d.type || d.lineType || 'N/A',
                d.country || d.location || 'N/A',
                d.valid !== undefined ? (d.valid ? 'Valid' : 'Invalid') : 'N/A',
            ];
        });
        const [tbl, omit] = limitedTable(
            ['Phone Number', 'Carrier', 'Line Type', 'Country/Location', 'Valid'],
            phoneRows, 20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);

        // Show risk indicators if present
        const riskPhones = phoneResults.filter(r => r.data?.riskLevel || r.data?.spam || r.data?.voip);
        if (riskPhones.length > 0) {
            paras.push(emptyLine());
            riskPhones.forEach(r => {
                const d = r.data || {};
                const flags = [];
                if (d.voip) flags.push('VoIP');
                if (d.spam) flags.push('Spam Reported');
                if (d.disposable) flags.push('Disposable');
                if (d.riskLevel) flags.push(`Risk: ${d.riskLevel}`);
                if (flags.length > 0) {
                    paras.push(bulletPoint(`${d.phone || d.number}: ${flags.join(', ')}`));
                }
            });
        }
        paras.push(emptyLine());
    }

    if (profiles.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.4 Social Media Profiles'));
        const [tbl, omit] = limitedTable(
            ['Platform', 'Username', 'Category', 'URL'],
            profiles.map(p => [
                p.platform || 'Unknown', p.username || 'N/A',
                p.category || 'Social', (p.url || '').substring(0, 50),
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (usernameMatches.length > 0) {
        hasContent = true;
        paras.push(subHeading(`7.5 Account Registrations (${usernameMatches.length} found)`));
        if (bbProfile?.data?.profile) {
            paras.push(bodyText('Behavioral Profile:', { bold: true }));
            bbProfile.data.profile.forEach(p => paras.push(bulletPoint(p)));
            paras.push(emptyLine());
        }
        // Group by category
        const byCat = {};
        usernameMatches.forEach(r => {
            const c = r.data?.category || 'Other';
            if (!byCat[c]) byCat[c] = [];
            byCat[c].push(r);
        });
        Object.entries(byCat).sort((a, b) => b[1].length - a[1].length).slice(0, 8).forEach(([cat, items]) => {
            paras.push(sectionHeading(`${cat} (${items.length})`));
            const [tbl, omit] = limitedTable(
                ['Platform', 'Username', 'URL'],
                items.map(r => [r.data?.platform || '', r.data?.username || '', (r.data?.url || '').substring(0, 50)]),
                15
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        });
    }

    if (gravatar) {
        hasContent = true;
        paras.push(subHeading('7.6 Gravatar Profile'));
        if (gravatar.data.displayName) paras.push(labelValue('Name', gravatar.data.displayName));
        if (gravatar.data.location) paras.push(labelValue('Location', gravatar.data.location));
        if (gravatar.data.bio) paras.push(labelValue('Bio', gravatar.data.bio));
        if (gravatar.data.link) paras.push(linkParagraph('Profile', gravatar.data.link));
        paras.push(emptyLine());
    }

    if (employeeSummary || employees.length > 0 || companies.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.7 Professional Network Intelligence'));
        if (employeeSummary) {
            paras.push(labelValue('Current Employees', employeeSummary.data.totalEmployeesFound));
            paras.push(labelValue('Former Employees', employeeSummary.data.totalFormerEmployees || 0));
            if (employeeSummary.data.departments && Object.keys(employeeSummary.data.departments).length > 0) {
                const [tbl] = limitedTable(
                    ['Department', 'Headcount'],
                    Object.entries(employeeSummary.data.departments).sort((a, b) => b[1] - a[1]).map(([d, c]) => [d, String(c)]),
                    15
                );
                if (tbl) paras.push(tbl);
            }
            if (employeeSummary.data.seniorLeaders && employeeSummary.data.seniorLeaders.length > 0) {
                paras.push(emptyLine());
                paras.push(bodyText('Senior Leadership:', { bold: true }));
                const [tbl] = limitedTable(
                    ['Name', 'Title', 'Department'],
                    employeeSummary.data.seniorLeaders.map(l => [l.name, l.title, l.department || 'N/A']),
                    10
                );
                if (tbl) paras.push(tbl);
            }
            paras.push(emptyLine());
        }
        if (employees.length > 0 && !employeeSummary) {
            const [tbl, omit] = limitedTable(
                ['Name', 'Title', 'Department', 'Seniority'],
                employees.map(e => [e.data.personName, e.data.jobTitle, e.data.department || 'N/A', e.data.seniority || 'N/A']),
                20
            );
            if (tbl) paras.push(tbl);
            if (omit) paras.push(omit);
            paras.push(emptyLine());
        }
        companies.forEach(c => {
            paras.push(labelValue('Organization', c.data.companyName));
            if (c.data.estimatedSize) paras.push(labelValue('Size', `${c.data.estimatedSize} employees`));
            if (c.data.industry) paras.push(labelValue('Industry', c.data.industry));
        });
        paras.push(emptyLine());
    }

    if (webResults.length > 0) {
        hasContent = true;
        paras.push(subHeading('7.8 Open Web Intelligence'));
        const [tbl, omit] = limitedTable(
            ['Title', 'URL'],
            webResults.map(r => [
                (r.data.title || '').substring(0, 60),
                (r.data.link || r.data.url || '').substring(0, 60),
            ]),
            20
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
        paras.push(emptyLine());
    }

    if (!hasContent) return [];
    paras.push(pageBreak());
    return paras;
}

// RECOMMENDATIONS
function buildRecommendations(session, deduped, aiNarrative) {
    const paras = [heading('8. PRIORITIZED RECOMMENDATIONS')];
    const ts = session.threatScore;
    const results = session.results || [];
    const allRecs = [];

    // From AI
    if (aiNarrative?.immediateActions) {
        aiNarrative.immediateActions.forEach(r => allRecs.push({ text: r, priority: 'CRITICAL' }));
    }
    // From AI exec summary
    const aiExec = results.find(r => r.type === 'ai_executive_summary');
    if (aiExec?.data?.recommendedActions) {
        aiExec.data.recommendedActions.forEach(r => {
            if (!allRecs.some(e => e.text === r)) allRecs.push({ text: r, priority: 'HIGH' });
        });
    }
    // From threat score
    if (ts && ts.recommendations) {
        ts.recommendations.forEach(r => {
            if (!allRecs.some(e => e.text === r)) allRecs.push({ text: r, priority: 'HIGH' });
        });
    }
    // From AI attack path
    const aiAP = results.find(r => r.type === 'ai_attack_path');
    if (aiAP?.data?.mitigations) {
        (Array.isArray(aiAP.data.mitigations) ? aiAP.data.mitigations : []).forEach(r => {
            const text = typeof r === 'string' ? r : r.action || r.description || '';
            if (text && !allRecs.some(e => e.text === text)) allRecs.push({ text, priority: 'MEDIUM' });
        });
    }

    // Findings-based fallback
    if (allRecs.length === 0) {
        const hasBreaches = (session.summary?.breaches || []).length > 0;
        const hasVulns = (session.summary?.vulnerabilities || []).length > 0;
        const hasDarkWeb = results.some(r => r.type?.includes('dark') || r.type?.includes('ransomware'));
        const hasCredLeaks = results.some(r => r.type === 'credential_leak' || r.type === 'dehashed_result');
        const hasExposedPorts = results.some(r => r.type === 'open_port' || r.type === 'port_scan');

        if (hasBreaches)     allRecs.push({ text: 'Rotate credentials for all accounts affected by identified data breaches.', priority: 'CRITICAL' });
        if (hasCredLeaks)    allRecs.push({ text: 'Implement mandatory multi-factor authentication for all user accounts with leaked credentials.', priority: 'CRITICAL' });
        if (hasVulns)        allRecs.push({ text: 'Patch critical and high-severity CVEs on exposed infrastructure immediately.', priority: 'CRITICAL' });
        if (hasExposedPorts) allRecs.push({ text: 'Restrict external access to open ports and services via firewall rules.', priority: 'HIGH' });
        if (hasDarkWeb)      allRecs.push({ text: 'Establish continuous dark web monitoring for the organization and key personnel.', priority: 'HIGH' });
        allRecs.push({ text: 'Conduct employee security awareness training on phishing and credential hygiene.', priority: 'MEDIUM' });
        allRecs.push({ text: 'Implement continuous external attack surface monitoring.', priority: 'MEDIUM' });
    }

    const PRIO = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    allRecs.sort((a, b) => (PRIO[a.priority] || 3) - (PRIO[b.priority] || 3));

    paras.push(bodyText(
        `${allRecs.length} remediation action(s) recommended, ordered by priority.`
    ));
    paras.push(emptyLine());

    const recRows = allRecs.slice(0, 15).map((r, i) => [String(i + 1), r.priority, r.text]);
    paras.push(makeTable(['#', 'Priority', 'Recommendation'], recRows, { severityIndex: 1 }));

    paras.push(pageBreak());
    return paras;
}

// APPENDIX A: INDICATORS OF COMPROMISE
function buildAppendixIOCs(session) {
    const iocs = session.iocs;
    if (!iocs || !iocs.summary || iocs.summary.totalIOCs === 0) return [];

    const paras = [heading('APPENDIX A: INDICATORS OF COMPROMISE')];
    const byType = iocs.summary.byType || {};
    const bySeverity = iocs.summary.bySeverity || {};

    paras.push(bodyText(`${iocs.summary.totalIOCs} IOC(s) extracted across ${Object.keys(byType).length} indicator types.`));
    paras.push(emptyLine());

    // Compact side-by-side summary
    const typeRows = Object.entries(byType).filter(([, v]) => v > 0).map(([t, c]) => [t, String(c)]);
    if (typeRows.length > 0) paras.push(makeTable(['Indicator Type', 'Count'], typeRows));
    paras.push(emptyLine());

    const sevRows = Object.entries(bySeverity).filter(([, v]) => v > 0).map(([s, c]) => [s, String(c)]);
    if (sevRows.length > 0) paras.push(makeTable(['Severity', 'Count'], sevRows, { severityIndex: 0 }));

    if (iocs.summary.topThreats && iocs.summary.topThreats.length > 0) {
        paras.push(emptyLine());
        paras.push(subHeading('Priority Threat Indicators'));
        const [tbl, omit] = limitedTable(
            ['Type', 'Indicator', 'Severity'],
            iocs.summary.topThreats.map(t => [t.type, (t.value || '').substring(0, 60), t.severity]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
    }

    paras.push(pageBreak());
    return paras;
}

// APPENDIX B: MITRE ATT&CK MAPPING
function buildAppendixMITRE(session) {
    const mitre = session.mitre;
    if (!mitre || !mitre.killChain || mitre.killChain.length === 0) return [];

    const paras = [heading('APPENDIX B: MITRE ATT&CK MAPPING')];

    paras.push(bodyText(
        `${mitre.totalTechniques} technique(s) mapped across ${mitre.coveredTactics}/${mitre.totalTactics} tactic categories.`
    ));
    if (mitre.riskAssessment) {
        paras.push(new Paragraph({
            spacing: { after: 80 },
            children: [
                new TextRun({ text: 'Kill Chain Risk: ', size: 20, bold: true, color: COLORS.primary, font: 'Calibri' }),
                new TextRun({ text: mitre.riskAssessment, size: 20, bold: true, color: mitre.hasFullKillChain ? COLORS.danger : COLORS.warning, font: 'Calibri' }),
            ],
        }));
    }
    paras.push(emptyLine());

    // Compact table: all techniques in one table
    const allTechRows = [];
    mitre.killChain.forEach(tactic => {
        tactic.techniques.forEach(t => {
            allTechRows.push([tactic.tactic, tactic.tacticId, t.id, t.name, String(t.evidenceCount || 1)]);
        });
    });

    const [tbl, omit] = limitedTable(
        ['Tactic', 'Tactic ID', 'Technique ID', 'Technique', 'Evidence'],
        allTechRows, 20
    );
    if (tbl) paras.push(tbl);
    if (omit) paras.push(omit);

    paras.push(pageBreak());
    return paras;
}

// APPENDIX C: TIMELINE
function buildAppendixTimeline(session) {
    const tl = session.timeline;
    if (!tl || !tl.events || tl.events.length === 0) return [];

    const paras = [heading('APPENDIX C: INTELLIGENCE TIMELINE')];

    paras.push(bodyText(`${tl.totalEvents} temporal event(s) mapped.`));

    if (tl.analysis) {
        const a = tl.analysis;
        const summaryRows = [];
        if (a.scope) summaryRows.push(['Historical Scope', a.scope]);
        if (a.criticalEvents) summaryRows.push(['Critical Events', String(a.criticalEvents)]);
        if (a.recentActivity) summaryRows.push(['Recent (12 months)', String(a.recentActivity)]);
        if (a.trend) summaryRows.push(['Trend', a.trend]);
        if (summaryRows.length > 0) paras.push(makeTable(['Metric', 'Value'], summaryRows));
        paras.push(emptyLine());

        if (a.activityByYear && Object.keys(a.activityByYear).length > 0) {
            paras.push(makeTable(
                ['Year', 'Events'],
                Object.entries(a.activityByYear).sort((a, b) => b[0] - a[0]).map(([y, c]) => [y, String(c)])
            ));
            paras.push(emptyLine());
        }
    }

    const keyEvents = tl.events
        .filter(e => e.severity === 'CRITICAL' || e.severity === 'HIGH')
        .slice(0, 20);

    if (keyEvents.length > 0) {
        paras.push(subHeading('Key Events'));
        const [tbl, omit] = limitedTable(
            ['Date', 'Category', 'Severity', 'Description'],
            keyEvents.map(e => [
                e.dateStr || 'Unknown', formatType(e.type), e.severity, (e.title || '').substring(0, 50),
            ]),
            20, { severityIndex: 2 }
        );
        if (tbl) paras.push(tbl);
        if (omit) paras.push(omit);
    }

    paras.push(pageBreak());
    return paras;
}

// CLOSING PAGE
function buildClosingPage(session) {
    return [
        emptyLine(), emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 100 },
            border: { bottom: { style: BorderStyle.THICK, size: 4, color: COLORS.accent } },
            children: [],
        }),
        emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 60 },
            children: [new TextRun({ text: 'END OF REPORT', size: 28, bold: true, color: COLORS.primary, font: 'Calibri' })],
        }),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 40 },
            children: [new TextRun({
                text: `Target: ${session.query}  |  ${new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })}`,
                size: 18, color: COLORS.muted, font: 'Calibri',
            })],
        }),
        emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            spacing: { after: 40 },
            children: [new TextRun({
                text: 'This report is classified CONFIDENTIAL. Unauthorized disclosure is strictly prohibited. ' +
                      'All findings were obtained through lawful open-source intelligence methods. ' +
                      'Findings should be validated prior to any enforcement or remediation action.',
                size: 16, color: COLORS.muted, font: 'Calibri', italics: true,
            })],
        }),
        emptyLine(),
        new Paragraph({
            alignment: AlignmentType.CENTER,
            shading: { type: ShadingType.SOLID, color: COLORS.confidential },
            children: [new TextRun({ text: '   CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY   ', size: 18, bold: true, color: COLORS.white, font: 'Calibri' })],
        }),
    ];
}

module.exports = { generateReport, REPORT_SECTION_REGISTRY };
