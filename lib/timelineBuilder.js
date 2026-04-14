function buildTimeline(results, query) {
    const events = [];

    for (const r of results) {
        if (r.type === 'error' || r.type.includes('error') || r.type.includes('summary')) continue;

        const dates = extractDates(r);
        dates.forEach(d => {
            events.push({
                date: d.date,
                dateStr: d.dateStr,
                type: categorizeEvent(r),
                title: buildEventTitle(r),
                source: r.source,
                severity: r.data.severity || 'LOW',
                details: buildEventDetails(r),
                link: r.data.link || r.data.url || null,
            });
        });
    }

    // Sort chronologically
    events.sort((a, b) => {
        if (!a.date) return 1;
        if (!b.date) return -1;
        return a.date - b.date;
    });

    // Deduplicate
    const seen = new Set();
    const unique = events.filter(e => {
        const key = `${e.dateStr}:${e.type}:${e.title.substring(0, 40)}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });

    // Group by year-month
    const grouped = {};
    unique.forEach(e => {
        const key = e.dateStr ? e.dateStr.substring(0, 7) : 'unknown';
        if (!grouped[key]) grouped[key] = [];
        grouped[key].push(e);
    });

    // Temporal analysis
    const analysis = analyzeTimeline(unique);

    return {
        events: unique.slice(0, 200),
        totalEvents: unique.length,
        grouped,
        analysis,
    };
}

function extractDates(r) {
    const dates = [];
    const data = r.data;

    // Direct date fields
    const dateFields = [
        'breachDate', 'date', 'dateAdded', 'date_added', 'discovered',
        'firstSeen', 'first_seen', 'first_seen_utc', 'lastSeen', 'last_seen',
        'validFrom', 'validTo', 'created', 'modified', 'timestamp',
        'oldestRecord', 'newestRecord', 'oldestSnapshot', 'newestSnapshot',
    ];

    for (const field of dateFields) {
        if (data[field]) {
            const parsed = parseDate(data[field]);
            if (parsed) dates.push({ date: parsed, dateStr: formatDate(parsed) });
        }
    }

    // Nested dates
    if (data.records && Array.isArray(data.records)) {
        data.records.forEach(rec => {
            for (const field of ['firstSeen', 'first_seen', 'lastSeen', 'last_seen', 'date']) {
                if (rec[field]) {
                    const parsed = parseDate(rec[field]);
                    if (parsed) dates.push({ date: parsed, dateStr: formatDate(parsed) });
                }
            }
        });
    }

    if (data.cves && Array.isArray(data.cves)) {
        data.cves.forEach(cve => {
            if (cve.published) {
                const parsed = parseDate(cve.published);
                if (parsed) dates.push({ date: parsed, dateStr: formatDate(parsed) });
            }
        });
    }

    // If no dates found, return empty (undated events are still tracked)
    if (dates.length === 0) {
        dates.push({ date: null, dateStr: null });
    }

    return dates.slice(0, 3); // Max 3 dates per result
}

function parseDate(val) {
    if (!val) return null;
    if (val instanceof Date) return val;
    const d = new Date(val);
    if (!isNaN(d.getTime()) && d.getFullYear() > 1990 && d.getFullYear() < 2100) return d;

    // Try YYYY-MM-DD format
    const match = String(val).match(/(\d{4})-(\d{2})-(\d{2})/);
    if (match) return new Date(parseInt(match[1]), parseInt(match[2]) - 1, parseInt(match[3]));

    return null;
}

function formatDate(d) {
    if (!d) return null;
    return d.toISOString().split('T')[0];
}

function categorizeEvent(r) {
    if (r.type.includes('breach') || r.type.includes('leak')) return 'breach';
    if (r.type.includes('ransomware')) return 'ransomware';
    if (r.type.includes('stealer')) return 'malware';
    if (r.type.includes('paste')) return 'paste_exposure';
    if (r.source === 'DarkWeb') return 'dark_web';
    if (r.source === 'Wayback') return 'historical';
    if (r.type.includes('cve') || r.type.includes('vuln')) return 'vulnerability';
    if (r.type.includes('dns') || r.type.includes('whois')) return 'infrastructure_change';
    if (r.type.includes('ssl') || r.type.includes('cert')) return 'certificate';
    if (r.type.includes('social') || r.type.includes('profile')) return 'social_media';
    return 'other';
}

function buildEventTitle(r) {
    if (r.type === 'confirmed_breach') return `Data breach: ${r.data.breachName || 'Unknown'}`;
    if (r.type === 'ransomware_victim_confirmed') return `🔒 Ransomware: ${r.data.group}`;
    if (r.type.includes('paste')) return `Paste exposure: ${r.data.pasteSite || r.data.pasteSource || 'paste'}`;
    if (r.type.includes('stealer')) return `Infostealer detection`;
    if (r.type === 'dns_history') return `DNS change: ${r.data.uniqueIPs} IPs`;
    if (r.type === 'ssl_certificate') return `SSL certificate: ${r.data.issuer}`;
    if (r.type === 'cve_findings') return `CVEs detected: ${r.data.cves?.length || 0}`;
    if (r.type === 'wayback_finding') return `Archived: ${r.data.category || 'page'}`;
    if (r.type === 'sensitive_archive') return `🚨 Sensitive file archived: ${r.data.url?.split('/').pop()}`;
    if (r.data.title) return r.data.title.substring(0, 100);
    return `${r.source}: ${r.type}`;
}

function buildEventDetails(r) {
    const details = {};
    if (r.data.domain) details.domain = r.data.domain;
    if (r.data.ip) details.ip = r.data.ip;
    if (r.data.email) details.email = r.data.email;
    if (r.data.severity) details.severity = r.data.severity;
    if (r.data.warning) details.warning = r.data.warning;
    return details;
}

function analyzeTimeline(events) {
    const dated = events.filter(e => e.date);
    if (dated.length === 0) return { scope: 'No dated events found' };

    const earliest = dated[0].dateStr;
    const latest = dated[dated.length - 1].dateStr;
    const breaches = dated.filter(e => e.type === 'breach');
    const critical = dated.filter(e => e.severity === 'CRITICAL');

    // Calculate activity density (events per year)
    const years = {};
    dated.forEach(e => {
        const y = e.dateStr?.substring(0, 4);
        if (y) years[y] = (years[y] || 0) + 1;
    });

    // Recent activity (last 12 months)
    const oneYearAgo = new Date();
    oneYearAgo.setFullYear(oneYearAgo.getFullYear() - 1);
    const recentEvents = dated.filter(e => e.date >= oneYearAgo);

    return {
        scope: `${earliest} to ${latest}`,
        totalDatedEvents: dated.length,
        earliestEvent: earliest,
        latestEvent: latest,
        breachTimeline: breaches.map(b => ({ date: b.dateStr, title: b.title })),
        criticalEvents: critical.length,
        recentActivity: recentEvents.length,
        activityByYear: years,
        trend: recentEvents.length > dated.length / 2 ? 'INCREASING' : 'STABLE',
    };
}

module.exports = { buildTimeline };
