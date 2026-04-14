function generateCSV(session) {
    const rows = [];

    rows.push([
        'Source', 'Type', 'Confidence', 'Severity', 'Title/Description',
        'Platform', 'Username', 'Email', 'URL/Link', 'Domain', 'IP',
        'CVE ID', 'CVSS Score', 'Breach Name', 'Data Classes'
    ].join(','));

    for (const r of session.results) {
        const d = r.data || {};
        const row = [
            esc(r.source),
            esc(r.type),
            r.confidence || '',
            esc(d.severity || ''),
            esc(d.title || d.description || d.snippet || d.insight || d.note || d.message || ''),
            esc(d.platform || ''),
            esc(d.username || d.personName || d.displayName || ''),
            esc(d.email || ''),
            esc(d.link || d.url || ''),
            esc(d.domain || d.breachDomain || ''),
            esc(d.ip || ''),
            esc(d.cveId || d.id || ''),
            d.cvss || d.cvssScore || d.baseScore || '',
            esc(d.breachName || d.breachTitle || ''),
            esc((d.dataClasses || []).join('; ')),
        ];
        rows.push(row.join(','));
    }

    return rows.join('\n');
}

function esc(val) {
    if (!val) return '';
    const s = String(val).replace(/"/g, '""');
    return s.includes(',') || s.includes('"') || s.includes('\n') ? `"${s}"` : s;
}

module.exports = { generateCSV };
