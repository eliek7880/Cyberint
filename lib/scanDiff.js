function getResultKey(r) {
    if (!r || !r.data) return null;
    const d = r.data;
    return `${r.source}::${r.type}::${d.email || d.domain || d.subdomain || d.ip || d.url || d.breachName || d.name || d.platform || d.id || ''}`;
}

function diffSessions(currentSession, previousSession) {
    if (!currentSession || !previousSession) return { added: [], removed: [], modified: [], summary: {}, scoreChange: 0 };

    const currentResults = currentSession.results || [];
    const previousResults = previousSession.results || [];

    const currentMap = new Map();
    const previousMap = new Map();

    currentResults.forEach(r => {
        const key = getResultKey(r);
        if (key) currentMap.set(key, r);
    });
    previousResults.forEach(r => {
        const key = getResultKey(r);
        if (key) previousMap.set(key, r);
    });

    const added = [];
    const removed = [];
    const modified = [];

    // Find new and modified
    for (const [key, r] of currentMap) {
        if (!previousMap.has(key)) {
            added.push(r);
        } else {
            const prev = previousMap.get(key);
            if (Math.abs((r.confidence || 0) - (prev.confidence || 0)) > 0.05) {
                modified.push({ current: r, previous: prev, change: 'confidence_changed' });
            }
        }
    }

    // Find removed
    for (const [key, r] of previousMap) {
        if (!currentMap.has(key)) {
            removed.push(r);
        }
    }

    // Compute summary
    const newBreaches = added.filter(r => r.type === 'confirmed_breach' || r.type === 'hibp_breaches' || r.type === 'credential_leak').length;
    const newSubdomains = added.filter(r => r.type === 'subdomain_found' || r.type === 'cert_transparency' || r.type === 'subdomain_bruteforce').length;
    const newEmails = added.filter(r => r.type === 'discovered_email' || r.type === 'email_found').length;
    const newVulnerabilities = added.filter(r => r.type === 'cve_findings' || r.type === 'nikto_finding' || r.type === 'nuclei_finding').length;
    const newSocial = added.filter(r => r.type === 'username_match' || r.type === 'social_profile').length;

    const currentScore = currentSession.threatScore?.score || 0;
    const previousScore = previousSession.threatScore?.score || 0;
    const scoreChange = currentScore - previousScore;

    return {
        added,
        removed,
        modified,
        summary: {
            newBreaches,
            newSubdomains,
            newEmails,
            newVulnerabilities,
            newSocial,
            totalAdded: added.length,
            totalRemoved: removed.length,
            totalModified: modified.length,
        },
        scoreChange,
        currentScore,
        previousScore,
    };
}

function generateDiffReport(diff) {
    if (!diff) return 'No diff data available.';
    const lines = [];

    if (diff.scoreChange !== 0) {
        const dir = diff.scoreChange > 0 ? 'increased' : 'decreased';
        lines.push(`Threat score ${dir} from ${diff.previousScore} to ${diff.currentScore} (${diff.scoreChange > 0 ? '+' : ''}${diff.scoreChange})`);
    }

    if (diff.summary.newBreaches > 0) lines.push(`${diff.summary.newBreaches} new breach(es) detected`);
    if (diff.summary.newSubdomains > 0) lines.push(`${diff.summary.newSubdomains} new subdomain(s) discovered`);
    if (diff.summary.newEmails > 0) lines.push(`${diff.summary.newEmails} new email(s) found`);
    if (diff.summary.newVulnerabilities > 0) lines.push(`${diff.summary.newVulnerabilities} new vulnerability(ies) found`);
    if (diff.summary.newSocial > 0) lines.push(`${diff.summary.newSocial} new social profile(s)`);

    if (diff.removed.length > 0) lines.push(`${diff.removed.length} result(s) no longer present`);
    if (diff.modified.length > 0) lines.push(`${diff.modified.length} result(s) with changed confidence`);

    if (lines.length === 0) lines.push('No significant changes detected between scans.');

    return lines.join('\n');
}

module.exports = { diffSessions, generateDiffReport };
