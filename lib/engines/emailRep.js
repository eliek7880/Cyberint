const axios = require('axios');

async function emailRepSearch(query, queryType) {
    if (queryType !== 'email') return [];
    const results = [];
    const email = query.trim().toLowerCase();

    try {
        const res = await axios.get(`https://emailrep.io/${encodeURIComponent(email)}`, {
            timeout: 10000,
            headers: {
                'User-Agent': 'OSINT-Scanner/1.0',
                Accept: 'application/json',
            },
        });

        const d = res.data;
        if (!d || !d.email) return results;

        // Main reputation result
        results.push({
            source: 'EmailRep',
            type: 'email_reputation',
            confidence: 0.9,
            data: {
                email: d.email,
                reputation: d.reputation || 'none', // high, medium, low, none
                suspicious: d.suspicious || false,
                references: d.references || 0,
                breachCount: d.details?.credentials_leaked_count || 0,
                severity: d.suspicious ? 'HIGH' : d.reputation === 'low' ? 'MEDIUM' : 'INFO',
                // Details
                blacklisted: d.details?.blacklisted || false,
                maliciousActivity: d.details?.malicious_activity || false,
                maliciousActivityRecent: d.details?.malicious_activity_recent || false,
                credentialsLeaked: d.details?.credentials_leaked || false,
                credentialsLeakedRecent: d.details?.credentials_leaked_recent || false,
                dataBreach: d.details?.data_breach || false,
                firstSeen: d.details?.first_seen || null,
                lastSeen: d.details?.last_seen || null,
                domainExists: d.details?.domain_exists || false,
                domainReputation: d.details?.domain_reputation || 'n/a',
                newDomain: d.details?.new_domain || false,
                daysSinceDomainCreation: d.details?.days_since_domain_creation || 0,
                freeProvider: d.details?.free_provider || false,
                disposable: d.details?.disposable || false,
                deliverable: d.details?.deliverable || false,
                acceptAll: d.details?.accept_all || false,
                validMx: d.details?.valid_mx || false,
                spoofable: d.details?.spoofable || false,
                spfStrict: d.details?.spf_strict || false,
                dmarcEnforced: d.details?.dmarc_enforced || false,
                // Social profiles
                profiles: d.details?.profiles || [],
                // Summary
                summary: buildSummary(d),
            },
        });

        // If suspicious or blacklisted, add a specific alert
        if (d.suspicious || d.details?.blacklisted || d.details?.malicious_activity) {
            results.push({
                source: 'EmailRep',
                type: 'email_reputation_alert',
                confidence: 0.85,
                data: {
                    email: d.email,
                    severity: 'HIGH',
                    alerts: [
                        d.suspicious && 'Email flagged as SUSPICIOUS',
                        d.details?.blacklisted && 'Email is BLACKLISTED',
                        d.details?.malicious_activity && 'Associated with MALICIOUS ACTIVITY',
                        d.details?.malicious_activity_recent && 'RECENT malicious activity detected',
                    ].filter(Boolean),
                },
            });
        }

        // If credentials leaked, add breach intel
        if (d.details?.credentials_leaked) {
            results.push({
                source: 'EmailRep',
                type: 'email_breach_summary',
                confidence: 0.85,
                data: {
                    email: d.email,
                    breachCount: d.details.credentials_leaked_count || 0,
                    recentLeak: d.details.credentials_leaked_recent || false,
                    dataBreach: d.details.data_breach || false,
                    severity: d.details.credentials_leaked_recent ? 'HIGH' : 'MEDIUM',
                },
            });
        }

        // Social profile detection
        if (d.details?.profiles && d.details.profiles.length > 0) {
            results.push({
                source: 'EmailRep',
                type: 'email_social_profiles',
                confidence: 0.8,
                data: {
                    email: d.email,
                    profiles: d.details.profiles,
                    profileCount: d.details.profiles.length,
                    severity: 'INFO',
                },
            });
        }

    } catch (e) {
        if (e.response?.status === 429) {
            results.push({
                source: 'EmailRep',
                type: 'emailrep_error',
                confidence: 0,
                data: { error: 'Rate limited — daily limit reached (100/day without API key)', severity: 'INFO' },
            });
        }
        // Other errors silently fail
    }

    return results;
}

function buildSummary(d) {
    const flags = [];
    if (d.suspicious) flags.push('SUSPICIOUS');
    if (d.details?.blacklisted) flags.push('BLACKLISTED');
    if (d.details?.malicious_activity) flags.push('MALICIOUS');
    if (d.details?.disposable) flags.push('DISPOSABLE');
    if (d.details?.free_provider) flags.push('FREE PROVIDER');
    if (d.details?.credentials_leaked) flags.push(`${d.details.credentials_leaked_count || 0} LEAKS`);
    if (d.details?.spoofable) flags.push('SPOOFABLE');
    if (!d.details?.dmarc_enforced) flags.push('NO DMARC');
    return flags.length ? flags.join(' | ') : 'Clean';
}

module.exports = { emailRepSearch };
