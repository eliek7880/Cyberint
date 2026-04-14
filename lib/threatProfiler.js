function buildThreatProfile(session) {
    const results = session.results || [];
    const summary = session.summary || {};
    const threatScore = session.threatScore || {};

    const profile = {
        target: session.query,
        targetType: session.type,
        scanTimestamp: new Date().toISOString(),
        executiveSummary: '',

        attackSurface: {
            exposedServices: [],
            adminInterfaces: [],
            technologies: [],
            securityPosture: { grade: 'UNKNOWN', issues: [] },
            subdomains: [],
            openPorts: [],
        },

        identityIntel: {
            emails: [],
            phones: [],
            socialProfiles: [],
            usernames: [],
            linkedAccounts: [],
            gravatarInfo: null,
        },

        breachIntel: {
            confirmedBreaches: [],
            pasteExposures: [],
            infostealerCompromise: false,
            credentialLeaks: [],
            totalBreaches: 0,
        },

        darkWebIntel: {
            mentions: [],
            ransomwareActivity: [],
            stealerLogs: [],
            iabActivity: [],
            forumMentions: [],
            telegramChannels: [],
        },

        infraIntel: {
            ipAddresses: [],
            asnInfo: null,
            dnsHistory: [],
            typosquatDomains: [],
            certificates: [],
        },

        vulnIntel: {
            cves: [],
            kevAlerts: [],
            codeExposures: [],
            configExposures: [],
        },

        riskMatrix: {
            overall: 'LOW',
            categories: {},
        },

        correlations: [],

        recommendations: [],

        stats: {
            totalFindings: results.length,
            enginesCovered: [...new Set(results.map(r => r.source))].length,
            criticalFindings: 0,
            highFindings: 0,
        },
    };

    for (const r of results) {
        if (r.type === 'error' || r.type.includes('error')) continue;

        const sev = r.data.severity || 'LOW';
        if (sev === 'CRITICAL') profile.stats.criticalFindings++;
        if (sev === 'HIGH') profile.stats.highFindings++;

        // Identity
        if (r.data.email && !profile.identityIntel.emails.includes(r.data.email)) {
            profile.identityIntel.emails.push(r.data.email);
        }
        if (r.data.emails) r.data.emails.forEach(e => {
            if (!profile.identityIntel.emails.includes(e)) profile.identityIntel.emails.push(e);
        });
        if (r.data.phones) r.data.phones.forEach(p => {
            if (!profile.identityIntel.phones.includes(p)) profile.identityIntel.phones.push(p);
        });
        if (r.type === 'social_profile' || r.type === 'username_match') {
            profile.identityIntel.socialProfiles.push({
                platform: r.data.platform,
                url: r.data.url || r.data.link,
                username: r.data.username,
                source: r.source,
            });
            if (r.data.username && !profile.identityIntel.usernames.includes(r.data.username)) {
                profile.identityIntel.usernames.push(r.data.username);
            }
        }
        if (r.type === 'gravatar_profile_data') {
            profile.identityIntel.gravatarInfo = {
                displayName: r.data.displayName,
                location: r.data.location,
                aboutMe: r.data.aboutMe,
                accounts: r.data.accounts,
            };
            if (r.data.accounts) {
                r.data.accounts.forEach(a => {
                    profile.identityIntel.linkedAccounts.push({ platform: a.domain, display: a.display, url: a.url });
                });
            }
        }

        // Breaches
        if (r.type === 'confirmed_breach') {
            profile.breachIntel.confirmedBreaches.push({
                name: r.data.breachName,
                date: r.data.breachDate,
                dataClasses: r.data.dataClasses,
                source: r.source,
            });
            profile.breachIntel.totalBreaches++;
        }
        if (r.type.includes('paste')) {
            profile.breachIntel.pasteExposures.push({
                site: r.data.pasteSite || r.data.pasteSource,
                title: r.data.title,
                url: r.data.url,
            });
        }
        if (r.type.includes('stealer') || r.type === 'infostealer_log') {
            profile.breachIntel.infostealerCompromise = true;
        }

        // Dark Web
        if (r.source === 'DarkWeb' || r.source === 'Telegram') {
            if (r.type.includes('ransomware')) {
                profile.darkWebIntel.ransomwareActivity.push({
                    group: r.data.group || r.data.category,
                    title: r.data.title,
                    url: r.data.url,
                    severity: sev,
                });
            } else if (r.type.includes('stealer')) {
                profile.darkWebIntel.stealerLogs.push({ title: r.data.title, url: r.data.url });
            } else if (['iab_access', 'rdp_selling', 'webshell_selling', 'access_broker'].includes(r.type)) {
                profile.darkWebIntel.iabActivity.push({ title: r.data.title, url: r.data.url });
            } else if (r.type.includes('forum')) {
                profile.darkWebIntel.forumMentions.push({ title: r.data.title, url: r.data.url });
            } else if (r.source === 'Telegram') {
                profile.darkWebIntel.telegramChannels.push({ title: r.data.title, url: r.data.url });
            } else {
                profile.darkWebIntel.mentions.push({ type: r.type, title: r.data.title, url: r.data.url, severity: sev });
            }
        }

        // Infrastructure
        if (r.type === 'asn_info' || r.type === 'asn_summary') {
            profile.infraIntel.asnInfo = {
                asn: r.data.asn,
                name: r.data.asnName || r.data.org,
                isp: r.data.isp,
                country: r.data.country,
                totalPrefixes: r.data.totalPrefixes,
            };
        }
        if (r.data.ip && !profile.infraIntel.ipAddresses.includes(r.data.ip)) {
            profile.infraIntel.ipAddresses.push(r.data.ip);
        }
        if (r.type === 'dns_history' || r.type === 'ip_history') {
            profile.infraIntel.dnsHistory.push({ type: r.type, records: r.data.totalRecords || r.data.totalChanges });
        }
        if (r.source === 'DomainSimilarity' && r.type !== 'similarity_summary') {
            profile.infraIntel.typosquatDomains.push({
                domain: r.data.similarDomain,
                risk: r.data.risk,
                severity: sev,
                ip: r.data.ip,
                hasContent: r.data.hasContent,
            });
        }

        // Attack Surface
        if (r.type === 'page_data') {
            if (r.data.technologies) {
                r.data.technologies.forEach(t => {
                    if (!profile.attackSurface.technologies.includes(t)) profile.attackSurface.technologies.push(t);
                });
            }
            if (r.data.security) {
                profile.attackSurface.securityPosture = {
                    grade: r.data.security.grade,
                    issues: r.data.security.issues,
                    missingCritical: r.data.security.missingCritical,
                };
            }
        }
        if (['admin_panels', 'admin_panel', 'wordpress_admin', 'hosting_panels', 'db_admin', 'dashboard_exposure'].includes(r.data.category)) {
            profile.attackSurface.adminInterfaces.push({ url: r.data.url, category: r.data.category });
        }

        // Vulnerabilities
        if (r.type === 'cve_findings' && r.data.cves) {
            r.data.cves.forEach(cve => profile.vulnIntel.cves.push(cve));
        }
        if (r.type === 'kev_alert' && r.data.vulnerabilities) {
            r.data.vulnerabilities.forEach(v => profile.vulnIntel.kevAlerts.push(v));
        }
        if (r.type === 'code_exposure' || r.type === 'github_secret') {
            profile.vulnIntel.codeExposures.push({ title: r.data.title, url: r.data.url, secretType: r.data.secretType });
        }

        // Correlations
        if (r.type === 'correlation_insight') {
            profile.correlations.push(r.data.insight);
        }
    }

    // Subdomains from summary
    if (summary.subdomains) {
        profile.attackSurface.subdomains = [...new Set(summary.subdomains)].slice(0, 100);
    }

    if (threatScore.breakdown) {
        profile.riskMatrix.categories = {};
        for (const [cat, data] of Object.entries(threatScore.breakdown)) {
            profile.riskMatrix.categories[cat] = {
                score: data.percentage,
                level: data.percentage >= 70 ? 'CRITICAL' : data.percentage >= 40 ? 'HIGH' : data.percentage >= 15 ? 'MEDIUM' : 'LOW',
            };
        }
    }
    profile.riskMatrix.overall = threatScore.riskLevel || 'LOW';
    profile.recommendations = threatScore.recommendations || [];

    profile.executiveSummary = buildExecutiveSummary(profile);

    return profile;
}

function buildExecutiveSummary(p) {
    const lines = [];
    const risk = p.riskMatrix.overall;

    lines.push(`INTELLIGENCE ASSESSMENT — ${p.target} (${p.targetType})`);
    lines.push(`Risk Level: ${risk} | Total Findings: ${p.stats.totalFindings} | Critical: ${p.stats.criticalFindings} | High: ${p.stats.highFindings}`);
    lines.push('');

    if (p.breachIntel.confirmedBreaches.length > 0) {
        lines.push(`📊 DATA EXPOSURE: ${p.breachIntel.confirmedBreaches.length} confirmed breach(es). ${p.breachIntel.pasteExposures.length} paste site exposure(s).`);
    }
    if (p.breachIntel.infostealerCompromise) {
        lines.push(`🦠 INFOSTEALER: Target device compromised by credential-stealing malware.`);
    }
    if (p.darkWebIntel.ransomwareActivity.length > 0) {
        lines.push(`🔒 RANSOMWARE: ${p.darkWebIntel.ransomwareActivity.length} ransomware group mention(s).`);
    }
    if (p.darkWebIntel.iabActivity.length > 0) {
        lines.push(`🏴‍☠️ ACCESS BROKER: ${p.darkWebIntel.iabActivity.length} initial access broker mention(s).`);
    }
    if (p.infraIntel.typosquatDomains.filter(d => d.risk === 'phishing_suspected').length > 0) {
        lines.push(`🎭 PHISHING: Active phishing domains mimicking this target.`);
    }
    if (p.vulnIntel.cves.length > 0) {
        const critical = p.vulnIntel.cves.filter(c => c.severity === 'CRITICAL').length;
        lines.push(`🛡️ VULNERABILITIES: ${p.vulnIntel.cves.length} CVE(s) detected (${critical} CRITICAL).`);
    }
    if (p.identityIntel.socialProfiles.length > 0) {
        lines.push(`👤 SOCIAL: ${p.identityIntel.socialProfiles.length} profile(s) across ${[...new Set(p.identityIntel.socialProfiles.map(s => s.platform))].length} platform(s).`);
    }
    if (p.attackSurface.adminInterfaces.length > 0) {
        lines.push(`🎯 ATTACK SURFACE: ${p.attackSurface.adminInterfaces.length} exposed admin interface(s). ${p.attackSurface.technologies.length} technologies detected.`);
    }

    return lines.join('\n');
}

module.exports = { buildThreatProfile };
