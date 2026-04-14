function deduplicateResults(results) {
    if (!results || results.length === 0) return results;

    const seenUrls = new Set();
    const deduped = [];

    results.forEach(r => {
        const url = (r.data.url || r.data.link || '').toLowerCase().replace(/\/+$/, '').replace(/^https?:\/\/(www\.)?/, '');
        const key = `${r.source}:${r.type}:${url}`;

        if (url && seenUrls.has(key)) return;
        if (url) seenUrls.add(key);
        deduped.push(r);
    });

    const breachMap = new Map();
    const nonBreaches = [];

    deduped.forEach(r => {
        const breachName = (r.data.breachName || '').toLowerCase().trim();
        if (breachName && (r.type === 'confirmed_breach' || r.type === 'leak_detail')) {
            if (!breachMap.has(breachName)) {
                breachMap.set(breachName, r);
            } else {
                const existing = breachMap.get(breachName);
                if (r.confidence > existing.confidence) {
                    r.data = { ...existing.data, ...r.data };
                    r.data.confirmedBy = (existing.data.confirmedBy || 1) + 1;
                    breachMap.set(breachName, r);
                } else {
                    existing.data.confirmedBy = (existing.data.confirmedBy || 1) + 1;
                    existing.confidence = Math.min(0.99, existing.confidence + 0.05);
                }
            }
        } else {
            nonBreaches.push(r);
        }
    });

    const consolidated = [...breachMap.values(), ...nonBreaches];

    const emailsInBreaches = new Set();
    const emailsOnSocial = new Set();
    const emailsInStealerLogs = new Set();
    const domainsInCerts = new Set();
    const domainsInDNS = new Set();
    const ipsFound = new Set();
    const cvesFound = new Set();

    consolidated.forEach(r => {
        const email = (r.data.email || '').toLowerCase();
        if (email && (r.type.includes('breach') || r.type.includes('leak'))) emailsInBreaches.add(email);
        if (email && (r.type.includes('social') || r.type.includes('profile'))) emailsOnSocial.add(email);
        if (email && r.type.includes('stealer')) emailsInStealerLogs.add(email);
        if (r.source === 'CertTransparency' && r.data.subdomainList) r.data.subdomainList.forEach(s => domainsInCerts.add(s));
        if (r.source === 'DNS' && r.data.domain) domainsInDNS.add(r.data.domain.toLowerCase());
        if (r.data.ip) ipsFound.add(r.data.ip);
        if (r.type === 'cve_findings' && r.data.cves) r.data.cves.forEach(c => cvesFound.add(c.id));
    });

    // Boost confidence for cross-confirmed findings
    consolidated.forEach(r => {
        const email = (r.data.email || '').toLowerCase();
        if (email && emailsInBreaches.has(email) && emailsOnSocial.has(email)) {
            r.confidence = Math.min(0.99, r.confidence + 0.05);
        }
        if (email && emailsInStealerLogs.has(email)) {
            r.confidence = Math.min(0.99, r.confidence + 0.1);
        }
    });

    // Sort by confidence
    consolidated.sort((a, b) => b.confidence - a.confidence);
    return consolidated;
}

/**
 * Generate deep correlation insights — 12+ patterns
 */
function generateCorrelations(results, query) {
    const correlations = [];

    // Count by type
    const confirmedBreaches = results.filter(r => r.type === 'confirmed_breach').length;
    const socialProfiles = results.filter(r => r.type === 'social_profile' || r.type === 'username_match').length;
    const pasteExposures = results.filter(r => r.type.includes('paste')).length;
    const infostealerHits = results.filter(r => r.type === 'infostealer_log' || r.type.includes('stealer')).length;
    const darkWebMentions = results.filter(r => r.source === 'DarkWeb').length;
    const ransomwareHits = results.filter(r => r.type.includes('ransomware')).length;
    const typosquats = results.filter(r => r.source === 'DomainSimilarity' && (r.type === 'active_typosquat' || r.type === 'phishing_suspected')).length;
    const cveCount = results.filter(r => r.type === 'cve_findings' || r.type === 'kev_alert').length;
    const adminPanels = results.filter(r => ['admin_panels', 'admin_panel', 'wordpress_admin', 'hosting_panels', 'db_admin'].includes(r.data.category)).length;
    const exposedCreds = results.filter(r => ['credentials_exposed', 'credential_leak', 'api_keys_exposed', 'code_exposure', 'github_secret'].includes(r.data.category || r.type)).length;
    const codeExposures = results.filter(r => r.type === 'code_exposure' || r.type === 'github_secret').length;
    const securityGrades = results.filter(r => r.type === 'page_data' && r.data.security).map(r => r.data.security.grade);
    const iabMentions = results.filter(r => ['iab_access', 'rdp_selling', 'webshell_selling', 'access_broker'].includes(r.type)).length;

    // 1. Breach + Social = credential reuse risk
    if (confirmedBreaches > 0 && socialProfiles > 0) {
        addCorrelation(correlations,
            `⚠️ HIGH RISK: ${confirmedBreaches} confirmed breach(es) + ${socialProfiles} active social profile(s). Credential reuse across these platforms is highly likely.`,
            'credential_reuse_risk', 'HIGH', 0.95);
    }

    // 2. Infostealer compromise
    if (infostealerHits > 0) {
        addCorrelation(correlations,
            `🦠 CRITICAL: ${infostealerHits} infostealer indicator(s) found. The target's device was compromised by credential-stealing malware. ALL saved passwords, cookies, and session tokens should be considered stolen.`,
            'infostealer_compromise', 'CRITICAL', 0.95);
    }

    // 3. Active ransomware targeting
    if (ransomwareHits > 0) {
        addCorrelation(correlations,
            `🔒 CRITICAL: ${ransomwareHits} ransomware-related finding(s). The target appears on ransomware group leak sites or has been mentioned in ransomware contexts. Immediate incident response recommended.`,
            'ransomware_targeting', 'CRITICAL', 0.9);
    }

    // 4. Paste proliferation
    if (pasteExposures > 3) {
        addCorrelation(correlations,
            `📋 ${pasteExposures} paste site exposures detected. Data has been widely shared across dump sites, increasing risk of targeted attacks and credential stuffing campaigns.`,
            'paste_proliferation', 'HIGH', 0.8);
    }

    // 5. Typosquatting + Breach = phishing campaign risk
    if (typosquats > 0 && confirmedBreaches > 0) {
        addCorrelation(correlations,
            `🎭 CRITICAL COMBO: ${typosquats} typosquat domain(s) active + ${confirmedBreaches} breach(es). Attackers may be using lookalike domains to phish users whose credentials were already leaked. Extremely high-risk combination.`,
            'typosquat_breach_combo', 'CRITICAL', 0.95);
    } else if (typosquats > 0) {
        addCorrelation(correlations,
            `🎭 ${typosquats} active typosquat/phishing domain(s) registered. These could be used for brand impersonation or credential harvesting.`,
            'typosquatting_active', 'HIGH', 0.85);
    }

    // 6. CVE + Exposed admin panels = exploitable path
    if (cveCount > 0 && adminPanels > 0) {
        addCorrelation(correlations,
            `🎯 EXPLOITABLE PATH: ${cveCount} CVE(s) detected + ${adminPanels} exposed admin panel(s). Attackers could chain known vulnerabilities with admin access points for initial entry.`,
            'exploitable_path', 'CRITICAL', 0.9);
    }

    // 7. Code exposure + Dark web = compromised keys
    if (codeExposures > 0 && darkWebMentions > 0) {
        addCorrelation(correlations,
            `🔑 CRITICAL COMBO: Code secrets exposed on GitHub + dark web mentions. Leaked API keys/credentials may already be circulating in underground markets.`,
            'code_dark_combo', 'CRITICAL', 0.9);
    } else if (codeExposures > 0) {
        addCorrelation(correlations,
            `🔑 ${codeExposures} code exposure(s) found. API keys, tokens, or credentials are publicly visible in repositories.`,
            'code_secrets', 'HIGH', 0.85);
    }

    // 8. Weak security + Large attack surface
    const weakSecurity = securityGrades.filter(g => g === 'F' || g === 'D').length;
    if (weakSecurity > 0 && adminPanels > 0) {
        addCorrelation(correlations,
            `🏗️ Weak security headers (grade F/D) combined with ${adminPanels} exposed admin panel(s). The lack of CSP/HSTS makes these panels vulnerable to XSS and session hijacking.`,
            'weak_security_surface', 'HIGH', 0.8);
    }

    // 9. Initial access broker activity
    if (iabMentions > 0) {
        addCorrelation(correlations,
            `🏴‍☠️ CRITICAL: Initial access broker activity detected. Someone may be actively selling network access (RDP/VPN/WebShell) to this target on dark web forums.`,
            'iab_active', 'CRITICAL', 0.95);
    }

    // 10. Dark web + Credential exposure = imminent attack
    if (darkWebMentions > 5 && exposedCreds > 0) {
        addCorrelation(correlations,
            `⚡ IMMINENT THREAT: Heavy dark web presence (${darkWebMentions} mentions) combined with exposed credentials. This target is likely being actively targeted or has already been compromised.`,
            'imminent_threat', 'CRITICAL', 0.9);
    }

    // 11. Social profile enumeration depth
    if (socialProfiles > 10) {
        addCorrelation(correlations,
            `👤 Extensive social footprint: ${socialProfiles} profiles across platforms. Social engineering attacks using this information would be highly convincing.`,
            'social_engineering_risk', 'MEDIUM', 0.75);
    }

    // 12. Overall attack narrative
    const criticalCount = results.filter(r => r.data.severity === 'CRITICAL').length;
    if (criticalCount > 5) {
        addCorrelation(correlations,
            `📊 ASSESSMENT: ${criticalCount} CRITICAL findings across ${new Set(results.map(r => r.source)).size} intelligence sources. This target has a severely compromised security posture with multiple exploitable attack vectors.`,
            'overall_assessment', 'CRITICAL', 0.95);
    }

    // BRUTE-FORCE ↔ OSINT CROSS-CORRELATIONS

    const bfResults = results.filter(r => r.source === 'BruteForce');
    const bfBackups = bfResults.filter(r => r.type === 'backup_bruteforce');
    const bfDirs = bfResults.filter(r => r.type === 'directory_bruteforce');
    const bfApis = bfResults.filter(r => r.type === 'api_bruteforce');
    const bfHiddenRoutes = bfResults.filter(r => r.type === 'hidden_route_bruteforce');
    const bfSubdomains = bfResults.filter(r => r.type === 'subdomain_bruteforce');
    const bfSummary = bfResults.find(r => r.type === 'bruteforce_summary');
    const totalBfFindings = bfSummary ? bfSummary.data.totalFindings : 0;

    // 13. BF Backup Files + Breaches = Critical backup leak risk
    const backupFileCount = bfBackups.reduce((a, r) => a + (r.data.totalFound || 0), 0);
    if (backupFileCount > 0 && confirmedBreaches > 0) {
        addCorrelation(correlations,
            `💾 CRITICAL COMBO: ${backupFileCount} backup file(s) discovered via brute-force + ${confirmedBreaches} confirmed breach(es). Backup files (.sql, .bak, .zip) may contain the SAME credentials found in breach databases — providing full DB access.`,
            'bf_backup_breach', 'CRITICAL', 0.95);
    } else if (backupFileCount > 0) {
        addCorrelation(correlations,
            `💾 HIGH: ${backupFileCount} backup/sensitive file(s) discovered by brute-force. These may contain database dumps, configuration files, or credentials.`,
            'bf_backup_exposed', 'HIGH', 0.85);
    }

    // 14. BF Admin Panels + Weak Security Headers = Exploitable admin interface
    const bfAdminDirs = bfDirs.filter(r => {
        const dirs = r.data.directories || [];
        return dirs.some(d => /admin|login|dashboard|panel|manage|control/i.test(d.path));
    });
    if (bfAdminDirs.length > 0 && weakSecurity > 0) {
        addCorrelation(correlations,
            `🔓 EXPLOITABLE: Admin panel(s) discovered by brute-force + weak security headers (grade F/D). Missing CSP/HSTS makes these admin interfaces vulnerable to XSS, clickjacking, and session hijacking.`,
            'bf_admin_weak_headers', 'CRITICAL', 0.9);
    } else if (bfAdminDirs.length > 0) {
        addCorrelation(correlations,
            `🔑 Admin/management interface(s) discovered by brute-force enumeration. These should be behind VPN or IP-restricted access.`,
            'bf_admin_found', 'HIGH', 0.85);
    }

    // 15. BF API Endpoints + CVEs = Exploitable API surface
    const apiEndpointCount = bfApis.reduce((a, r) => a + (r.data.totalFound || 0), 0);
    if (apiEndpointCount > 0 && cveCount > 0) {
        addCorrelation(correlations,
            `🔌 EXPLOITABLE API: ${apiEndpointCount} API endpoint(s) discovered + ${cveCount} CVE(s) detected. Attackers can chain API access with known vulnerabilities for remote code execution or data exfiltration.`,
            'bf_api_cve', 'CRITICAL', 0.92);
    } else if (apiEndpointCount > 0) {
        addCorrelation(correlations,
            `🔌 ${apiEndpointCount} API endpoint(s) discovered by brute-force. Test for authentication bypass and parameter injection.`,
            'bf_api_surface', 'HIGH', 0.8);
    }

    // 16. BF Subdomains + Expired/Weak SSL = Subdomain takeover risk
    const sslResults = results.filter(r => r.type === 'ssl_certificate');
    const weakSSL = sslResults.filter(r => r.data.daysRemaining < 30 || r.data.grade === 'F' || r.data.grade === 'D');
    const bfSubCount = bfSubdomains.reduce((a, r) => a + (r.data.totalFound || 0), 0);
    if (bfSubCount > 0 && weakSSL.length > 0) {
        addCorrelation(correlations,
            `🌐 SUBDOMAIN RISK: ${bfSubCount} subdomain(s) discovered by brute-force + weak/expiring SSL certificates detected. Subdomains with poor SSL are prime targets for subdomain takeover and man-in-the-middle attacks.`,
            'bf_subdomain_ssl', 'HIGH', 0.85);
    }

    // 17. BF Hidden Routes + Dark Web = Targeted reconnaissance
    const hiddenRouteCount = bfHiddenRoutes.reduce((a, r) => a + (r.data.totalFound || 0), 0);
    if (hiddenRouteCount > 0 && darkWebMentions > 0) {
        addCorrelation(correlations,
            `🕵️ TARGETED: ${hiddenRouteCount} hidden route(s)/debug endpoint(s) found + ${darkWebMentions} dark web mention(s). Attackers with dark web intelligence are likely already probing these hidden paths.`,
            'bf_hidden_darkweb', 'CRITICAL', 0.9);
    }

    // 18. Comprehensive BF attack surface
    if (totalBfFindings > 10) {
        const modes = bfSummary ? bfSummary.data.modesRun : 0;
        addCorrelation(correlations,
            `🔨 LARGE ATTACK SURFACE: Brute-force discovered ${totalBfFindings} assets across ${modes} scan mode(s). This significantly expands the target's known attack surface and should be cross-referenced with vulnerability databases.`,
            'bf_attack_surface', 'HIGH', 0.85);
    }

    return correlations;
}

function addCorrelation(arr, insight, category, severity, confidence) {
    arr.push({
        source: 'Correlator',
        type: 'correlation_insight',
        confidence,
        data: { insight, riskLevel: severity, category, severity },
    });
}

module.exports = { deduplicateResults, generateCorrelations };
