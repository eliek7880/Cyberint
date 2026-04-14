function getTemporalMultiplier(result) {
    const dateFields = [
        'breachDate', 'date', 'addedDate', 'modifiedDate', 'lastSeen',
        'firstSeen', 'dateAdded', 'publishedDate', 'discoveryDate',
        'created', 'createdAt', 'timestamp', 'lastModified',
    ];

    let dateStr = null;
    for (const f of dateFields) {
        if (result.data?.[f]) { dateStr = result.data[f]; break; }
    }
    if (!dateStr) return 1.0; // No date → neutral weight

    try {
        const d = new Date(dateStr);
        if (isNaN(d.getTime())) return 1.0;
        const ageMonths = (Date.now() - d.getTime()) / (1000 * 60 * 60 * 24 * 30);

        if (ageMonths <= 3) return 2.0;   // Last 3 months → 2x
        if (ageMonths <= 6) return 1.7;   // Last 6 months → 1.7x
        if (ageMonths <= 12) return 1.4;  // Last year → 1.4x
        if (ageMonths <= 24) return 1.1;  // Last 2 years → 1.1x
        if (ageMonths <= 48) return 0.8;  // 2-4 years → 0.8x
        return 0.5;                        // Older than 4 years → 0.5x
    } catch (e) {
        return 1.0;
    }
}

function calculateThreatScore(session) {
    let score = 0;
    const factors = [];
    const recommendations = [];
    const categories = {
        dataExposure: { score: 0, max: 30, findings: [] },
        credentialRisk: { score: 0, max: 25, findings: [] },
        attackSurface: { score: 0, max: 20, findings: [] },
        darkWebPresence: { score: 0, max: 25, findings: [] },
        infrastructureRisk: { score: 0, max: 15, findings: [] },
        socialExposure: { score: 0, max: 10, findings: [] },
        typosquatRisk: { score: 0, max: 15, findings: [] },
        vulnerabilities: { score: 0, max: 20, findings: [] },
    };

    const seen = new Set();

    // Track temporal signals for compounding
    let recentBreachCount = 0;     // Breaches in last 12 months
    let recentDarkWebCount = 0;    // Dark web mentions in last 6 months
    let hasActiveInfostealer = false;
    let hasRecentRansomware = false;
    let hasLeakedCredentials = false;
    let hasOpenRDP = false;
    let hasAdminPanel = false;
    let hasCriticalCVE = false;

    for (const result of session.results) {
        if (result.type === 'error' || result.type.includes('error') || result.type.includes('summary')) continue;
        const key = `${result.source}:${result.type}:${(result.data.url || result.data.title || '').substring(0, 50)}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const sev = result.data.severity || 'LOW';
        const sevWeight = sev === 'CRITICAL' ? 4 : sev === 'HIGH' ? 3 : sev === 'MEDIUM' ? 2 : 1;
        const temporal = getTemporalMultiplier(result);

        if (result.type === 'confirmed_breach') {
            const pts = Math.round(8 * temporal);
            categories.dataExposure.score += pts;
            categories.dataExposure.findings.push(result.data.breachName || 'Unknown breach');
            addFactor(factors, `Confirmed breach: ${result.data.breachName}${temporal > 1.3 ? ' ⏰ RECENT' : ''}`, pts, 'CRITICAL');
            if (temporal >= 1.4) recentBreachCount++;
        }
        if (result.type === 'paste_exposure' || result.type === 'paste_found' || result.type === 'paste_dump') {
            const pts = Math.round(5 * temporal);
            categories.dataExposure.score += pts;
            categories.dataExposure.findings.push(`Paste: ${result.data.pasteSite || result.data.pasteSource || 'unknown'}`);
            addFactor(factors, `Data on paste site: ${result.data.pasteSite || 'paste'}`, pts, 'HIGH');
        }
        if (result.type === 'code_exposure' || result.type === 'github_secret') {
            const pts = Math.round(7 * temporal);
            categories.credentialRisk.score += pts;
            categories.credentialRisk.findings.push(`Secret in code: ${result.data.title || 'exposed'}`);
            addFactor(factors, `Code secret exposure: ${result.data.secretType || result.data.title || 'unknown'}`, pts, 'CRITICAL');
            hasLeakedCredentials = true;
        }
        if (result.type === 'breach_mention') {
            const pts = Math.round(sevWeight * 2 * temporal);
            categories.dataExposure.score += pts;
            addFactor(factors, `Breach mention: ${(result.data.title || '').substring(0, 60)}`, pts, sev);
        }
        // Claude leak findings
        if (result.type === 'claude_breach_intel') {
            const pts = Math.round(6 * temporal);
            categories.dataExposure.score += pts;
            categories.dataExposure.findings.push(`AI: ${result.data.breachName}`);
            addFactor(factors, `AI-confirmed breach: ${result.data.breachName}`, pts, (result.data.severity || 'HIGH').toUpperCase());
        }
        if (result.type === 'claude_download_intel' && result.data.hasConfirmedDownloads) {
            const pts = 10;
            categories.credentialRisk.score += pts;
            categories.credentialRisk.findings.push(`Downloadable: ${result.data.breachName}`);
            addFactor(factors, `🚨 DOWNLOADABLE breach data: ${result.data.breachName} (${result.data.totalLinks} sources)`, pts, 'CRITICAL');
            hasLeakedCredentials = true;
        }
        if (result.type === 'comb_exposure') {
            const pts = Math.round(8 * temporal);
            categories.credentialRisk.score += pts;
            categories.credentialRisk.findings.push('COMB exposure');
            addFactor(factors, 'COMB: Credentials found in Compilation of Many Breaches', pts, 'CRITICAL');
            hasLeakedCredentials = true;
        }
        if (result.type === 'databreach_found') {
            const pts = Math.round(6 * temporal);
            categories.dataExposure.score += pts;
            addFactor(factors, `DataBreach.com: data found in ${(result.data.breachSources || []).length} source(s)`, pts, 'HIGH');
        }

        if (result.type === 'infostealer_log') {
            const pts = Math.round(10 * temporal);
            categories.credentialRisk.score += pts;
            categories.credentialRisk.findings.push('Infostealer log detected');
            addFactor(factors, `INFOSTEALER: Machine compromised by credential-stealing malware${temporal > 1.3 ? ' ⏰ RECENT' : ''}`, pts, 'CRITICAL');
            hasActiveInfostealer = true;
            hasLeakedCredentials = true;
        }
        if (result.type === 'credential_leak' || result.type === 'dehashed_found' || result.type === 'leakcheck_found') {
            const pts = Math.round(7 * temporal);
            categories.credentialRisk.score += pts;
            categories.credentialRisk.findings.push(`Credential leak: ${result.source}`);
            addFactor(factors, `Credentials leaked via ${result.source}`, pts, 'CRITICAL');
            hasLeakedCredentials = true;
        }
        if (result.source === 'DeepDork' && (result.data.category === 'credentials_exposed' || result.data.category === 'credential_leak')) {
            const pts = 6;
            categories.credentialRisk.score += pts;
            addFactor(factors, `Credentials exposed via dorking: ${result.data.title?.substring(0, 50)}`, pts, 'CRITICAL');
            hasLeakedCredentials = true;
        }
        if (result.source === 'Google' && result.data.category === 'api_keys_exposed') {
            const pts = 7;
            categories.credentialRisk.score += pts;
            addFactor(factors, 'API keys potentially exposed in search results', pts, 'CRITICAL');
        }

        if (result.source === 'DeepDork' || result.source === 'Google') {
            if (['admin_panels', 'admin_panel', 'wordpress_admin', 'hosting_panels', 'db_admin'].includes(result.data.category)) {
                const pts = sevWeight * 2;
                categories.attackSurface.score += pts;
                addFactor(factors, `Exposed admin panel: ${result.data.category}`, pts, sev);
                hasAdminPanel = true;
            }
            if (['vcs_exposure', 'env_exposure', 'git_exposure', 'config_exposure'].includes(result.data.category)) {
                const pts = 7;
                categories.attackSurface.score += pts;
                addFactor(factors, `Source/config exposure: ${result.data.category}`, pts, 'CRITICAL');
            }
            if (['directory_listing', 'open_dirs', 'backup_files'].includes(result.data.category)) {
                const pts = 5;
                categories.attackSurface.score += pts;
                addFactor(factors, `Open directory/backup: ${result.data.category}`, pts, 'HIGH');
            }
        }
        if (result.type === 'page_data' && result.data.security) {
            if (result.data.security.grade === 'F') {
                categories.attackSurface.score += 4;
                addFactor(factors, `Very weak security headers on ${result.data.url}`, 4, 'HIGH');
            } else if (result.data.security.grade === 'C' || result.data.security.grade === 'D') {
                categories.attackSurface.score += 2;
                addFactor(factors, `Weak security headers (grade ${result.data.security.grade})`, 2, 'MEDIUM');
            }
        }
        if (result.type === 'robots_txt' && result.data.interestingPaths && result.data.interestingPaths.length > 3) {
            categories.attackSurface.score += 3;
            addFactor(factors, `Robots.txt reveals ${result.data.interestingPaths.length} sensitive paths`, 3, 'MEDIUM');
        }
        // Admin panel from brute force
        if (result.type === 'admin_panel_found' || (result.type === 'directory_bruteforce' && result.data.directories)) {
            hasAdminPanel = true;
        }

        if (result.source === 'DarkWeb') {
            if (result.type === 'ransomware_victim_confirmed') {
                const pts = Math.round(10 * temporal);
                categories.darkWebPresence.score += pts;
                categories.darkWebPresence.findings.push(`Ransomware victim: ${result.data.group}`);
                addFactor(factors, `🚨 CONFIRMED ransomware victim: ${result.data.group}${temporal > 1.3 ? ' ⏰ RECENT' : ''}`, pts, 'CRITICAL');
                if (temporal >= 1.4) { hasRecentRansomware = true; recentDarkWebCount++; }
            } else if (result.type.includes('ransomware')) {
                const pts = Math.round(6 * temporal);
                categories.darkWebPresence.score += pts;
                addFactor(factors, `Ransomware mention: ${result.data.category}`, pts, 'CRITICAL');
                if (temporal >= 1.4) recentDarkWebCount++;
            } else if (result.type.includes('stealer')) {
                const pts = Math.round(8 * temporal);
                categories.darkWebPresence.score += pts;
                categories.darkWebPresence.findings.push('Stealer log presence');
                addFactor(factors, 'Stealer log activity detected', pts, 'CRITICAL');
                if (temporal >= 1.4) recentDarkWebCount++;
            } else if (['iab_access', 'rdp_selling', 'webshell_selling', 'access_broker'].includes(result.type)) {
                const pts = Math.round(9 * temporal);
                categories.darkWebPresence.score += pts;
                addFactor(factors, `Initial access broker activity: ${result.data.category}`, pts, 'CRITICAL');
                if (temporal >= 1.4) recentDarkWebCount++;
            } else if (['dark_forum', 'underground_forum'].includes(result.type)) {
                const pts = Math.round(4 * temporal);
                categories.darkWebPresence.score += pts;
                addFactor(factors, 'Dark forum mention', pts, 'HIGH');
                if (temporal >= 1.7) recentDarkWebCount++;
            } else if (result.type === 'darknet_mention' || result.type === 'darkweb_ddg') {
                const pts = Math.round(3 * temporal);
                categories.darkWebPresence.score += pts;
                addFactor(factors, `Dark web mention via ${result.data.searchEngine || 'DDG'}`, pts, 'HIGH');
            }
        }

        if (result.source === 'ASNMapper') {
            if (result.type === 'reverse_dns_hosts') {
                categories.infrastructureRisk.score += 2;
                addFactor(factors, `${result.data.hostsFound} hosts discovered via reverse DNS`, 2, 'MEDIUM');
            }
        }
        if (result.type === 'dns_history' && result.data.uniqueIPs > 5) {
            categories.infrastructureRisk.score += 3;
            addFactor(factors, `${result.data.uniqueIPs} historical IPs — frequent IP changes`, 3, 'MEDIUM');
        }
        if (result.type === 'historical_subdomains' && result.data.totalFound > 50) {
            categories.infrastructureRisk.score += 3;
            addFactor(factors, `${result.data.totalFound} historical subdomains — large attack surface`, 3, 'MEDIUM');
        }
        // Open RDP / high-risk ports
        if (result.type === 'port_scan' || result.type === 'port_scan_summary') {
            const ports = result.data.openPorts || [];
            const rdpPort = ports.find(p => p.port === 3389 || p.service === 'rdp');
            if (rdpPort) { hasOpenRDP = true; }
            const critPorts = ports.filter(p => p.severity === 'CRITICAL');
            if (critPorts.length > 0) {
                const pts = critPorts.length * 3;
                categories.infrastructureRisk.score += pts;
                addFactor(factors, `${critPorts.length} CRITICAL port(s) exposed: ${critPorts.map(p => p.port).join(', ')}`, pts, 'CRITICAL');
            }
        }

        if (result.type === 'social_profile' || result.type === 'username_match') {
            categories.socialExposure.score += 1;
            categories.socialExposure.findings.push(result.data.platform);
        }
        if (result.type === 'gravatar_profile_data') {
            categories.socialExposure.score += 2;
            addFactor(factors, 'Gravatar profile with linked accounts found', 2, 'MEDIUM');
        }

        if (result.source === 'DomainSimilarity') {
            if (result.type === 'phishing_suspected') {
                const pts = 8;
                categories.typosquatRisk.score += pts;
                categories.typosquatRisk.findings.push(result.data.similarDomain);
                addFactor(factors, `⚠️ PHISHING: ${result.data.similarDomain} appears to be a phishing site`, pts, 'CRITICAL');
            } else if (result.type === 'active_typosquat') {
                const pts = 5;
                categories.typosquatRisk.score += pts;
                categories.typosquatRisk.findings.push(result.data.similarDomain);
                addFactor(factors, `Active typosquat: ${result.data.similarDomain}`, pts, 'HIGH');
            } else if (result.type === 'registered_lookalike') {
                categories.typosquatRisk.score += 1;
            }
        }

        if (result.type === 'cve_findings' && result.data.cves) {
            const critical = result.data.cves.filter(c => c.severity === 'CRITICAL' || (c.cvss && c.cvss >= 9)).length;
            const high = result.data.cves.filter(c => c.severity === 'HIGH' || (c.cvss && c.cvss >= 7 && c.cvss < 9)).length;
            if (critical > 0) {
                categories.vulnerabilities.score += critical * 5;
                addFactor(factors, `${critical} CRITICAL CVE(s) detected`, critical * 5, 'CRITICAL');
                hasCriticalCVE = true;
            }
            if (high > 0) {
                categories.vulnerabilities.score += high * 3;
                addFactor(factors, `${high} HIGH severity CVE(s) detected`, high * 3, 'HIGH');
            }
        }
        if (result.type === 'kev_alert') {
            const pts = 8;
            categories.vulnerabilities.score += pts;
            addFactor(factors, 'CISA Known Exploited Vulnerabilities found!', pts, 'CRITICAL');
            hasCriticalCVE = true;
        }
        // Nuclei / Nikto / ZAP findings
        if (result.type === 'nuclei_finding' || result.type === 'nikto_finding' || result.type === 'zap_alert') {
            const pts = sev === 'CRITICAL' ? 6 : sev === 'HIGH' ? 4 : 2;
            categories.vulnerabilities.score += pts;
            addFactor(factors, `${result.source}: ${result.data.title || result.data.name || result.type}`, pts, sev);
            if (sev === 'CRITICAL') hasCriticalCVE = true;
        }
        // SQL injection
        if (result.type === 'sql_injection_found') {
            const pts = 10;
            categories.vulnerabilities.score += pts;
            addFactor(factors, `🚨 SQL Injection: ${result.data.url || 'detected'}`, pts, 'CRITICAL');
            hasCriticalCVE = true;
        }

        if (result.source === 'ThreatFeed') {
            if (result.data.abuseConfidence > 50) {
                const pts = 6;
                categories.darkWebPresence.score += pts;
                addFactor(factors, `AbuseIPDB: ${result.data.abuseConfidence}% abuse confidence`, pts, 'HIGH');
            }
            if (result.data.positives > 3) {
                const pts = 7;
                categories.darkWebPresence.score += pts;
                addFactor(factors, `VirusTotal: ${result.data.positives} positive detections`, pts, 'CRITICAL');
            }
        }

        if (result.source === 'BruteForce') {
            if (result.type === 'backup_bruteforce' && result.data.totalFound > 0) {
                const pts = 8;
                categories.attackSurface.score += pts;
                categories.attackSurface.findings.push(`${result.data.totalFound} backup file(s)`);
                addFactor(factors, `🔨 BF: ${result.data.totalFound} backup/sensitive file(s) discovered`, pts, 'CRITICAL');
            }
            if (result.type === 'directory_bruteforce' && result.data.totalFound > 0) {
                const dirs = result.data.directories || [];
                const adminDirs = dirs.filter(d => /admin|login|dashboard|panel|manage|control|phpmyadmin|cpanel/i.test(d.path));
                if (adminDirs.length > 0) {
                    const pts = 6;
                    categories.attackSurface.score += pts;
                    categories.attackSurface.findings.push(`${adminDirs.length} admin panel(s)`);
                    addFactor(factors, `🔨 BF: ${adminDirs.length} admin/management panel(s) discovered`, pts, 'HIGH');
                    hasAdminPanel = true;
                }
                if (result.data.totalFound > 5) {
                    const pts = 3;
                    categories.attackSurface.score += pts;
                    addFactor(factors, `🔨 BF: ${result.data.totalFound} directories exposed`, pts, 'MEDIUM');
                }
            }
            if (result.type === 'api_bruteforce' && result.data.totalFound > 0) {
                const pts = 5;
                categories.attackSurface.score += pts;
                categories.attackSurface.findings.push(`${result.data.totalFound} API endpoint(s)`);
                addFactor(factors, `🔨 BF: ${result.data.totalFound} API endpoint(s) discovered`, pts, 'HIGH');
            }
            if (result.type === 'hidden_route_bruteforce' && result.data.totalFound > 0) {
                const pts = 7;
                categories.attackSurface.score += pts;
                categories.attackSurface.findings.push(`${result.data.totalFound} hidden route(s)`);
                addFactor(factors, `🔨 BF: ${result.data.totalFound} hidden/debug route(s) discovered`, pts, 'HIGH');
            }
            if (result.type === 'subdomain_bruteforce' && result.data.totalFound > 0) {
                const pts = Math.min(result.data.totalFound, 4);
                categories.infrastructureRisk.score += pts;
                addFactor(factors, `🔨 BF: ${result.data.totalFound} subdomain(s) discovered`, pts, 'MEDIUM');
            }
            if (result.type === 'bruteforce_summary' && result.data.totalFindings > 10) {
                const pts = 4;
                categories.attackSurface.score += pts;
                addFactor(factors, `🔨 BF: Large attack surface — ${result.data.totalFindings} total assets`, pts, 'MEDIUM');
            }
        }
    }

    // COMPOUNDING RISK MULTIPLIERS
    // Cross-category interactions that amplify risk
    const compoundingFactors = [];

    // Leaked credentials + open RDP = immediate remote access risk
    if (hasLeakedCredentials && hasOpenRDP) {
        categories.credentialRisk.score = Math.round(categories.credentialRisk.score * 1.8);
        categories.infrastructureRisk.score = Math.round(categories.infrastructureRisk.score * 1.5);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Leaked credentials + Open RDP = immediate remote access risk', impact: 15, severity: 'CRITICAL' });
    }

    // Recent breach + dark web activity = active compromise likely
    if (recentBreachCount > 0 && recentDarkWebCount > 0) {
        categories.darkWebPresence.score = Math.round(categories.darkWebPresence.score * 1.6);
        categories.dataExposure.score = Math.round(categories.dataExposure.score * 1.4);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Recent breach + active dark web presence = possible ongoing compromise', impact: 12, severity: 'CRITICAL' });
    }

    // Infostealer + dark web = machine compromised, data being sold
    if (hasActiveInfostealer && categories.darkWebPresence.score > 5) {
        categories.credentialRisk.score = Math.round(categories.credentialRisk.score * 1.7);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Infostealer log + dark web presence = stolen credentials actively traded', impact: 14, severity: 'CRITICAL' });
    }

    // Ransomware + leaked credentials = double extortion likely
    if (hasRecentRansomware && hasLeakedCredentials) {
        categories.darkWebPresence.score = Math.round(categories.darkWebPresence.score * 1.5);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Recent ransomware + leaked credentials = double extortion scenario', impact: 13, severity: 'CRITICAL' });
    }

    // Critical CVE + admin panel = exploitable path to takeover
    if (hasCriticalCVE && hasAdminPanel) {
        categories.vulnerabilities.score = Math.round(categories.vulnerabilities.score * 1.5);
        categories.attackSurface.score = Math.round(categories.attackSurface.score * 1.3);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Critical CVE + exposed admin panel = direct exploitation path', impact: 11, severity: 'CRITICAL' });
    }

    // Downloadable breach data + recent dark web = imminent credential stuffing
    if (hasLeakedCredentials && recentDarkWebCount > 0 && hasActiveInfostealer) {
        categories.credentialRisk.score = Math.round(categories.credentialRisk.score * 1.4);
        compoundingFactors.push({ factor: '🚨 COMPOUND: Downloadable leaks + infostealer + dark web = active credential stuffing campaign', impact: 15, severity: 'CRITICAL' });
    }

    // Multiple recent breaches = systemic security failure
    if (recentBreachCount >= 3) {
        categories.dataExposure.score = Math.round(categories.dataExposure.score * 1.5);
        compoundingFactors.push({ factor: `⚠️ COMPOUND: ${recentBreachCount} breaches in last 12 months = systemic security failure`, impact: 10, severity: 'CRITICAL' });
    }

    factors.push(...compoundingFactors);

    let totalScore = 0;
    const weights = {
        dataExposure: 1.4,
        credentialRisk: 1.5,
        attackSurface: 1.2,
        darkWebPresence: 1.6,
        infrastructureRisk: 0.8,
        socialExposure: 0.5,
        typosquatRisk: 1.3,
        vulnerabilities: 1.5,
    };

    const breakdown = {};
    for (const [cat, data] of Object.entries(categories)) {
        const capped = Math.min(data.score, data.max);
        const weighted = Math.round(capped * (weights[cat] || 1));
        totalScore += weighted;
        breakdown[cat] = {
            rawScore: data.score,
            cappedScore: capped,
            maxScore: data.max,
            weightedScore: weighted,
            weight: weights[cat],
            percentage: Math.round((capped / data.max) * 100),
            findings: data.findings.slice(0, 10),
        };
    }

    score = Math.min(Math.round(totalScore / 1.6), 100);

    if (categories.credentialRisk.score > 10) {
        recommendations.push('🔑 CRITICAL: Rotate all credentials immediately. Exposed secrets detected.');
    }
    if (hasLeakedCredentials && hasOpenRDP) {
        recommendations.push('🚨 URGENT: Disable RDP or restrict to VPN immediately — leaked credentials + open RDP = trivial remote access.');
    }
    if (recentBreachCount > 0 && recentDarkWebCount > 0) {
        recommendations.push('🌑 URGENT: Recent breach data is appearing on dark web. Engage incident response team NOW.');
    }
    if (hasActiveInfostealer) {
        recommendations.push('🦠 CRITICAL: Infostealer compromise detected. Isolate affected machines, reset ALL credentials, check for persistence.');
    }
    if (categories.darkWebPresence.score > 15) {
        recommendations.push('🌑 CRITICAL: Active dark web presence. Engage threat intelligence for continuous monitoring.');
    }
    if (categories.dataExposure.score > 15) {
        recommendations.push('📊 HIGH: Multiple data exposures. Conduct breach impact assessment and notify affected parties.');
    }
    if (categories.attackSurface.score > 10) {
        recommendations.push('🎯 HIGH: Large attack surface with exposed panels/configs. Lock down management interfaces.');
    }
    if (categories.typosquatRisk.score > 5) {
        recommendations.push('🎭 HIGH: Active typosquatting/phishing domains. File takedown requests, implement DMARC.');
    }
    if (categories.vulnerabilities.score > 10) {
        recommendations.push('🛡️ HIGH: Critical CVEs detected. Prioritize patching CISA KEV entries.');
    }
    if (hasCriticalCVE && hasAdminPanel) {
        recommendations.push('🎯 URGENT: Critical vulnerability + exposed admin panel. Restrict admin access by IP whitelist immediately.');
    }
    if (categories.infrastructureRisk.score > 5) {
        recommendations.push('🏗️ MEDIUM: Infrastructure changes detected. Audit DNS and hosting configuration.');
    }
    if (categories.attackSurface.score > 12) {
        recommendations.push('🔨 HIGH: Large exposed attack surface. Implement WAF, restrict directory listings, remove backups.');
    }
    if (score < 15) {
        recommendations.push('✅ LOW RISK: Minimal findings. Continue monitoring and maintain security hygiene.');
    }

    const riskLevel = score >= 75 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 25 ? 'MEDIUM' : 'LOW';

    return {
        score,
        riskLevel,
        factors: factors.sort((a, b) => b.impact - a.impact).slice(0, 30),
        recommendations,
        totalFactors: factors.length,
        compoundingRisks: compoundingFactors.length,
        temporalSignals: { recentBreachCount, recentDarkWebCount, hasActiveInfostealer, hasRecentRansomware },
        breakdown,
    };
}

function addFactor(factors, factor, impact, severity) {
    if (factors.length < 60) {
        factors.push({ factor, impact, severity });
    }
}

module.exports = { calculateThreatScore };
