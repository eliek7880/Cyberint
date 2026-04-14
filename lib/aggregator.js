const { v4: uuidv4 } = require('uuid');

class ResultsAggregator {
    constructor() {
        this.sessions = new Map();
    }

    createSession(query, queryType) {
        const id = uuidv4();
        this.sessions.set(id, {
            id,
            query,
            queryType,
            startTime: new Date().toISOString(),
            endTime: null,
            status: 'running',
            results: [],
            summary: {},
            engineStatus: {},
            threatScore: null,
        });
        return id;
    }

    addResults(sessionId, results) {
        const session = this.sessions.get(sessionId);
        if (!session) return;
        session.results.push(...results);
    }

    updateEngineStatus(sessionId, engine, status) {
        const session = this.sessions.get(sessionId);
        if (!session) return;
        session.engineStatus[engine] = status;
    }

    finalize(sessionId) {
        const session = this.sessions.get(sessionId);
        if (!session) return null;

        session.endTime = new Date().toISOString();
        session.status = 'completed';

        // Deduplicate results
        session.results = this.deduplicateResults(session.results);

        // Sort by confidence
        session.results.sort((a, b) => b.confidence - a.confidence);

        // Generate summary
        session.summary = this.generateSummary(session);

        return session;
    }

    deduplicateResults(results) {
        const seen = new Map();
        const deduplicated = [];

        for (const result of results) {
            const key = this.getResultKey(result);
            if (seen.has(key)) {
                const existing = seen.get(key);
                if (result.confidence > existing.confidence) {
                    const idx = deduplicated.indexOf(existing);
                    deduplicated[idx] = result;
                    seen.set(key, result);
                }
            } else {
                seen.set(key, result);
                deduplicated.push(result);
            }
        }

        return deduplicated;
    }

    getResultKey(result) {
        if (result.data.email) return `email:${result.data.email.toLowerCase()}`;
        if (result.data.phone) return `phone:${result.data.phone}`;
        if (result.data.breachName) return `breach:${result.data.breachName}`;
        if (result.data.url && result.type) return `${result.type}:${result.data.url}`;
        if (result.data.domain && result.data.recordType) return `dns:${result.data.domain}:${result.data.recordType}`;
        return `${result.source}:${result.type}:${JSON.stringify(result.data).substring(0, 100)}`;
    }

    generateSummary(session) {
        const summary = {
            totalResults: session.results.length,
            bySource: {},
            byType: {},
            emails: [],
            phones: [],
            domains: [],
            socialProfiles: [],
            breaches: [],
            pastes: [],
            subdomains: [],
            technologies: [],
            exposedAssets: [],
            ips: [],
            usernames: [],
            vulnerabilities: [],
            certificates: 0,
            correlations: [],
            pasteExposures: [],
            highConfidence: 0,
            mediumConfidence: 0,
            lowConfidence: 0,
            errors: 0,
            criticalFindings: 0,
            highFindings: 0,
            bruteForce: { subdomains: 0, directories: 0, apiEndpoints: 0, backupFiles: 0, hiddenRoutes: 0, vhosts: 0, totalFindings: 0 },
            formerEmployees: [],
        };

        for (const result of session.results) {
            // By source
            summary.bySource[result.source] = (summary.bySource[result.source] || 0) + 1;

            // By type
            summary.byType[result.type] = (summary.byType[result.type] || 0) + 1;

            // Confidence buckets
            if (result.confidence >= 0.7) summary.highConfidence++;
            else if (result.confidence >= 0.4) summary.mediumConfidence++;
            else if (result.confidence > 0) summary.lowConfidence++;

            if (result.type === 'error' || result.type.includes('error')) summary.errors++;

            // Severity tracking
            if (result.data.severity === 'CRITICAL') summary.criticalFindings++;
            if (result.data.severity === 'HIGH') summary.highFindings++;

            // Extract key entities
            if (result.data.email) summary.emails.push(result.data.email);
            if (result.data.emails) summary.emails.push(...result.data.emails);
            if (result.data.phone) summary.phones.push(result.data.phone);
            if (result.data.phones) summary.phones.push(...result.data.phones);
            if (result.data.domain) summary.domains.push(result.data.domain);

            // Social profiles (original + WhatsMyName + Blackbird)
            if (result.type === 'social_profile') {
                summary.socialProfiles.push({
                    platform: result.data.platform,
                    url: result.data.url,
                    username: result.data.username,
                });
            }
            if (result.type === 'username_match') {
                summary.socialProfiles.push({
                    platform: result.data.platform,
                    url: result.data.url || result.data.link,
                    username: result.data.username,
                    source: result.source,
                    category: result.data.category,
                });
                summary.usernames.push(result.data.username);
            }

            // Gravatar + linked accounts
            if (result.type === 'gravatar_profile' || result.type === 'linked_account') {
                summary.socialProfiles.push({
                    platform: result.data.platform || 'Gravatar',
                    url: result.data.url || result.data.link || result.data.profileUrl,
                    username: result.data.displayName || result.data.accountName || 'N/A',
                    source: 'EmailProbe',
                });
            }

            // Breaches
            if (result.type === 'confirmed_breach') {
                summary.breaches.push({
                    name: result.data.breachName,
                    title: result.data.breachTitle,
                    domain: result.data.breachDomain,
                    date: result.data.breachDate,
                    severity: result.data.severity,
                    pwnCount: result.data.pwnCount,
                    dataClasses: result.data.dataClasses,
                    link: result.data.link,
                });
            }

            // Paste exposures (all types)
            if (result.type === 'paste_exposure' || result.type === 'paste_found' || result.type === 'paste_dump') {
                summary.pastes.push({
                    source: result.data.pasteSite || result.data.pasteSource,
                    title: result.data.pasteTitle || result.data.title,
                    link: result.data.link || result.data.url,
                    date: result.data.pasteDate,
                    severity: result.data.severity,
                });
            }
            if (result.type === 'code_exposure') {
                summary.pasteExposures.push({
                    source: result.data.repository,
                    title: result.data.title,
                    link: result.data.link || result.data.url,
                    severity: result.data.severity,
                });
            }

            // Subdomains (legacy + cert transparency)
            if (result.type === 'cert_transparency' && result.data.subdomains) {
                summary.subdomains.push(...result.data.subdomains);
            }
            if (result.type === 'cert_summary' && result.data.subdomainList) {
                summary.subdomains.push(...result.data.subdomainList);
            }
            if (result.type === 'dns_bruteforce' && result.data.activeSubdomains) {
                result.data.activeSubdomains.forEach(s => {
                    if (!summary.subdomains.includes(s.subdomain)) {
                        summary.subdomains.push(s.subdomain);
                    }
                });
            }
            if (result.type === 'cert_summary') {
                summary.certificates = result.data.totalCertificates || 0;
            }

            // Technologies
            if (result.type === 'technology_stack' && result.data.technologies) {
                result.data.technologies.forEach(t => {
                    summary.technologies.push(t.name);
                });
            }

            // CVEs / Vulnerabilities
            if (result.type === 'cve_findings' && result.data.cves) {
                result.data.cves.forEach(cve => {
                    summary.vulnerabilities.push({
                        id: cve.id,
                        severity: cve.severity,
                        cvss: cve.cvss,
                        description: cve.description,
                        link: cve.link,
                    });
                });
            }
            if (result.type === 'kev_alert' && result.data.vulnerabilities) {
                result.data.vulnerabilities.forEach(v => {
                    summary.vulnerabilities.push({
                        id: v.cveId,
                        severity: 'CRITICAL',
                        description: v.shortDescription || v.name,
                        kev: true,
                    });
                });
            }

            // Correlations
            if (result.type === 'correlation_insight') {
                summary.correlations.push(result.data.insight);
            }

            // Exposed assets (from deep dorking)
            if (result.source === 'DeepDork' && (result.data.severity === 'CRITICAL' || result.data.severity === 'HIGH')) {
                summary.exposedAssets.push({
                    category: result.data.category,
                    severity: result.data.severity,
                    title: result.data.title,
                    url: result.data.url,
                });
            }

            // Brute-Force findings
            if (result.source === 'BruteForce') {
                if (result.type === 'subdomain_bruteforce') summary.bruteForce.subdomains = result.data.totalFound || 0;
                if (result.type === 'directory_bruteforce') summary.bruteForce.directories = result.data.totalFound || 0;
                if (result.type === 'api_bruteforce') summary.bruteForce.apiEndpoints = result.data.totalFound || 0;
                if (result.type === 'backup_bruteforce') summary.bruteForce.backupFiles = result.data.totalFound || 0;
                if (result.type === 'hidden_route_bruteforce') summary.bruteForce.hiddenRoutes = result.data.totalFound || 0;
                if (result.type === 'vhost_bruteforce') summary.bruteForce.vhosts = result.data.totalFound || 0;
                if (result.type === 'bruteforce_summary') summary.bruteForce.totalFindings = result.data.totalFindings || 0;
                // Add brute-force subdomains to main subdomain list
                if (result.type === 'subdomain_bruteforce' && result.data.subdomains) {
                    result.data.subdomains.forEach(s => {
                        if (!summary.subdomains.includes(s.subdomain)) summary.subdomains.push(s.subdomain);
                    });
                }
            }

            // Former employees (LinkedIn)
            if (result.type === 'former_employee_profile') {
                summary.formerEmployees.push({
                    name: result.data.personName,
                    title: result.data.jobTitle,
                    department: result.data.department,
                    url: result.data.link,
                });
            }

            // IPs
            if (result.data.ip) summary.ips.push(result.data.ip);
            if (result.data.uniqueIPs) summary.ips.push(...result.data.uniqueIPs);
        }

        // Deduplicate extracted entities
        summary.emails = [...new Set(summary.emails)];
        summary.phones = [...new Set(summary.phones)];
        summary.domains = [...new Set(summary.domains)];
        summary.subdomains = [...new Set(summary.subdomains)];
        summary.technologies = [...new Set(summary.technologies)];
        summary.ips = [...new Set(summary.ips)];
        summary.usernames = [...new Set(summary.usernames)];

        return summary;
    }

    getSession(sessionId) {
        return this.sessions.get(sessionId) || null;
    }

    getAllSessions() {
        return [...this.sessions.values()].map(s => ({
            id: s.id,
            query: s.query,
            queryType: s.queryType,
            startTime: s.startTime,
            endTime: s.endTime,
            status: s.status,
            totalResults: s.results.length,
            threatScore: s.threatScore ? s.threatScore.score : null,
            riskLevel: s.threatScore ? s.threatScore.riskLevel : null,
        }));
    }
}

module.exports = new ResultsAggregator();
