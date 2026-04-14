'use strict';

// Timeout tiers (ms)
const FAST = 30000;
const MEDIUM = 60000;
const SLOW = 180000;
const CLI = 300000;

const STAGES = [
    // Goal: Map footprint from raw query. No context needed.
    {
        id: 'recon',
        name: 'Reconnaissance',
        order: 1,
        description: 'Map the target\'s digital footprint',
        queryTypes: ['domain', 'ip', 'email', 'name', 'company', 'phone', 'crypto', 'url', 'hash', 'mac'],
        engines: [
            { name: 'WHOIS',             fn: 'whoisLookup',          types: ['domain'],                timeout: FAST },
            { name: 'DNS',               fn: 'dnsLookup',            types: ['domain'],                timeout: FAST },
            { name: 'DNSSecurity',       fn: 'dnsSecuritySearch',    types: ['domain'],                timeout: MEDIUM },
            { name: 'CertTransparency',  fn: 'certTransparencySearch', types: ['domain'],             timeout: MEDIUM },
            { name: 'SubdomainEnum',     fn: 'subdomainEnum',        types: ['domain'],                timeout: MEDIUM },
            { name: 'Subfinder',         fn: 'runSubfinder',         types: ['domain'],                timeout: SLOW },
            { name: 'PassiveDNS',        fn: 'passiveDNSSearch',     types: ['domain', 'ip'],          timeout: MEDIUM },
            { name: 'ASNMapper',         fn: 'asnMapperSearch',      types: ['domain', 'ip'],          timeout: FAST },
            { name: 'BGPView',           fn: 'bgpViewSearch',        types: ['ip'],                    timeout: FAST },
            { name: 'WHOISHistory',      fn: 'whoisHistorySearch',   types: ['domain'],                timeout: MEDIUM },
            { name: 'IPGeo',             fn: 'ipGeoLookup',          types: ['ip', 'domain'],          timeout: FAST },
            { name: 'EmailProbe',        fn: 'emailPhoneProbe',      types: ['email', 'phone'],        timeout: MEDIUM },
            { name: 'EmailRep',          fn: 'emailRepSearch',       types: ['email'],                 timeout: FAST },
            { name: 'SMTPProbe',         fn: 'smtpProbeSearch',      types: ['email'],                 timeout: MEDIUM },
            { name: 'PhoneLookup',       fn: 'phoneLookup',          types: ['phone'],                 timeout: FAST },
            { name: 'CarrierLookup',     fn: 'carrierLookupSearch',  types: ['phone'],                 timeout: FAST },
            { name: 'CryptoTrace',       fn: 'cryptoTraceSearch',    types: ['crypto'],                timeout: MEDIUM },
            { name: 'MACLookup',         fn: 'macLookupSearch',      types: ['mac'],                   timeout: FAST },
            { name: 'FileHash',          fn: 'fileHashSearch',       types: ['hash'],                  timeout: MEDIUM },
        ],
    },

    // Goal: Probe ALL discovered assets from Stage 1
    {
        id: 'enrich',
        name: 'Enrichment',
        order: 2,
        description: 'Probe and enrich discovered assets',
        queryTypes: ['domain', 'ip'],
        engines: [
            {
                name: 'HTTPX',
                fn: 'httpxProbeSearch',
                types: ['domain'],
                timeout: SLOW,
                // Fan-out: probe ALL discovered subdomains
                getTargets: (ctx) => [...ctx.subdomains].slice(0, 100),
                fanOut: true, // run once with all targets (HTTPX accepts batch)
            },
            {
                name: 'TechDetect',
                fn: 'techDetect',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    // After HTTPX, detect tech on live hosts
                    const hosts = new Set();
                    for (const url of ctx.liveUrls) {
                        try { hosts.add(new URL(url).hostname); } catch {}
                    }
                    return hosts.size > 0 ? [...hosts].slice(0, 15) : [...ctx.subdomains].slice(0, 5);
                },
            },
            {
                name: 'SSLAnalyzer',
                fn: 'sslAnalyzerSearch',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.subdomains].slice(0, 20),
            },
            {
                name: 'WAFDetect',
                fn: 'wafDetect',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    const hosts = new Set();
                    for (const url of ctx.liveUrls) {
                        try { hosts.add(new URL(url).hostname); } catch {}
                    }
                    return hosts.size > 0 ? [...hosts].slice(0, 15) : [...ctx.subdomains].slice(0, 5);
                },
            },
            {
                name: 'ShodanFree',
                fn: 'shodanFreeSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.ips].slice(0, 15),
            },
            {
                name: 'Shodan',
                fn: 'shodanSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.ips].slice(0, 10),
            },
            {
                name: 'Censys',
                fn: 'censysSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.ips].slice(0, 10),
            },
            {
                name: 'ShodanCVEDB',
                fn: 'shodanCvedbSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.ips].slice(0, 10),
            },
            {
                name: 'AbuseIPDB',
                fn: 'abuseipdbSearch',
                types: ['domain', 'ip'],
                timeout: FAST,
                getTargets: (ctx) => [...ctx.ips].slice(0, 10),
            },
            {
                name: 'GreyNoise',
                fn: 'greynoiseSearch',
                types: ['ip', 'domain'],
                timeout: FAST,
                getTargets: (ctx) => [...ctx.ips].slice(0, 10),
            },
        ],
    },

    // Goal: Crawl, dork, and enumerate the live attack surface
    {
        id: 'discover',
        name: 'Deep Discovery',
        order: 3,
        description: 'Crawl and enumerate the live attack surface',
        queryTypes: ['domain', 'name', 'company', 'url'],
        engines: [
            {
                name: 'Katana',
                fn: 'katanaCrawlSearch',
                types: ['domain'],
                timeout: CLI,
                getTargets: (ctx) => {
                    const urls = [...ctx.liveUrls].slice(0, 10);
                    return urls.length > 0 ? urls : [ctx.query];
                },
                fanOut: true,
            },
            { name: 'GoogleDork',        fn: 'googleDork',            types: ['domain', 'name', 'company'], timeout: MEDIUM },
            { name: 'DeepDork',          fn: 'deepDork',              types: ['domain'],                     timeout: MEDIUM },
            { name: 'DuckDuckGo',        fn: 'duckDuckGoSearch',      types: ['domain', 'name', 'company'], timeout: MEDIUM },
            {
                name: 'Wayback',
                fn: 'waybackSearch',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    // Check Wayback for interesting subdomains
                    const targets = [ctx.query];
                    for (const sub of ctx.interestingSubs) {
                        if (targets.length >= 5) break;
                        targets.push(sub);
                    }
                    return targets;
                },
            },
            { name: 'URLScan',           fn: 'urlScanSearch',         types: ['domain'],                     timeout: MEDIUM },
            {
                name: 'WebScraper',
                fn: 'webScraper',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    const urls = [...ctx.liveUrls].slice(0, 5);
                    return urls.length > 0 ? [ctx.query, ...urls.slice(0, 3)] : [ctx.query];
                },
            },
            {
                name: 'WebScreenshot',
                fn: 'webScreenshotSearch',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.liveUrls].slice(0, 5).length > 0 ? [...ctx.liveUrls].slice(0, 5) : [ctx.query],
                fanOut: true,
            },
            { name: 'SecretScanner',     fn: 'secretScannerSearch',   types: ['domain'],                     timeout: MEDIUM },
            { name: 'DomainSimilarity',  fn: 'domainSimilaritySearch', types: ['domain'],                    timeout: MEDIUM },
            { name: 'CloudEnum',         fn: 'cloudEnumSearch',       types: ['domain', 'company'],          timeout: MEDIUM },
            { name: 'MetaExtractor',     fn: 'metaExtractorSearch',   types: ['domain'],                     timeout: FAST },
            {
                name: 'URLAnalyzer',
                fn: 'urlAnalyzerSearch',
                types: ['domain', 'url'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    const urls = [...ctx.sensitiveUrls, ...ctx.loginUrls].slice(0, 10);
                    return urls.length > 0 ? urls : [ctx.query];
                },
            },
        ],
    },

    {
        id: 'enumerate',
        name: 'Enumeration & Brute-Force',
        order: 3.5,
        description: 'Brute-force discovery of subdomains, directories, APIs, and hidden assets',
        queryTypes: ['domain'],
        engines: [
            {
                name: 'BruteForce',
                fn: 'bruteForceSearch',
                types: ['domain'],
                timeout: 600000, // 10 min max
                getTargets: (ctx) => {
                    // Use discovered subdomains and live URLs to enhance targeting
                    return [ctx.query]; // BF engine handles its own internal modes
                },
                // Only skip if brute-force is explicitly disabled in config
                condition: (ctx) => {
                    try {
                        const bfConfig = require('./engines/bruteForce').getConfig();
                        if (bfConfig.enabled === false) return false;
                        return true; // default: run
                    } catch (err) {
                        // Fail-open: run BF even if config check fails
                        console.warn('[stageRegistry] BruteForce condition check failed, defaulting to enabled:', err.message);
                        return true;
                    }
                },
            },
        ],
        // This stage is optional — only runs if BF is enabled
        optional: true,
    },

    // Goal: Scan enriched targets for actual vulnerabilities
    {
        id: 'vuln',
        name: 'Vulnerability Assessment',
        order: 4,
        description: 'Scan all discovered assets for vulnerabilities',
        queryTypes: ['domain', 'ip'],
        engines: [
            {
                name: 'NmapScan',
                fn: 'nmapScan',
                types: ['domain', 'ip'],
                timeout: CLI,
                getTargets: (ctx) => [...ctx.ips].slice(0, 5),
            },
            {
                name: 'Nuclei',
                fn: 'nucleiScanSearch',
                types: ['domain'],
                timeout: CLI,
                getTargets: (ctx) => {
                    const urls = [...ctx.liveUrls].slice(0, 20);
                    return urls.length > 0 ? urls : [ctx.query];
                },
                fanOut: true,
            },
            {
                name: 'Nikto',
                fn: 'runNikto',
                types: ['domain'],
                timeout: CLI,
                getTargets: (ctx) => {
                    // Only scan hosts WITHOUT WAF for better results
                    const noWaf = [];
                    for (const url of ctx.liveUrls) {
                        try {
                            const host = new URL(url).hostname;
                            if (!ctx.wafByHost.has(host)) noWaf.push(url);
                        } catch {}
                    }
                    return noWaf.slice(0, 5).length > 0 ? noWaf.slice(0, 5) : [ctx.query];
                },
            },
            {
                name: 'ZAPScan',
                fn: 'runZapScan',
                types: ['domain'],
                timeout: CLI,
                getTargets: (ctx) => [...ctx.liveUrls].slice(0, 5).length > 0 ? [...ctx.liveUrls].slice(0, 5) : [ctx.query],
            },
            {
                name: 'SQLMap',
                fn: 'runSqlmap',
                types: ['domain'],
                timeout: CLI,
                getTargets: (ctx) => {
                    // Test login and form URLs (where injection is most likely)
                    const targets = [...ctx.loginUrls, ...ctx.formUrls, ...ctx.apiUrls];
                    return [...new Set(targets)].slice(0, 10);
                },
                // Only run if we have form/login URLs
                condition: (ctx) => ctx.loginUrls.size + ctx.formUrls.size > 0,
            },
            {
                name: 'CVEMap',
                fn: 'cveMapSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                // CVEMap benefits from knowing technologies
                getTargets: (ctx) => {
                    if (ctx.technologies.size > 0) return [...ctx.technologies].slice(0, 10);
                    return [ctx.query];
                },
            },
            {
                name: 'WebSecurityScanner',
                fn: 'aiVulnScan',
                types: ['domain'],
                timeout: SLOW,
            },
            {
                name: 'SubdomainTakeover',
                fn: 'subdomainTakeoverSearch',
                types: ['domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => [...ctx.subdomains].slice(0, 50),
                fanOut: true,
            },
        ],
    },

    // Goal: Breach/dark web/threat intel using ALL discovered identifiers
    {
        id: 'intel',
        name: 'Intelligence Gathering',
        order: 5,
        description: 'Check all discovered identifiers against threat databases',
        queryTypes: ['domain', 'ip', 'email', 'name', 'company', 'phone', 'crypto', 'url', 'hash'],
        engines: [
            {
                name: 'HIBP',
                fn: 'hibpSearch',
                types: ['email', 'domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    // Check ALL discovered emails, not just the query
                    if (ctx.emails.size > 0) return [...ctx.emails].slice(0, 20);
                    return [ctx.query];
                },
            },
            {
                name: 'BreachDetector',
                fn: 'breachSearch',
                types: ['domain', 'email', 'name'],
                timeout: SLOW,
            },
            {
                name: 'DeHashed',
                fn: 'dehashedSearch',
                types: ['email', 'domain', 'name'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    if (ctx.emails.size > 0) return [...ctx.emails].slice(0, 10);
                    return [ctx.query];
                },
            },
            {
                name: 'LeakCheck',
                fn: 'leakCheckSearch',
                types: ['email', 'domain'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    if (ctx.emails.size > 0) return [...ctx.emails].slice(0, 10);
                    return [ctx.query];
                },
            },
            { name: 'DarkWeb',           fn: 'darkWebSearch',         types: ['domain', 'email', 'name', 'company'], timeout: SLOW },
            { name: 'Telegram',          fn: 'telegramSearch',        types: ['domain', 'email', 'name'],           timeout: MEDIUM },
            { name: 'RansomLook',        fn: 'ransomLookSearch',      types: ['domain', 'company'],                  timeout: MEDIUM },
            {
                name: 'ThreatFeed',
                fn: 'threatFeedSearch',
                types: ['domain', 'ip'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    const targets = [ctx.query];
                    for (const ip of [...ctx.ips].slice(0, 5)) targets.push(ip);
                    return targets;
                },
            },
            {
                name: 'AbuseCH',
                fn: 'abusechSearch',
                types: ['domain', 'ip', 'hash'],
                timeout: FAST,
                getTargets: (ctx) => {
                    const targets = [ctx.query];
                    for (const ip of [...ctx.ips].slice(0, 5)) targets.push(ip);
                    return targets;
                },
            },
            { name: 'PhishTank',         fn: 'phishTankSearch',       types: ['domain', 'url'],                      timeout: FAST },
            { name: 'GithubDeep',        fn: 'githubDeepSearch',      types: ['domain', 'email'],                   timeout: MEDIUM },
            { name: 'GitLabSecrets',     fn: 'gitlabSecretsSearch',   types: ['domain'],                             timeout: MEDIUM },
            { name: 'PasteMonitor',      fn: 'pasteMonitorSearch',    types: ['domain', 'email'],                   timeout: MEDIUM },
            { name: 'ClaudeLeakSearch',  fn: 'claudeLeakSearch',      types: ['domain', 'email', 'name'],           timeout: SLOW },
            {
                name: 'ProxyNovaCOMB',
                fn: 'proxyNovaSearch',
                types: ['domain', 'email', 'name', 'company'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    // For domains: search @domain. For emails: search each email.
                    if (ctx.emails.size > 0) return [...ctx.emails].slice(0, 5);
                    return [ctx.query];
                },
            },
            // EmailHunter removed — duplicate of Hunter.io API
            {
                name: 'Hunter',
                fn: 'hunterSearch',
                types: ['domain'],
                timeout: MEDIUM,
            },
            {
                name: 'VTDeep',
                fn: 'vtDeepSearch',
                types: ['domain', 'ip', 'hash'],
                timeout: MEDIUM,
                getTargets: (ctx) => {
                    const targets = [ctx.query];
                    for (const ip of [...ctx.ips].slice(0, 3)) targets.push(ip);
                    return targets;
                },
            },
        ],
    },

    // Goal: Profile discovered individuals and usernames
    {
        id: 'social',
        name: 'Social & Identity',
        order: 6,
        description: 'Profile discovered usernames and identities',
        queryTypes: ['domain', 'email', 'name', 'company', 'phone'],
        engines: [
            {
                name: 'WhatsMyName',
                fn: 'whatsMyNameSearch',
                types: ['name', 'email', 'domain'],
                timeout: SLOW,
                getTargets: (ctx) => {
                    if (ctx.usernames.size > 0) return [...ctx.usernames].slice(0, 5);
                    return [ctx.query];
                },
            },
            {
                name: 'Blackbird',
                fn: 'blackbirdSearch',
                types: ['name', 'email', 'domain'],
                timeout: SLOW,
                getTargets: (ctx) => {
                    if (ctx.usernames.size > 0) return [...ctx.usernames].slice(0, 5);
                    return [ctx.query];
                },
            },
            // SocialMedia removed — duplicate of WhatsMyName/Blackbird
        ],
    },

    // This stage doesn't use engines — it runs built-in analysis functions.
    // Handled specially by the PipelineExecutor.
    {
        id: 'correlate',
        name: 'Correlation & Scoring',
        order: 7,
        description: 'Cross-reference findings and calculate threat score',
        queryTypes: ['domain', 'ip', 'email', 'name', 'company', 'phone', 'crypto', 'url', 'hash', 'mac'],
        engines: [], // no engines — built-in functions run by executor
        builtIn: true,
    },

    {
        id: 'ai_enrich',
        name: 'AI Analysis',
        order: 8,
        description: 'AI-powered analysis and report generation',
        queryTypes: ['domain', 'ip', 'email', 'name', 'company', 'phone', 'crypto', 'url', 'hash', 'mac'],
        engines: [], // handled specially by executor
        builtIn: true,
        optional: true,
    },
];

//  SCAN PROFILES

const SCAN_PROFILES = [
    {
        id: 'quick',
        name: 'Quick Recon',
        description: 'Fast passive reconnaissance — stages 1-2 only',
        stages: ['recon', 'enrich', 'correlate'],
        excludeEngines: ['NmapScan', 'Nuclei', 'Nikto', 'ZAPScan', 'SQLMap', 'Katana'],
        estimatedDuration: '2-5 min',
        icon: 'zap',
    },
    {
        id: 'passive',
        name: 'Passive Only',
        description: 'No active probing or scanning — stealth mode',
        stages: ['recon', 'intel', 'social', 'correlate', 'ai_enrich'],
        excludeEngines: ['NmapScan', 'HTTPX', 'Nuclei', 'Nikto', 'ZAPScan', 'SQLMap', 'BruteForce', 'Katana', 'SubdomainTakeover'],
        estimatedDuration: '5-15 min',
        icon: 'eye-off',
    },
    {
        id: 'vuln_focus',
        name: 'Vulnerability Focus',
        description: 'Reconnaissance + full vulnerability assessment',
        stages: ['recon', 'enrich', 'enumerate', 'vuln', 'correlate', 'ai_enrich'],
        excludeEngines: [],
        estimatedDuration: '10-30 min',
        icon: 'shield',
    },
    {
        id: 'intel_focus',
        name: 'Intelligence Focus',
        description: 'Breach, dark web, and threat intelligence',
        stages: ['recon', 'intel', 'social', 'correlate', 'ai_enrich'],
        excludeEngines: [],
        estimatedDuration: '5-10 min',
        icon: 'database',
    },
    {
        id: 'full',
        name: 'Full Deep Scan',
        description: 'Complete pipeline — all engines, all stages',
        stages: ['recon', 'enrich', 'discover', 'enumerate', 'vuln', 'intel', 'social', 'correlate', 'ai_enrich'],
        excludeEngines: [],
        estimatedDuration: '15-45 min',
        icon: 'layers',
    },
];

//  API

/**
 * Get stages for a query type, optionally filtered by scan profile.
 */
function getStagesForQuery(queryType, profileId) {
    const profile = profileId ? SCAN_PROFILES.find(p => p.id === profileId) : SCAN_PROFILES.find(p => p.id === 'full');
    const stageIds = profile ? profile.stages : STAGES.map(s => s.id);
    const excludeEngines = new Set(profile?.excludeEngines || []);

    return STAGES
        .filter(s => stageIds.includes(s.id))
        .filter(s => s.queryTypes.includes(queryType))
        .map(s => ({
            ...s,
            engines: s.engines.filter(e => {
                if (excludeEngines.has(e.name)) return false;
                if (!e.types.includes(queryType)) return false;
                return true;
            }),
        }))
        .filter(s => s.engines.length > 0 || s.builtIn)
        .sort((a, b) => a.order - b.order);
}

/**
 * Get pipeline summary for SSE init event.
 */
function getPipelineSummary(queryType, profileId) {
    const stages = getStagesForQuery(queryType, profileId);
    return stages.map(s => ({
        id: s.id,
        name: s.name,
        order: s.order,
        description: s.description,
        engineCount: s.engines.length,
        engines: s.engines.map(e => e.name),
        builtIn: s.builtIn || false,
    }));
}

module.exports = {
    STAGES,
    SCAN_PROFILES,
    getStagesForQuery,
    getPipelineSummary,
    FAST, MEDIUM, SLOW, CLI,
};
