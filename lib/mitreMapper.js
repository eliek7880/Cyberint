function mapToATTACK(results) {
    const tactics = {
        reconnaissance: {
            id: 'TA0043',
            name: 'Reconnaissance',
            techniques: [],
            description: 'Gathering information for planning future operations',
        },
        resource_development: {
            id: 'TA0042',
            name: 'Resource Development',
            techniques: [],
            description: 'Establishing resources for operations',
        },
        initial_access: {
            id: 'TA0001',
            name: 'Initial Access',
            techniques: [],
            description: 'Techniques for gaining initial foothold',
        },
        credential_access: {
            id: 'TA0006',
            name: 'Credential Access',
            techniques: [],
            description: 'Stealing credentials',
        },
        discovery: {
            id: 'TA0007',
            name: 'Discovery',
            techniques: [],
            description: 'Techniques to gain knowledge about the system/network',
        },
        collection: {
            id: 'TA0009',
            name: 'Collection',
            techniques: [],
            description: 'Gathering data of interest',
        },
        impact: {
            id: 'TA0040',
            name: 'Impact',
            techniques: [],
            description: 'Manipulate, interrupt, or destroy systems/data',
        },
    };

    const mappings = [];

    for (const r of results) {
        if (r.type === 'error' || r.type.includes('error') || r.type.includes('summary')) continue;

        if (r.source === 'WHOIS' || r.type === 'whois_data') {
            addMapping(tactics.reconnaissance, 'T1596.002', 'Search Victim-Owned Websites (WHOIS)', r);
        }
        if (r.source === 'DNS' || r.source === 'DNSSecurity' || r.type.includes('dns')) {
            addMapping(tactics.reconnaissance, 'T1596.001', 'Search Open Technical Databases (DNS)', r);
        }
        if (r.source === 'Google' || r.source === 'DeepDork' || r.source === 'DuckDuckGo') {
            addMapping(tactics.reconnaissance, 'T1593', 'Search Open Websites/Domains', r);
        }
        if (r.type === 'social_profile' || r.type === 'username_match') {
            addMapping(tactics.reconnaissance, 'T1593.001', 'Search Social Media', r);
        }
        if (r.source === 'CertTransparency' || r.source === 'SSLAnalyzer') {
            addMapping(tactics.reconnaissance, 'T1596.003', 'Digital Certificates', r);
        }
        if (r.source === 'ShodanFree' || r.type === 'internetdb_scan') {
            addMapping(tactics.reconnaissance, 'T1595.001', 'Active Scanning: Port Scanning', r);
        }
        if (r.type === 'page_data' && r.data.technologies) {
            addMapping(tactics.reconnaissance, 'T1592.004', 'Gather Victim Host Information: Software', r);
        }
        if (r.source === 'Wayback') {
            addMapping(tactics.reconnaissance, 'T1594', 'Search Victim-Owned Websites (Wayback)', r);
        }
        if (r.type === 'subdomain_discovery' || r.type === 'wayback_subdomains' || r.type === 'ssl_subdomains') {
            addMapping(tactics.reconnaissance, 'T1590.002', 'Gather Victim Network Information: DNS', r);
        }
        if (r.source === 'ASNMapper') {
            addMapping(tactics.reconnaissance, 'T1590', 'Gather Victim Network Information', r);
        }

        if (r.source === 'DomainSimilarity' && (r.type === 'active_typosquat' || r.type === 'phishing_suspected')) {
            addMapping(tactics.resource_development, 'T1583.001', 'Acquire Infrastructure: Domains (Typosquat)', r);
        }

        if (r.type.includes('ransomware') || r.type === 'ransomware_victim_confirmed') {
            addMapping(tactics.initial_access, 'T1190', 'Exploit Public-Facing Application', r);
            addMapping(tactics.impact, 'T1486', 'Data Encrypted for Impact (Ransomware)', r);
        }
        if (['admin_panels', 'admin_panel', 'wordpress_admin', 'hosting_panels', 'db_admin'].includes(r.data.category)) {
            addMapping(tactics.initial_access, 'T1078', 'Valid Accounts (Exposed Admin)', r);
        }
        if (r.type === 'iab_access' || r.type === 'rdp_selling' || r.type === 'webshell_selling') {
            addMapping(tactics.initial_access, 'T1133', 'External Remote Services (IAB)', r);
        }
        if (r.type === 'phishing_suspected') {
            addMapping(tactics.initial_access, 'T1566', 'Phishing (Typosquat Domain)', r);
        }
        if (r.data.category === 'vcs_exposure' || r.data.category === 'env_exposure' || r.data.category === 'git_exposure') {
            addMapping(tactics.initial_access, 'T1190', 'Exploit Public-Facing Application (Exposed Config)', r);
        }

        if (r.type === 'confirmed_breach' || r.type === 'hibp_breaches') {
            addMapping(tactics.credential_access, 'T1589.001', 'Gather Victim Identity: Credentials (Breach)', r);
        }
        if (r.type === 'infostealer_log' || r.type.includes('stealer')) {
            addMapping(tactics.credential_access, 'T1555', 'Credentials from Password Stores (Stealer)', r);
        }
        if (r.type === 'paste_exposure' || r.type === 'paste_dump') {
            addMapping(tactics.credential_access, 'T1552.001', 'Unsecured Credentials: In Files (Paste)', r);
        }
        if (r.type === 'code_exposure' || r.type === 'github_secret') {
            addMapping(tactics.credential_access, 'T1552.004', 'Unsecured Credentials: In Source Code', r);
        }
        if (r.data.category === 'api_keys_exposed' || r.data.category === 'credential_leak') {
            addMapping(tactics.credential_access, 'T1552', 'Unsecured Credentials', r);
        }
        if (r.type === 'password_breach') {
            addMapping(tactics.credential_access, 'T1110', 'Brute Force (Password in Breach)', r);
        }

        if (r.type === 'page_data' && r.data.forms && r.data.forms.length > 0) {
            addMapping(tactics.discovery, 'T1083', 'File and Directory Discovery (Forms)', r);
        }
        if (r.type === 'robots_txt' || r.type === 'sitemap_analysis') {
            addMapping(tactics.discovery, 'T1083', 'File and Directory Discovery (Robots/Sitemap)', r);
        }

        if (r.type === 'gravatar_profile_data') {
            addMapping(tactics.collection, 'T1213', 'Data from Information Repositories (Gravatar)', r);
        }

        if (r.source === 'AbuseCH' && (r.type === 'urlhaus_host' || r.type === 'threatfox_iocs')) {
            addMapping(tactics.impact, 'T1584.001', 'Compromise Infrastructure: Compromised Host', r);
        }
    }

    // Build kill chain summary
    const killChain = [];
    for (const [key, tactic] of Object.entries(tactics)) {
        // Deduplicate techniques
        const uniqueTechniques = [];
        const seenTIDs = new Set();
        for (const t of tactic.techniques) {
            if (!seenTIDs.has(t.id)) {
                seenTIDs.add(t.id);
                uniqueTechniques.push(t);
            } else {
                // Increment evidence count
                const existing = uniqueTechniques.find(u => u.id === t.id);
                if (existing) existing.evidenceCount = (existing.evidenceCount || 1) + 1;
            }
        }
        tactic.techniques = uniqueTechniques;

        if (uniqueTechniques.length > 0) {
            killChain.push({
                tactic: tactic.name,
                tacticId: tactic.id,
                techniqueCount: uniqueTechniques.length,
                techniques: uniqueTechniques,
            });
        }
    }

    // Overall assessment
    const totalTechniques = killChain.reduce((s, k) => s + k.techniqueCount, 0);
    const coveredTactics = killChain.length;
    const hasFullKillChain = killChain.some(k => k.tactic === 'Initial Access') && killChain.some(k => k.tactic === 'Credential Access');

    return {
        killChain,
        totalTechniques,
        coveredTactics,
        totalTactics: Object.keys(tactics).length,
        hasFullKillChain,
        riskAssessment: hasFullKillChain
            ? 'CRITICAL — Full attack path detected from reconnaissance through credential access'
            : coveredTactics >= 4
                ? 'HIGH — Multiple attack tactics identified'
                : coveredTactics >= 2
                    ? 'MEDIUM — Some attack vectors identified'
                    : 'LOW — Limited exposure',
    };
}

function addMapping(tactic, techniqueId, name, result) {
    tactic.techniques.push({
        id: techniqueId,
        name,
        source: result.source,
        evidence: (result.data.title || result.data.url || result.data.domain || '').substring(0, 100),
        severity: result.data.severity || 'LOW',
        evidenceCount: 1,
    });
}

module.exports = { mapToATTACK };
