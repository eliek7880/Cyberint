const axios = require('axios');
const dns = require('dns').promises;

const COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'webmail',
    'admin', 'portal', 'vpn', 'remote', 'dev', 'staging', 'test',
    'api', 'app', 'mobile', 'cdn', 'static', 'assets', 'media',
    'docs', 'wiki', 'blog', 'forum', 'shop', 'store', 'secure',
    'login', 'auth', 'sso', 'dashboard', 'panel', 'cpanel', 'plesk',
    'ns1', 'ns2', 'ns3', 'dns', 'mx', 'relay',
    'db', 'database', 'mysql', 'postgres', 'mongo', 'redis', 'elastic',
    'git', 'gitlab', 'github', 'jenkins', 'ci', 'cd', 'deploy',
    'monitor', 'grafana', 'prometheus', 'kibana', 'nagios', 'zabbix',
    'backup', 'bak', 'old', 'legacy', 'archive',
    'cloud', 'aws', 'azure', 'gcp', 's3',
    'proxy', 'gateway', 'lb', 'loadbalancer',
    'internal', 'intranet', 'extranet', 'corp', 'office',
    'staging2', 'dev2', 'test2', 'qa', 'uat',
    'mx1', 'mx2', 'smtp2', 'mail2',
    'autodiscover', 'exchange', 'owa',
    'jira', 'confluence', 'slack', 'teams',
];

async function subdomainEnum(query, queryType) {
    const results = [];

    if (queryType !== 'domain') return results;

    const domain = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');

    // 1. Certificate Transparency via crt.sh
    try {
        const crtResponse = await axios.get(
            `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`,
            { timeout: 20000, headers: { 'Accept': 'application/json' } }
        );

        if (Array.isArray(crtResponse.data)) {
            const certSubdomains = new Set();

            crtResponse.data.forEach(cert => {
                const names = cert.name_value.split('\n');
                names.forEach(name => {
                    const clean = name.trim().toLowerCase().replace(/^\*\./, '');
                    if (clean.endsWith(domain) && clean !== domain) {
                        certSubdomains.add(clean);
                    }
                });
            });

            const subdomainList = [...certSubdomains];

            results.push({
                source: 'SubdomainEnum',
                type: 'cert_transparency',
                confidence: 0.95,
                data: {
                    domain,
                    source: 'crt.sh (Certificate Transparency)',
                    count: subdomainList.length,
                    subdomains: subdomainList.slice(0, 100), // Cap at 100
                    certificates: crtResponse.data.slice(0, 20).map(c => ({
                        issuer: c.issuer_name,
                        commonName: c.common_name,
                        nameValue: c.name_value,
                        notBefore: c.not_before,
                        notAfter: c.not_after,
                        serialNumber: c.serial_number,
                    })),
                }
            });
        }
    } catch (err) {
        results.push({
            source: 'SubdomainEnum',
            type: 'crt_error',
            confidence: 0,
            data: { domain, error: err.message, source: 'crt.sh' }
        });
    }

    // 2. DNS brute-force for common subdomains
    const resolved = [];
    const batchSize = 10;

    for (let i = 0; i < COMMON_SUBDOMAINS.length; i += batchSize) {
        const batch = COMMON_SUBDOMAINS.slice(i, i + batchSize);
        const batchPromises = batch.map(async (sub) => {
            const fqdn = `${sub}.${domain}`;
            try {
                const addresses = await dns.resolve4(fqdn);
                return { subdomain: fqdn, ips: addresses, status: 'active' };
            } catch (err) {
                return null;
            }
        });

        const batchResults = await Promise.all(batchPromises);
        batchResults.filter(Boolean).forEach(r => resolved.push(r));
    }

    if (resolved.length > 0) {
        results.push({
            source: 'SubdomainEnum',
            type: 'dns_bruteforce',
            confidence: 1.0,
            data: {
                domain,
                source: 'DNS Brute Force',
                count: resolved.length,
                activeSubdomains: resolved,
            }
        });
    }

    // 3. Aggregate unique IPs for infrastructure mapping
    const allIps = new Set();
    resolved.forEach(r => r.ips.forEach(ip => allIps.add(ip)));

    if (allIps.size > 0) {
        results.push({
            source: 'SubdomainEnum',
            type: 'infrastructure_ips',
            confidence: 0.9,
            data: {
                domain,
                uniqueIPs: [...allIps],
                ipCount: allIps.size,
                note: 'Unique IPs discovered across all subdomains',
            }
        });
    }

    return results;
}

module.exports = { subdomainEnum };
