const dns = require('dns').promises;
const axios = require('axios');

// Fingerprints for vulnerable services — CNAME targets + expected error responses
const TAKEOVER_FINGERPRINTS = [
    { service: 'GitHub Pages', cnames: ['github.io', 'github.map.fastly.net'], fingerprint: 'There isn\'t a GitHub Pages site here' },
    { service: 'Heroku', cnames: ['herokuapp.com', 'herokussl.com', 'herokudns.com'], fingerprint: 'No such app' },
    { service: 'AWS S3', cnames: ['s3.amazonaws.com', 's3-website', '.s3.'], fingerprint: 'NoSuchBucket' },
    { service: 'AWS Elastic Beanstalk', cnames: ['elasticbeanstalk.com'], fingerprint: '' },
    { service: 'Shopify', cnames: ['myshopify.com', 'shops.myshopify.com'], fingerprint: 'Sorry, this shop is currently unavailable' },
    { service: 'Fastly', cnames: ['fastly.net'], fingerprint: 'Fastly error: unknown domain' },
    { service: 'Pantheon', cnames: ['pantheonsite.io'], fingerprint: '404 error unknown site' },
    { service: 'Tumblr', cnames: ['domains.tumblr.com'], fingerprint: 'There\'s nothing here' },
    { service: 'WordPress.com', cnames: ['wordpress.com'], fingerprint: 'Do you want to register' },
    { service: 'Surge.sh', cnames: ['surge.sh'], fingerprint: 'project not found' },
    { service: 'Zendesk', cnames: ['zendesk.com'], fingerprint: 'Help Center Closed' },
    { service: 'Readme.io', cnames: ['readme.io'], fingerprint: 'Project doesnt exist' },
    { service: 'Ghost', cnames: ['ghost.io'], fingerprint: 'The thing you were looking for is no longer here' },
    { service: 'Cargo', cnames: ['cargocollective.com'], fingerprint: '404 Not Found' },
    { service: 'Fly.io', cnames: ['fly.dev', 'edgeapp.net'], fingerprint: '' },
    { service: 'Netlify', cnames: ['netlify.app', 'netlify.com'], fingerprint: 'Not Found - Request ID' },
    { service: 'Vercel', cnames: ['vercel.app', 'now.sh'], fingerprint: 'The deployment could not be found' },
    { service: 'Azure', cnames: ['azurewebsites.net', 'cloudapp.azure.com', 'azurefd.net', 'blob.core.windows.net', 'trafficmanager.net'], fingerprint: '' },
    { service: 'Bitbucket', cnames: ['bitbucket.io'], fingerprint: 'Repository not found' },
    { service: 'Unbounce', cnames: ['unbouncepages.com'], fingerprint: 'The requested URL was not found' },
    { service: 'HubSpot', cnames: ['hubspot.net', 'hs-sites.com'], fingerprint: '' },
    { service: 'Tilda', cnames: ['tilda.ws'], fingerprint: 'Please renew your subscription' },
    { service: 'Webflow', cnames: ['proxy-ssl.webflow.com', 'proxy.webflow.com'], fingerprint: 'The page you are looking for doesn\'t exist' },
    { service: 'Agile CRM', cnames: ['agilecrm.com'], fingerprint: 'Sorry, this page is no longer available' },
    { service: 'Airee.ru', cnames: ['cdn.airee.ru'], fingerprint: '' },
    { service: 'Anima', cnames: ['animaapp.io'], fingerprint: 'If this is your website and you\'ve just created it' },
    { service: 'Canny', cnames: ['canny.io'], fingerprint: 'Company Not Found' },
    { service: 'Gemfury', cnames: ['furyns.com'], fingerprint: '404: This page could not be found' },
    { service: 'Gitbook', cnames: ['gitbook.io'], fingerprint: '' },
    { service: 'Landingi', cnames: ['cname.landingi.com'], fingerprint: '' },
    { service: 'LaunchRock', cnames: ['launchrock.com'], fingerprint: 'It looks like you may have taken a wrong turn somewhere' },
    { service: 'Ngrok', cnames: ['ngrok.io'], fingerprint: 'Tunnel not found' },
    { service: 'SmartJobBoard', cnames: ['smartjobboard.com'], fingerprint: 'This job board website is either expired' },
    { service: 'Strikingly', cnames: ['s.strikinglydns.com'], fingerprint: 'But if you\'re looking to build your own website' },
    { service: 'Tave', cnames: ['clientaccess.tave.com'], fingerprint: '' },
    { service: 'Teamwork', cnames: ['teamwork.com'], fingerprint: 'Oops - We didn\'t find your site' },
    { service: 'Uberflip', cnames: ['read.uberflip.com'], fingerprint: 'Non-hub account' },
    { service: 'UserVoice', cnames: ['uservoice.com'], fingerprint: 'This UserVoice subdomain is currently available!' },
    { service: 'Wix', cnames: ['wixdns.net'], fingerprint: 'Error ConnectYourDomain' },
];

async function getCNAME(subdomain) {
    try {
        const records = await dns.resolveCname(subdomain);
        return records;
    } catch {
        return [];
    }
}

async function checkNXDOMAIN(subdomain) {
    try {
        await dns.resolve4(subdomain);
        return false; // resolves — not dangling
    } catch (e) {
        return e.code === 'ENOTFOUND' || e.code === 'SERVFAIL';
    }
}

async function checkHTTPFingerprint(subdomain, fingerprint) {
    if (!fingerprint) return false;
    try {
        const res = await axios.get(`http://${subdomain}`, {
            timeout: 8000,
            validateStatus: () => true,
            maxRedirects: 3,
            headers: { 'User-Agent': 'Mozilla/5.0 OSINT-Scanner/1.0' },
        });
        const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
        return body.includes(fingerprint);
    } catch {
        return false;
    }
}

async function subdomainTakeoverSearch(query, queryType) {
    if (queryType !== 'domain') return [];

    const results = [];
    const domain = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');

    // Discover subdomains via crt.sh (enhanced cert transparency)
    let subdomains = new Set();
    try {
        const res = await axios.get(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
            timeout: 15000,
            headers: { 'User-Agent': 'Mozilla/5.0' },
        });
        if (Array.isArray(res.data)) {
            res.data.forEach(cert => {
                const names = (cert.name_value || '').split('\n');
                names.forEach(n => {
                    n = n.trim().replace(/^\*\./, '');
                    if (n.endsWith(domain) && n !== domain && !n.includes('*')) {
                        subdomains.add(n.toLowerCase());
                    }
                });
            });
        }
    } catch { /* continue with whatever we have */ }

    // Also add common prefixes
    const prefixes = ['www', 'mail', 'admin', 'staging', 'dev', 'test', 'api', 'app', 'blog', 'cdn', 'docs', 'portal', 'vpn', 'ns1', 'ns2', 'ftp', 'shop', 'store', 'beta', 'demo', 'git', 'ci', 'jenkins', 'jira', 'grafana', 'monitor', 'status', 'help', 'support'];
    prefixes.forEach(p => subdomains.add(`${p}.${domain}`));

    // Limit to prevent abuse
    const subList = [...subdomains].slice(0, 100);
    let checked = 0;
    let vulnerable = 0;

    // Check each subdomain for takeover
    const batchSize = 10;
    for (let i = 0; i < subList.length; i += batchSize) {
        const batch = subList.slice(i, i + batchSize);
        await Promise.allSettled(batch.map(async (sub) => {
            checked++;
            const cnames = await getCNAME(sub);
            if (cnames.length === 0) return;

            for (const cname of cnames) {
                const cnLower = cname.toLowerCase();
                for (const fp of TAKEOVER_FINGERPRINTS) {
                    const matchesCname = fp.cnames.some(c => cnLower.includes(c));
                    if (!matchesCname) continue;

                    // Check if CNAME target is dangling (NXDOMAIN) or returns error fingerprint
                    const isDangling = await checkNXDOMAIN(cname);
                    const matchesFingerprint = fp.fingerprint ? await checkHTTPFingerprint(sub, fp.fingerprint) : false;

                    if (isDangling || matchesFingerprint) {
                        vulnerable++;
                        results.push({
                            source: 'SubdomainTakeover',
                            type: 'subdomain_takeover_vulnerable',
                            confidence: isDangling ? 0.95 : 0.75,
                            data: {
                                subdomain: sub,
                                cname: cname,
                                service: fp.service,
                                isDangling,
                                matchesFingerprint,
                                severity: 'CRITICAL',
                                description: `${sub} has a CNAME pointing to ${cname} (${fp.service}) which ${isDangling ? 'does not resolve (NXDOMAIN)' : 'returns an error page'}. This subdomain may be vulnerable to takeover.`,
                                remediation: `Remove the DNS CNAME record for ${sub} or reclaim the ${fp.service} resource at ${cname}.`,
                            },
                        });
                    }
                }
            }
        }));
    }

    // Add summary
    results.push({
        source: 'SubdomainTakeover',
        type: 'subdomain_takeover_summary',
        confidence: 1.0,
        data: {
            totalChecked: checked,
            totalVulnerable: vulnerable,
            domain,
            severity: vulnerable > 0 ? 'CRITICAL' : 'INFO',
        },
    });

    return results;
}

module.exports = { subdomainTakeoverSearch };
