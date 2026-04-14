const axios = require('axios');

async function certTransparencySearch(query, queryType) {
    const results = [];

    if (queryType !== 'domain' && queryType !== 'company') return results;

    const domain = queryType === 'company' ? `${query.toLowerCase().replace(/\s+/g, '')}.com` : query;

    try {
        const res = await axios.get(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
            timeout: 20000, headers: { 'Accept': 'application/json' }, validateStatus: s => s < 500,
        });

        if (res.status === 200 && Array.isArray(res.data)) {
            const certs = res.data;

            // Extract unique subdomains from certificate common_name and name_value
            const subdomains = new Set();
            const certDetails = [];
            const issuers = new Set();
            const orgs = new Set();

            certs.forEach(cert => {
                // Extract subdomains
                const names = (cert.name_value || '').split('\n');
                names.forEach(n => {
                    const clean = n.trim().toLowerCase().replace(/^\*\./, '');
                    if (clean && clean.includes(domain.toLowerCase()) && clean !== domain.toLowerCase()) {
                        subdomains.add(clean);
                    }
                });
                const cn = (cert.common_name || '').toLowerCase().replace(/^\*\./, '');
                if (cn && cn.includes(domain.toLowerCase())) subdomains.add(cn);

                // Track issuers and orgs
                if (cert.issuer_name) {
                    const issuerMatch = cert.issuer_name.match(/O=([^,]+)/);
                    if (issuerMatch) issuers.add(issuerMatch[1].trim());
                }
                if (cert.name_value) {
                    const parts = cert.name_value.split('\n').map(n => n.trim()).filter(Boolean);
                    parts.forEach(p => { if (!p.includes('*') && p !== domain) orgs.add(p); });
                }

                // Keep cert details (latest 20)
                if (certDetails.length < 20) {
                    certDetails.push({
                        id: cert.id,
                        commonName: cert.common_name,
                        nameValue: cert.name_value,
                        issuer: cert.issuer_name ? cert.issuer_name.substring(0, 100) : 'N/A',
                        notBefore: cert.not_before,
                        notAfter: cert.not_after,
                        serialNumber: cert.serial_number,
                        link: `https://crt.sh/?id=${cert.id}`,
                    });
                }
            });

            // Main cert transparency result
            results.push({
                source: 'CertTransparency',
                type: 'cert_summary',
                confidence: 0.95,
                data: {
                    domain,
                    totalCertificates: certs.length,
                    uniqueSubdomains: subdomains.size,
                    subdomainList: [...subdomains].sort().slice(0, 100),
                    certificateAuthorities: [...issuers].slice(0, 10),
                    latestCerts: certDetails.slice(0, 10),
                    oldestCert: certs.length > 0 ? certs[certs.length - 1].not_before : 'N/A',
                    newestCert: certs.length > 0 ? certs[0].not_before : 'N/A',
                    link: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
                    severity: subdomains.size > 50 ? 'HIGH' : subdomains.size > 10 ? 'MEDIUM' : 'LOW',
                }
            });

            // Flag interesting subdomains (staging, dev, admin, internal, vpn, etc.)
            const interestingPatterns = [
                'admin', 'dev', 'staging', 'test', 'internal', 'vpn', 'mail', 'remote',
                'api', 'db', 'database', 'backup', 'git', 'jenkins', 'ci', 'cd',
                'monitoring', 'grafana', 'kibana', 'elastic', 'prometheus',
                'phpmyadmin', 'webmail', 'portal', 'dashboard', 'console',
                'uat', 'qa', 'preprod', 'pre-prod', 'sandbox', 'demo',
                'ftp', 'sftp', 'ssh', 'rdp', 'jira', 'confluence', 'wiki',
            ];

            const interesting = [...subdomains].filter(sub =>
                interestingPatterns.some(p => sub.includes(p))
            );

            if (interesting.length > 0) {
                results.push({
                    source: 'CertTransparency',
                    type: 'interesting_subdomains',
                    confidence: 0.8,
                    data: {
                        domain,
                        subdomains: interesting.sort(),
                        count: interesting.length,
                        note: 'These subdomains suggest internal services, dev/staging environments, or admin panels that may be exposed',
                        severity: interesting.length > 10 ? 'HIGH' : 'MEDIUM',
                        link: `https://crt.sh/?q=%25.${encodeURIComponent(domain)}`,
                    }
                });
            }
        }
    } catch (err) {
        results.push({
            source: 'CertTransparency',
            type: 'cert_check',
            confidence: 0.3,
            data: { domain, status: 'crt.sh lookup failed (may be rate-limited)', error: err.message }
        });
    }

    return results;
}

module.exports = { certTransparencySearch };
