const dns = require('dns').promises;

async function dnsLookup(domain) {
    const results = [];
    const recordTypes = [
        { type: 'A', method: 'resolve4' },
        { type: 'AAAA', method: 'resolve6' },
        { type: 'MX', method: 'resolveMx' },
        { type: 'TXT', method: 'resolveTxt' },
        { type: 'NS', method: 'resolveNs' },
        { type: 'SOA', method: 'resolveSoa' },
        { type: 'CNAME', method: 'resolveCname' },
    ];

    for (const rec of recordTypes) {
        try {
            const data = await dns[rec.method](domain);
            results.push({
                source: 'DNS',
                type: `dns_${rec.type.toLowerCase()}`,
                confidence: 1.0,
                data: {
                    domain,
                    recordType: rec.type,
                    records: data
                }
            });
        } catch (err) {
            // Record type not found is normal, skip
            if (err.code !== 'ENODATA' && err.code !== 'ENOTFOUND') {
                results.push({
                    source: 'DNS',
                    type: `dns_${rec.type.toLowerCase()}_error`,
                    confidence: 0,
                    data: { domain, recordType: rec.type, error: err.message }
                });
            }
        }
    }

    // Reverse DNS if we have IPs
    const aRecords = results.filter(r => r.type === 'dns_a');
    if (aRecords.length > 0 && aRecords[0].data.records) {
        for (const ip of aRecords[0].data.records) {
            try {
                const hostnames = await dns.reverse(ip);
                results.push({
                    source: 'DNS',
                    type: 'dns_reverse',
                    confidence: 0.9,
                    data: { ip, hostnames }
                });
            } catch (err) {
                // Reverse DNS not available
            }
        }
    }

    return results;
}

module.exports = { dnsLookup };
