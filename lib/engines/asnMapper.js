const axios = require('axios');
const cheerio = require('cheerio');
const dns = require('dns').promises;

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 500));

async function asnMapperSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    // 1. Resolve domain to IP
    let targetIP;
    try {
        const addresses = await dns.resolve4(query);
        targetIP = addresses[0];
    } catch (e) {
        return [];
    }

    if (!targetIP) return [];

    // 2. Get ASN info via ip-api (free, no key needed)
    let asnData;
    try {
        const res = await axios.get(`http://ip-api.com/json/${targetIP}?fields=status,message,country,regionName,city,zip,lat,lon,isp,org,as,asname,query`, {
            timeout: 8000,
        });
        if (res.data && res.data.status === 'success') {
            asnData = res.data;
            results.push({
                source: 'ASNMapper',
                type: 'asn_info',
                confidence: 0.95,
                data: {
                    ip: targetIP,
                    asn: asnData.as,
                    asnName: asnData.asname,
                    isp: asnData.isp,
                    org: asnData.org,
                    country: asnData.country,
                    region: asnData.regionName,
                    city: asnData.city,
                    lat: asnData.lat,
                    lon: asnData.lon,
                    severity: 'INFO',
                },
            });
        }
    } catch (e) { }

    if (!asnData || !asnData.as) return results;

    // Extract ASN number
    const asnMatch = asnData.as.match(/AS(\d+)/);
    if (!asnMatch) return results;
    const asnNumber = asnMatch[1];

    await delay(1000);

    // 3. Get IP prefixes for this ASN via RIPEstat
    try {
        const res = await axios.get(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${asnNumber}`, {
            timeout: 12000,
        });
        if (res.data && res.data.data && res.data.data.prefixes) {
            const prefixes = res.data.data.prefixes.slice(0, 100);
            results.push({
                source: 'ASNMapper',
                type: 'asn_prefixes',
                confidence: 0.9,
                data: {
                    asn: `AS${asnNumber}`,
                    asnName: asnData.asname,
                    totalPrefixes: res.data.data.prefixes.length,
                    prefixes: prefixes.map(p => ({
                        prefix: p.prefix,
                        timelines: (p.timelines || []).map(t => ({
                            starttime: t.starttime,
                            endtime: t.endtime,
                        })),
                    })),
                    severity: 'MEDIUM',
                    link: `https://stat.ripe.net/AS${asnNumber}`,
                },
            });
        }
    } catch (e) { }

    await delay(1000);

    // 4. Get peers and neighbors via RIPEstat
    try {
        const res = await axios.get(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${asnNumber}`, {
            timeout: 12000,
        });
        if (res.data && res.data.data && res.data.data.neighbours) {
            const neighbours = res.data.data.neighbours.slice(0, 30);
            results.push({
                source: 'ASNMapper',
                type: 'asn_neighbors',
                confidence: 0.8,
                data: {
                    asn: `AS${asnNumber}`,
                    totalNeighbors: res.data.data.neighbours.length,
                    neighbors: neighbours.map(n => ({
                        asn: n.asn,
                        type: n.type,
                        power: n.power,
                    })),
                    severity: 'INFO',
                },
            });
        }
    } catch (e) { }

    await delay(1000);

    // 5. Reverse DNS on some IPs in the ASN prefixes
    const prefixResult = results.find(r => r.type === 'asn_prefixes');
    if (prefixResult && prefixResult.data.prefixes.length > 0) {
        const hostsFound = [];
        for (const prefix of prefixResult.data.prefixes.slice(0, 5)) {
            // Get first IP from prefix
            const baseIP = prefix.prefix.split('/')[0];
            const parts = baseIP.split('.');
            // Check a few IPs in this range
            for (let i = 1; i <= 5; i++) {
                const checkIP = `${parts[0]}.${parts[1]}.${parts[2]}.${i}`;
                try {
                    const hostnames = await dns.reverse(checkIP);
                    if (hostnames && hostnames.length) {
                        hostsFound.push({ ip: checkIP, hostnames, prefix: prefix.prefix });
                    }
                } catch (e) { }
            }
        }

        if (hostsFound.length > 0) {
            results.push({
                source: 'ASNMapper',
                type: 'reverse_dns_hosts',
                confidence: 0.85,
                data: {
                    asn: `AS${asnNumber}`,
                    hostsFound: hostsFound.length,
                    hosts: hostsFound.map(h => ({
                        ip: h.ip,
                        hostnames: h.hostnames,
                        prefix: h.prefix,
                    })),
                    severity: 'MEDIUM',
                },
            });
        }
    }

    // Summary
    results.unshift({
        source: 'ASNMapper',
        type: 'asn_summary',
        confidence: 0.9,
        data: {
            domain: query,
            ip: targetIP,
            asn: `AS${asnNumber}`,
            asnName: asnData.asname,
            isp: asnData.isp,
            org: asnData.org,
            country: asnData.country,
            totalPrefixes: prefixResult?.data.totalPrefixes || 0,
            totalNeighbors: results.find(r => r.type === 'asn_neighbors')?.data.totalNeighbors || 0,
            severity: 'INFO',
            link: `https://bgp.he.net/AS${asnNumber}`,
        },
    });

    return results;
}

module.exports = { asnMapperSearch };
