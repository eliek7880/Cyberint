const axios = require('axios');
const dns = require('dns').promises;

const UA = 'OSINT-Deep-Scraper/1.0';
const delay = ms => new Promise(r => setTimeout(r, ms));

async function bgpViewSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];
    const results = [];

    let targetIP = query;
    if (queryType === 'domain') {
        try {
            const addresses = await dns.resolve4(query);
            targetIP = addresses[0];
        } catch (e) {
            return [];
        }
    }

    if (!targetIP) return [];

    let asn;
    try {
        const ipRes = await axios.get(`https://api.bgpview.io/ip/${targetIP}`, {
            headers: { 'User-Agent': UA },
            timeout: 10000
        });

        if (ipRes.data && ipRes.data.status === 'ok') {
            const data = ipRes.data.data;
            if (data.prefixes && data.prefixes.length > 0) {
                // Take the most specific prefix
                const prefix = data.prefixes[0];
                asn = prefix.asn.asn;
                results.push({
                    source: 'BGPView',
                    type: 'bgp_ip_info',
                    confidence: 0.95,
                    data: {
                        ip: targetIP,
                        rir: data.rir_allocation ? data.rir_allocation.rir_name : 'Unknown',
                        prefix: prefix.prefix,
                        asn: `AS${asn}`,
                        asnName: prefix.asn.name,
                        asnDescription: prefix.asn.description,
                        severity: 'INFO'
                    }
                });
            }
        }
    } catch (e) {
        // Silently fail if API is unreachable
    }

    if (!asn) return results;
    await delay(1000);

    try {
        const asnRes = await axios.get(`https://api.bgpview.io/asn/${asn}`, {
            headers: { 'User-Agent': UA },
            timeout: 10000
        });

        if (asnRes.data && asnRes.data.status === 'ok') {
            const data = asnRes.data.data;
            results.push({
                source: 'BGPView',
                type: 'bgp_asn_details',
                confidence: 0.95,
                data: {
                    asn: `AS${asn}`,
                    name: data.name,
                    description: data.description_short,
                    country: data.country_code,
                    website: data.website,
                    email: data.email_contacts ? data.email_contacts.join(', ') : null,
                    abuseEmail: data.abuse_contacts ? data.abuse_contacts.join(', ') : null,
                    totalIpv4Prefixes: data.ipv4_prefixes_active,
                    totalIpv6Prefixes: data.ipv6_prefixes_active,
                    severity: 'INFO'
                }
            });
        }
    } catch (e) { }

    await delay(1000);

    try {
        const peersRes = await axios.get(`https://api.bgpview.io/asn/${asn}/peers`, {
            headers: { 'User-Agent': UA },
            timeout: 10000
        });

        if (peersRes.data && peersRes.data.status === 'ok') {
            const ipv4Peers = peersRes.data.data.ipv4_peers || [];
            results.push({
                source: 'BGPView',
                type: 'bgp_peers',
                confidence: 0.85,
                data: {
                    asn: `AS${asn}`,
                    totalPeers: ipv4Peers.length,
                    topPeers: ipv4Peers.slice(0, 10).map(p => ({
                        asn: `AS${p.asn}`,
                        name: p.name,
                        country: p.country_code
                    })),
                    severity: 'INFO'
                }
            });
        }
    } catch (e) { }

    return results;
}

module.exports = { bgpViewSearch };
