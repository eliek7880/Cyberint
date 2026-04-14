const axios = require('axios');

async function ipGeoLookup(query, queryType) {
    const results = [];

    if (queryType !== 'domain') return results;

    const domain = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');

    // Resolve domain to IP first
    const dns = require('dns').promises;
    let ips = [];
    try {
        ips = await dns.resolve4(domain);
    } catch (err) {
        return results;
    }

    for (const ip of ips.slice(0, 3)) {
        // 1. ip-api.com (free, no key needed)
        try {
            const response = await axios.get(`http://ip-api.com/json/${ip}?fields=status,message,continent,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query`, {
                timeout: 10000,
            });

            if (response.data.status === 'success') {
                const d = response.data;
                results.push({
                    source: 'IPGeo',
                    type: 'geolocation',
                    confidence: 0.9,
                    data: {
                        ip,
                        domain,
                        continent: d.continent,
                        country: d.country,
                        countryCode: d.countryCode,
                        region: d.regionName,
                        city: d.city,
                        zipCode: d.zip,
                        latitude: d.lat,
                        longitude: d.lon,
                        timezone: d.timezone,
                        isp: d.isp,
                        organization: d.org,
                        asn: d.as,
                        asnName: d.asname,
                        reverseDns: d.reverse,
                        isMobile: d.mobile,
                        isProxy: d.proxy,
                        isHosting: d.hosting,
                        riskIndicators: [
                            d.proxy ? '⚠️ PROXY/VPN detected' : null,
                            d.hosting ? '🏢 Hosting/Datacenter IP' : null,
                            d.mobile ? '📱 Mobile network' : null,
                        ].filter(Boolean),
                    }
                });
            }
        } catch (err) {
            results.push({
                source: 'IPGeo',
                type: 'geo_error',
                confidence: 0,
                data: { ip, error: err.message }
            });
        }

        // 2. BGP/ASN info via bgp.he.net-style lookup
        try {
            const asnResponse = await axios.get(`https://ipinfo.io/${ip}/json`, {
                timeout: 10000,
                headers: { 'Accept': 'application/json' },
            });

            if (asnResponse.data) {
                const d = asnResponse.data;
                results.push({
                    source: 'IPGeo',
                    type: 'ip_details',
                    confidence: 0.85,
                    data: {
                        ip,
                        hostname: d.hostname || 'N/A',
                        city: d.city,
                        region: d.region,
                        country: d.country,
                        location: d.loc,
                        organization: d.org,
                        postal: d.postal,
                        timezone: d.timezone,
                    }
                });
            }
        } catch (err) {
            // Silent fail
        }

        await new Promise(r => setTimeout(r, 500));
    }

    return results;
}

module.exports = { ipGeoLookup };
