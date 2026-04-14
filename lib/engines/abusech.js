const axios = require('axios');

const UA = 'OSINT-Deep-Scraper/10.0';
const delay = ms => new Promise(r => setTimeout(r, ms));

async function abusechSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'email') return [];
    const results = [];

    // 1. URLhaus — check if domain hosts malware
    if (queryType === 'domain') {
        try {
            const res = await axios.post('https://urlhaus-api.abuse.ch/v1/host/', `host=${encodeURIComponent(query)}`, {
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA },
                timeout: 10000,
            });

            if (res.data && res.data.query_status === 'is_host') {
                const urls = (res.data.urls || []).slice(0, 20);
                results.push({
                    source: 'AbuseCH',
                    type: 'urlhaus_host',
                    confidence: 0.95,
                    data: {
                        domain: query,
                        urlCount: res.data.url_count || urls.length,
                        firstSeen: res.data.firstseen,
                        tags: [...new Set(urls.flatMap(u => u.tags || []))],
                        threatTypes: [...new Set(urls.map(u => u.threat).filter(Boolean))],
                        malwareUrls: urls.map(u => ({
                            url: u.url,
                            status: u.url_status,
                            threat: u.threat,
                            dateAdded: u.date_added,
                            tags: u.tags,
                        })),
                        severity: 'CRITICAL',
                        warning: `🚨 Domain is KNOWN MALWARE HOST with ${res.data.url_count} malicious URL(s)!`,
                        link: `https://urlhaus.abuse.ch/host/${query}/`,
                    },
                });
            }
        } catch (e) { }

        await delay(1000);

        // 2. ThreatFox — check for IOCs associated with this domain
        try {
            const res = await axios.post('https://threatfox-api.abuse.ch/api/v1/', JSON.stringify({
                query: 'search_ioc',
                search_term: query,
            }), {
                headers: { 'Content-Type': 'application/json', 'User-Agent': UA },
                timeout: 10000,
            });

            if (res.data && res.data.query_status === 'ok' && res.data.data) {
                const iocs = res.data.data.slice(0, 20);
                results.push({
                    source: 'AbuseCH',
                    type: 'threatfox_iocs',
                    confidence: 0.95,
                    data: {
                        domain: query,
                        totalIOCs: iocs.length,
                        iocs: iocs.map(i => ({
                            ioc: i.ioc,
                            iocType: i.ioc_type,
                            threatType: i.threat_type,
                            malware: i.malware,
                            malwareAlias: i.malware_alias,
                            confidence: i.confidence_level,
                            firstSeen: i.first_seen_utc,
                            tags: i.tags,
                            reporter: i.reporter,
                        })),
                        malwareFamilies: [...new Set(iocs.map(i => i.malware).filter(Boolean))],
                        severity: 'CRITICAL',
                        warning: `🦠 ${iocs.length} threat indicator(s) associated with this domain!`,
                        link: `https://threatfox.abuse.ch/browse.php?search=ioc%3A${query}`,
                    },
                });
            }
        } catch (e) { }

        await delay(1000);

        // 3. MalwareBazaar — check for malware samples communicating with this domain
        try {
            const res = await axios.post('https://mb-api.abuse.ch/api/v1/', `query=get_taginfo&tag=${encodeURIComponent(query)}`, {
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA },
                timeout: 10000,
            });

            if (res.data && res.data.query_status === 'ok' && res.data.data) {
                const samples = res.data.data.slice(0, 10);
                results.push({
                    source: 'AbuseCH',
                    type: 'malwarebazaar_samples',
                    confidence: 0.9,
                    data: {
                        domain: query,
                        totalSamples: samples.length,
                        samples: samples.map(s => ({
                            sha256: s.sha256_hash,
                            fileType: s.file_type,
                            fileSize: s.file_size,
                            signature: s.signature,
                            tags: s.tags,
                            firstSeen: s.first_seen,
                        })),
                        severity: 'CRITICAL',
                        warning: `🔬 ${samples.length} malware sample(s) tagged with this domain!`,
                        link: 'https://bazaar.abuse.ch/',
                    },
                });
            }
        } catch (e) { }
    }

    // 4. Search by tag for email-based queries
    if (queryType === 'email') {
        const emailDomain = query.split('@')[1];
        if (emailDomain) {
            try {
                const res = await axios.post('https://urlhaus-api.abuse.ch/v1/host/', `host=${encodeURIComponent(emailDomain)}`, {
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA },
                    timeout: 10000,
                });
                if (res.data && res.data.query_status === 'is_host') {
                    results.push({
                        source: 'AbuseCH',
                        type: 'email_domain_malware',
                        confidence: 0.7,
                        data: {
                            email: query,
                            emailDomain,
                            urlCount: res.data.url_count,
                            severity: 'HIGH',
                            warning: `Email domain ${emailDomain} is a known malware host`,
                            link: `https://urlhaus.abuse.ch/host/${emailDomain}/`,
                        },
                    });
                }
            } catch (e) { }
        }
    }

    return results;
}

module.exports = { abusechSearch };
