const axios = require('axios');
const cheerio = require('cheerio');
const { getApiKey } = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

async function censysSearch(query, queryType) {
    const results = [];
    if (queryType !== 'domain' && queryType !== 'ip') return results;

    const target = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const apiKey = getApiKey('censys');
    const apiSecret = getApiKey('censys') ? require('../configManager').getApiSecret('censys') : null;

    // 1. Try Censys API if keys available
    if (apiKey && apiSecret) {
        try {
            // Search hosts
            const hostResponse = await axios.post('https://search.censys.io/api/v2/hosts/search', {
                q: target,
                per_page: 25,
            }, {
                auth: { username: apiKey, password: apiSecret },
                timeout: 15000,
                headers: { 'Accept': 'application/json' },
            });

            if (hostResponse.data && hostResponse.data.result && hostResponse.data.result.hits) {
                const hits = hostResponse.data.result.hits;
                hits.forEach(hit => {
                    results.push({
                        source: 'Censys',
                        type: 'exposed_host',
                        confidence: 0.95,
                        data: {
                            ip: hit.ip,
                            domain: target,
                            services: (hit.services || []).map(s => ({
                                port: s.port,
                                serviceName: s.service_name,
                                transportProtocol: s.transport_protocol,
                            })),
                            operatingSystem: hit.operating_system ? hit.operating_system.product : 'Unknown',
                            location: hit.location ? `${hit.location.city || ''}, ${hit.location.country || ''}` : 'Unknown',
                            lastUpdated: hit.last_updated_at,
                            link: `https://search.censys.io/hosts/${hit.ip}`,
                            severity: (hit.services || []).length > 5 ? 'HIGH' : 'MEDIUM',
                        }
                    });
                });
            }

            // Search certificates if domain
            if (queryType === 'domain') {
                const certResponse = await axios.post('https://search.censys.io/api/v2/certificates/search', {
                    q: target,
                    per_page: 10,
                }, {
                    auth: { username: apiKey, password: apiSecret },
                    timeout: 15000,
                    headers: { 'Accept': 'application/json' },
                });

                if (certResponse.data && certResponse.data.result && certResponse.data.result.hits) {
                    const certs = certResponse.data.result.hits;
                    results.push({
                        source: 'Censys',
                        type: 'certificates',
                        confidence: 0.9,
                        data: {
                            domain: target,
                            certificateCount: certs.length,
                            certificates: certs.slice(0, 10).map(c => ({
                                fingerprint: c.fingerprint_sha256,
                                issuer: c.issuer_dn,
                                subject: c.subject_dn,
                                names: c.names,
                                notBefore: c.not_before,
                                notAfter: c.not_after,
                                link: `https://search.censys.io/certificates/${c.fingerprint_sha256}`,
                            })),
                            link: `https://search.censys.io/search?resource=certificates&q=${encodeURIComponent(target)}`,
                        }
                    });
                }
            }
            return results; // Return early if API succeeds
        } catch (err) {
            results.push({
                source: 'Censys',
                type: 'api_error',
                confidence: 0,
                data: { error: err.message, note: 'Check your Censys API credentials in Settings' }
            });
        }
    }

    // 2. Fallback: Parse public HTML if no keys (requires faking browser)
    try {
        const publicUrl = `https://search.censys.io/search?resource=hosts&sort=RELEVANCE&per_page=25&virtual_hosts=EXCLUDE&q=${encodeURIComponent(target)}`;
        const response = await axios.get(publicUrl, {
            headers: {
                'User-Agent': UA,
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                'Sec-Fetch-Dest': 'document',
                'Sec-Fetch-Mode': 'navigate',
                'Sec-Fetch-Site': 'none'
            },
            timeout: 20000,
        });

        const $ = cheerio.load(response.data);
        const hostHits = [];

        // Censys UI currently renders results in <SearchResult> components or classes containing `SearchResult`
        $('.SearchResult').each((i, el) => {
            if (i >= 15) return;
            const ipStr = $(el).find('a').first().text().trim();
            const ports = [];
            $(el).find('.Services__port').each((j, pEl) => {
                ports.push($(pEl).text().trim());
            });
            const location = $(el).find('.Location__city').text().trim() || 'Unknown';

            if (ipStr && ipStr.match(/(\d+\.\d+\.\d+\.\d+|[a-f0-9:]+)/i)) {
                hostHits.push({
                    ip: ipStr,
                    ports: ports.length ? ports : ['Unknown'],
                    location
                });
            }
        });

        if (hostHits.length > 0) {
            hostHits.forEach(hit => {
                results.push({
                    source: 'Censys',
                    type: 'exposed_host',
                    confidence: 0.75, // Lower confidence for scraping
                    data: {
                        ip: hit.ip,
                        target,
                        services: hit.ports.map(p => ({ port: p })),
                        location: hit.location,
                        link: `https://search.censys.io/hosts/${hit.ip}`,
                        severity: hit.ports.length > 4 ? 'HIGH' : 'MEDIUM',
                    }
                });
            });
        } else {
            // Attempt Google Dork fallback if public HTML fails
            const dork = `site:search.censys.io/hosts "${target}"`;
            const gUrl = `https://www.google.com/search?q=${encodeURIComponent(dork)}`;
            const gRes = await axios.get(gUrl, { headers: { 'User-Agent': UA }, timeout: 10000 });
            const g$ = cheerio.load(gRes.data);

            g$('div.g').each((i, el) => {
                const link = g$(el).find('a').first().attr('href') || '';
                const title = g$(el).find('h3').first().text().trim();

                const ipMatch = title.match(/(\d+\.\d+\.\d+\.\d+)/);
                if (ipMatch && link.includes('search.censys.io/hosts')) {
                    results.push({
                        source: 'Censys',
                        type: 'exposed_host',
                        confidence: 0.6,
                        data: {
                            ip: ipMatch[1],
                            target,
                            link,
                            severity: 'MEDIUM'
                        }
                    });
                }
            });
        }

    } catch (err) {
        // Silently catch scraping blocks
    }

    return results;
}

module.exports = { censysSearch };
