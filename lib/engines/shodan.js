const axios = require('axios');
const cheerio = require('cheerio');
const { getApiKey } = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

async function shodanSearch(query, queryType) {
    const results = [];
    if (queryType !== 'domain') return results;

    const domain = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const apiKey = getApiKey('shodan');

    // 1. Shodan API (if key available)
    if (apiKey) {
        // DNS lookup first
        try {
            const dnsResponse = await axios.get(`https://api.shodan.io/dns/resolve?hostnames=${encodeURIComponent(domain)}&key=${apiKey}`, {
                timeout: 10000,
            });

            const ips = Object.values(dnsResponse.data || {}).filter(Boolean);

            for (const ip of ips.slice(0, 3)) {
                try {
                    const hostResponse = await axios.get(`https://api.shodan.io/shodan/host/${ip}?key=${apiKey}`, {
                        timeout: 15000,
                    });

                    const d = hostResponse.data;
                    results.push({
                        source: 'Shodan',
                        type: 'host_scan',
                        confidence: 0.95,
                        data: {
                            ip,
                            domain,
                            organization: d.org || 'N/A',
                            isp: d.isp || 'N/A',
                            os: d.os || 'Unknown',
                            ports: d.ports || [],
                            hostnames: d.hostnames || [],
                            country: d.country_name || 'N/A',
                            city: d.city || 'N/A',
                            vulns: d.vulns || [],
                            lastUpdate: d.last_update,
                            totalServices: (d.data || []).length,
                            services: (d.data || []).slice(0, 15).map(s => ({
                                port: s.port,
                                transport: s.transport,
                                product: s.product || '',
                                version: s.version || '',
                                banner: (s.data || '').substring(0, 200),
                                module: s._shodan ? s._shodan.module : '',
                            })),
                            link: `https://www.shodan.io/host/${ip}`,
                            severity: (d.vulns && d.vulns.length > 0) ? 'CRITICAL' :
                                (d.ports && d.ports.length > 10) ? 'HIGH' : 'MEDIUM',
                        }
                    });

                    // Extract vulnerabilities
                    if (d.vulns && d.vulns.length > 0) {
                        results.push({
                            source: 'Shodan',
                            type: 'vulnerabilities',
                            confidence: 0.95,
                            data: {
                                ip,
                                domain,
                                vulnCount: d.vulns.length,
                                cves: d.vulns.slice(0, 20),
                                severity: 'CRITICAL',
                                note: `${d.vulns.length} known vulnerabilities detected`,
                                link: `https://www.shodan.io/host/${ip}`,
                            }
                        });
                    }
                } catch (err) {
                    // Host might not be in Shodan
                }
            }

            // Shodan search query
            try {
                const searchResponse = await axios.get(`https://api.shodan.io/shodan/host/search?key=${apiKey}&query=hostname:${encodeURIComponent(domain)}&page=1`, {
                    timeout: 15000,
                });

                if (searchResponse.data && searchResponse.data.matches) {
                    const uniqueIPs = new Set();
                    searchResponse.data.matches.forEach(match => {
                        if (!uniqueIPs.has(match.ip_str)) {
                            uniqueIPs.add(match.ip_str);
                            results.push({
                                source: 'Shodan',
                                type: 'search_result',
                                confidence: 0.85,
                                data: {
                                    ip: match.ip_str,
                                    port: match.port,
                                    hostnames: match.hostnames,
                                    org: match.org,
                                    product: match.product || '',
                                    version: match.version || '',
                                    os: match.os || '',
                                    banner: (match.data || '').substring(0, 300),
                                    link: `https://www.shodan.io/host/${match.ip_str}`,
                                    severity: 'MEDIUM',
                                }
                            });
                        }
                    });
                }
            } catch (err) { }

        } catch (err) {
            results.push({
                source: 'Shodan',
                type: 'api_error',
                confidence: 0,
                data: { error: err.message, note: 'Check your Shodan API key in Settings' }
            });
        }
    }

    // 2. Google-based Shodan search (always, no API needed)
    const shodanDorks = [
        `site:shodan.io "${domain}"`,
        `site:shodan.io "${domain}" port OR open OR exposed`,
        `"${domain}" shodan vulnerability OR CVE`,
    ];

    for (const dork of shodanDorks) {
        try {
            await new Promise(r => setTimeout(r, 2000 + Math.random() * 2000));
            const url = `https://www.google.com/search?q=${encodeURIComponent(dork)}&num=10`;
            const response = await axios.get(url, {
                headers: { 'User-Agent': UA }, timeout: 15000,
            });
            const $ = cheerio.load(response.data);
            $('div.g').each((i, el) => {
                if (i >= 4) return;
                const title = $(el).find('h3').first().text().trim();
                const link = $(el).find('a').first().attr('href');
                const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();
                if (title && link && !link.startsWith('/search')) {
                    const cleanLink = link.startsWith('/url?q=') ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0]) : link;
                    results.push({
                        source: 'Shodan',
                        type: 'shodan_mention',
                        confidence: 0.65,
                        data: { domain, title, url: cleanLink, snippet: snippet.substring(0, 400), severity: 'MEDIUM', link: cleanLink }
                    });
                }
            });
        } catch (err) { }
    }

    return results;
}

module.exports = { shodanSearch };
