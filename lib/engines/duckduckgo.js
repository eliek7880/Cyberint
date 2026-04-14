const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// DuckDuckGo uses its own HTML search which is less aggressive with blocking
const DDG_BREACH_DORKS = {
    domain: [
        '"{query}" data breach OR leak OR dump',
        '"{query}" hacked database OR credentials',
        '"{query}" ransomware OR data exfiltration',
        '"{query}" paste site OR pastebin leak',
        '"{query}" dark web OR darknet OR onion',
        '"{query}" CVE vulnerability exploit',
        '"{query}" exposed database OR elasticsearch OR mongodb',
        '"{query}" S3 bucket exposed OR cloud misconfiguration',
        '"{query}" API key leaked OR secret exposed github',
        '"{query}" customer data stolen',
    ],
    email: [
        '"{query}" breach OR leak OR dump',
        '"{query}" pastebin OR paste',
        '"{query}" credentials exposed',
        '"{query}" darknet OR dark web',
        '"{query}" combolist OR password',
        '"{query}" databreach notification',
        '"{query}" phishing OR spam',
    ],
    name: [
        '"{query}" data breach OR exposed',
        '"{query}" leaked OR doxxed',
        '"{query}" personal information',
        '"{query}" dark web OR darknet',
    ],
    company: [
        '"{query}" data breach OR security incident',
        '"{query}" ransomware attack',
        '"{query}" hacked OR compromised',
        '"{query}" dark web threat actor',
        '"{query}" data leak class action',
        '"{query}" SEC breach notification',
        '"{query}" customer records exposed',
    ],
    phone: [
        '"{query}" breach OR leak',
        '"{query}" scam OR fraud OR spam',
        '"{query}" exposed database',
    ],
};

async function duckDuckGoSearch(query, queryType) {
    const results = [];
    const dorks = DDG_BREACH_DORKS[queryType] || DDG_BREACH_DORKS.domain;
    const startTime = Date.now();
    const MAX_ELAPSED = 100000; // 100s safety

    for (const dorkTemplate of dorks.slice(0, 8)) {
        if (Date.now() - startTime > MAX_ELAPSED) break;
        try {
            await new Promise(r => setTimeout(r, 500 + Math.random() * 1000));

            const searchQuery = dorkTemplate.replace(/\{query\}/g, query);
            const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(searchQuery)}`;

            const response = await axios.get(url, {
                headers: {
                    'User-Agent': UA,
                    'Accept': 'text/html,application/xhtml+xml',
                    'Accept-Language': 'en-US,en;q=0.9',
                },
                timeout: 8000,
            });

            const $ = cheerio.load(response.data);

            $('.result, .links_main').each((i, el) => {
                if (i >= 5) return;
                const titleEl = $(el).find('.result__title a, .result__a');
                const title = titleEl.text().trim();
                const href = titleEl.attr('href');
                const snippet = $(el).find('.result__snippet').text().trim();

                if (title && href) {
                    let cleanUrl = href;
                    if (href.includes('uddg=')) {
                        try {
                            cleanUrl = decodeURIComponent(href.split('uddg=')[1].split('&')[0]);
                        } catch (e) { cleanUrl = href; }
                    }

                    const text = (title + ' ' + snippet).toLowerCase();
                    let severity = 'INFO';
                    if (text.includes('password') || text.includes('credential') || text.includes('dump') || text.includes('combolist')) severity = 'CRITICAL';
                    else if (text.includes('breach') || text.includes('leak') || text.includes('hack') || text.includes('ransomware')) severity = 'HIGH';
                    else if (text.includes('exposed') || text.includes('compromised') || text.includes('vulnerability')) severity = 'MEDIUM';
                    else if (text.includes('security') || text.includes('incident')) severity = 'LOW';

                    results.push({
                        source: 'DuckDuckGo',
                        type: 'ddg_breach_search',
                        confidence: severity === 'CRITICAL' ? 0.8 : severity === 'HIGH' ? 0.7 : severity === 'MEDIUM' ? 0.6 : 0.45,
                        data: {
                            query,
                            title,
                            url: cleanUrl,
                            link: cleanUrl,
                            snippet: snippet.substring(0, 500),
                            severity,
                            searchEngine: 'DuckDuckGo',
                            dorkUsed: searchQuery,
                        }
                    });
                }
            });
        } catch (err) {
            // DDG may rate-limit, silent fail
        }
    }

    return results;
}

module.exports = { duckDuckGoSearch };
