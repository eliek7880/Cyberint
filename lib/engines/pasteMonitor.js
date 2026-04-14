const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms));

const PASTE_SITES = [
    { name: 'Pastebin',      dork: q => `site:pastebin.com "${q}"` },
    { name: 'Paste.ee',      dork: q => `site:paste.ee "${q}"` },
    { name: 'JustPaste.it',  dork: q => `site:justpaste.it "${q}"` },
    { name: 'GitHub Gist',   dork: q => `site:gist.github.com "${q}"` },
    { name: 'ControlC',      dork: q => `site:controlc.com "${q}"` },
    { name: 'Ideone',        dork: q => `site:ideone.com "${q}"` },
    { name: 'DPaste',        dork: q => `site:dpaste.org "${q}"` },
];

const CODE_REPOS = [
    { name: 'GitHub Code',    dork: q => `site:github.com "${q}" password OR secret OR key OR token` },
    { name: 'GitLab Snippets',dork: q => `site:gitlab.com "${q}" password OR secret` },
];

async function searchDDG(dork) {
    try {
        const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(dork)}`;
        const res = await axios.get(url, {
            headers: {
                'User-Agent': UA,
                'Accept': 'text/html',
                'Accept-Language': 'en-US,en;q=0.9',
            },
            timeout: 10000,
        });
        const $ = cheerio.load(res.data);
        const hits = [];
        $('.result').each((i, el) => {
            if (i >= 5) return false;
            const title   = $(el).find('.result__title').text().trim();
            const link    = $(el).find('.result__url').text().trim() || $(el).find('a.result__a').attr('href');
            const snippet = $(el).find('.result__snippet').text().trim();
            if (title && link) hits.push({ title, link, snippet });
        });
        return hits;
    } catch (e) {
        return [];
    }
}

async function pasteMonitorSearch(query, queryType) {
    const results = [];

    // Run paste site searches in parallel batches of 4
    const allSites = [...PASTE_SITES];
    if (queryType === 'email' || queryType === 'domain') {
        allSites.push(...CODE_REPOS);
    }

    const BATCH = 4;
    for (let i = 0; i < allSites.length; i += BATCH) {
        const batch = allSites.slice(i, i + BATCH);
        const hits = await Promise.all(batch.map(async (site) => {
            const isRepo = CODE_REPOS.includes(site);
            const found  = await searchDDG(site.dork(query));
            return found.map(h => {
                const text = (h.title + ' ' + h.snippet).toLowerCase();
                let severity = 'MEDIUM';
                if (text.includes('password') || text.includes('credential') || text.includes('dump') || text.includes('combo')) severity = 'CRITICAL';
                else if (text.includes('leak') || text.includes('breach') || text.includes('hack')) severity = 'HIGH';

                return {
                    source: 'PasteMonitor',
                    type: isRepo ? 'code_exposure' : 'paste_found',
                    confidence: isRepo ? 0.65 : 0.7,
                    data: {
                        query,
                        pasteSite: site.name,
                        title: h.title,
                        url: h.link,
                        link: h.link,
                        snippet: h.snippet.substring(0, 400),
                        severity,
                        ...(isRepo ? { note: 'Potential credential or secret exposure in public code' } : {}),
                    }
                };
            });
        }));
        hits.flat().forEach(r => results.push(r));

        // Small delay between batches to avoid rate limiting
        if (i + BATCH < allSites.length) await delay(600);
    }

    return results;
}

module.exports = { pasteMonitorSearch };
