const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 2000));

// EXPANDED DARK WEB DORKS — 30+ categories per type
const DARK_WEB_DORKS = {
    domain: [
        { q: '"{query}" .onion', cat: 'onion_reference', sev: 'HIGH' },
        { q: '"{query}" dark web OR darknet OR deep web', cat: 'darknet_mention', sev: 'HIGH' },
        { q: '"{query}" tor hidden service OR onion service', cat: 'tor_service', sev: 'HIGH' },

        { q: '"{query}" breachforums OR raidforums OR xss.is OR exploit.in', cat: 'dark_forum', sev: 'CRITICAL' },
        { q: '"{query}" dread forum OR dark forum OR underground', cat: 'underground_forum', sev: 'HIGH' },
        { q: '"{query}" hackerone OR bugcrowd vulnerability', cat: 'bug_bounty', sev: 'MEDIUM' },
        { q: '"{query}" site:0day.today OR site:exploit-db.com', cat: 'exploit_db', sev: 'CRITICAL' },

        { q: '"{query}" lockbit OR lockbit3 victim OR data published', cat: 'lockbit', sev: 'CRITICAL' },
        { q: '"{query}" alphv OR blackcat ransomware victim', cat: 'alphv_blackcat', sev: 'CRITICAL' },
        { q: '"{query}" clop ransomware victim OR data leak', cat: 'clop', sev: 'CRITICAL' },
        { q: '"{query}" play ransomware OR 8base OR akira ransomware', cat: 'other_ransomware', sev: 'CRITICAL' },
        { q: '"{query}" ransomware victim OR attack OR encrypted', cat: 'ransomware_general', sev: 'CRITICAL' },
        { q: '"{query}" ransomware leak site OR "data published"', cat: 'ransom_leak', sev: 'CRITICAL' },
        { q: '"{query}" ransomware negotiation OR "countdown" OR "timer"', cat: 'ransom_active', sev: 'CRITICAL' },

        { q: '"{query}" stealer logs OR infostealer OR redline stealer', cat: 'stealer_logs', sev: 'CRITICAL' },
        { q: '"{query}" raccoon stealer OR vidar OR azorult OR lumma', cat: 'stealer_specific', sev: 'CRITICAL' },
        { q: '"{query}" stealc OR risepro OR meta stealer', cat: 'stealer_new', sev: 'CRITICAL' },
        { q: '"{query}" stealer logs credentials OR cookies extracted', cat: 'extracted_creds', sev: 'CRITICAL' },

        { q: '"{query}" initial access broker OR "selling access"', cat: 'iab_access', sev: 'CRITICAL' },
        { q: '"{query}" RDP access OR VPN access dark web selling', cat: 'rdp_selling', sev: 'CRITICAL' },
        { q: '"{query}" citrix access OR webshell access selling', cat: 'webshell_selling', sev: 'CRITICAL' },

        { q: '"{query}" database for sale OR "data for sale" dark web', cat: 'data_sale', sev: 'CRITICAL' },
        { q: '"{query}" dump OR fullz OR combo list dark web', cat: 'data_dump', sev: 'CRITICAL' },
        { q: '"{query}" customer data OR user data selling darknet', cat: 'customer_data', sev: 'CRITICAL' },

        { q: '"{query}" threat actor OR APT group OR cyber espionage', cat: 'threat_actor', sev: 'HIGH' },
        { q: '"{query}" cyber attack campaign OR targeted attack', cat: 'attack_campaign', sev: 'HIGH' },
        { q: '"{query}" nation state OR state-sponsored hack', cat: 'nation_state', sev: 'CRITICAL' },

        { q: 'site:ransomwatch.telemetry.ltd "{query}"', cat: 'ransomwatch', sev: 'CRITICAL' },
        { q: 'site:ransomlook.io "{query}"', cat: 'ransomlook', sev: 'CRITICAL' },
        { q: '"{query}" site:darkfeed.io OR site:darktracer.com', cat: 'dark_monitor', sev: 'CRITICAL' },
        { q: '"{query}" site:cybersixgill.com OR site:recorded-future.com', cat: 'threat_intel', sev: 'HIGH' },
    ],
    email: [
        { q: '"{query}" dark web OR darknet OR .onion', cat: 'darknet_mention', sev: 'HIGH' },
        { q: '"{query}" breachforums OR raidforums OR xss.is', cat: 'dark_forum', sev: 'CRITICAL' },
        { q: '"{query}" combolist OR combo list dark web', cat: 'combo_list', sev: 'CRITICAL' },
        { q: '"{query}" stealer logs OR infostealer credentials', cat: 'stealer_logs', sev: 'CRITICAL' },
        { q: '"{query}" credential stuffing darknet', cat: 'credential_stuffing', sev: 'CRITICAL' },
        { q: '"{query}" fullz OR dump OR carding dark web', cat: 'fullz', sev: 'CRITICAL' },
        { q: '"{query}" phishing kit OR scam page dark web', cat: 'phishing_kit', sev: 'HIGH' },
        { q: '"{query}" leaked database OR data dump', cat: 'leaked_db', sev: 'CRITICAL' },
        { q: '"{query}" doxxed OR doxbin OR personal info leak', cat: 'doxxing', sev: 'HIGH' },
        { q: '"{query}" social engineering OR sim swap', cat: 'social_engineering', sev: 'HIGH' },
    ],
    name: [
        { q: '"{query}" dark web OR darknet', cat: 'darknet_mention', sev: 'HIGH' },
        { q: '"{query}" doxxed darknet OR doxbin', cat: 'doxxing', sev: 'CRITICAL' },
        { q: '"{query}" threat actor OR hacker OR cybercriminal', cat: 'threat_actor', sev: 'HIGH' },
        { q: '"{query}" dark web mentions OR underground', cat: 'underground', sev: 'HIGH' },
        { q: '"{query}" breachforums OR raidforums username', cat: 'dark_forum', sev: 'CRITICAL' },
        { q: '"{query}" arrest OR indicted cybercrime', cat: 'law_enforcement', sev: 'HIGH' },
    ],
    company: [
        { q: '"{query}" dark web OR darknet OR .onion', cat: 'darknet_mention', sev: 'HIGH' },
        { q: '"{query}" ransomware attack victim OR encrypted', cat: 'ransomware', sev: 'CRITICAL' },
        { q: '"{query}" data for sale dark web OR selling access', cat: 'data_sale', sev: 'CRITICAL' },
        { q: '"{query}" initial access selling OR RDP selling', cat: 'iab', sev: 'CRITICAL' },
        { q: '"{query}" threat actor OR APT group targeting', cat: 'threat_actor', sev: 'HIGH' },
        { q: '"{query}" dark web leak site OR data published', cat: 'leak_site', sev: 'CRITICAL' },
        { q: '"{query}" stealer logs credentials OR employees', cat: 'stealer_logs', sev: 'CRITICAL' },
        { q: '"{query}" lockbit OR alphv OR blackcat victim', cat: 'ransom_group', sev: 'CRITICAL' },
        { q: '"{query}" data breach notification OR SEC filing', cat: 'breach_disclosure', sev: 'HIGH' },
        { q: '"{query}" cybersecurity incident report', cat: 'incident_report', sev: 'HIGH' },
    ],
    phone: [
        { q: '"{query}" dark web OR darknet', cat: 'darknet_mention', sev: 'HIGH' },
        { q: '"{query}" sim swap dark web OR sim cloning', cat: 'sim_swap', sev: 'CRITICAL' },
        { q: '"{query}" fraud OR scam darknet', cat: 'fraud', sev: 'HIGH' },
        { q: '"{query}" doxxed OR personal info leak', cat: 'doxxing', sev: 'HIGH' },
    ],
};

// Deep paste sites — expanded
const PASTE_SOURCES = [
    { name: 'Pastebin', dork: q => `site:pastebin.com "${q}"` },
    { name: 'Paste.ee', dork: q => `site:paste.ee "${q}"` },
    { name: 'Dpaste', dork: q => `site:dpaste.org "${q}"` },
    { name: 'JustPaste.it', dork: q => `site:justpaste.it "${q}"` },
    { name: 'Rentry', dork: q => `site:rentry.co "${q}"` },
    { name: 'ControlC', dork: q => `site:controlc.com "${q}"` },
    { name: 'Doxbin', dork: q => `site:doxbin.com OR site:doxbin.org "${q}"` },
    { name: 'Hastebin', dork: q => `site:hastebin.com "${q}"` },
    { name: 'Ideone', dork: q => `site:ideone.com "${q}"` },
    { name: 'IX Paste', dork: q => `site:ix.io "${q}"` },
    { name: 'PasteShr', dork: q => `site:pasteshr.com "${q}"` },
    { name: 'Defuse', dork: q => `site:defuse.ca "${q}"` },
];

// Telegram channels to check via Google
const TELEGRAM_DORKS = [
    q => `site:t.me "${q}" OR site:telegram.me "${q}"`,
    q => `"${q}" telegram channel OR group leak OR breach`,
    q => `"${q}" telegram bot credentials OR dump OR database`,
    q => `"${q}" "t.me/" hack OR leak OR stealer`,
];

// Ransomware victim monitoring via free APIs
async function checkRansomwareAPIs(query) {
    const results = [];

    // RansomWatch API (free, no key)
    try {
        const res = await axios.get('https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json', {
            timeout: 15000,
        });
        if (res.data && Array.isArray(res.data)) {
            const matches = res.data.filter(p =>
                p.post_title && p.post_title.toLowerCase().includes(query.toLowerCase())
            );
            matches.forEach(m => {
                results.push({
                    source: 'DarkWeb',
                    type: 'ransomware_victim_confirmed',
                    confidence: 0.95,
                    data: {
                        query,
                        group: m.group_name,
                        title: m.post_title,
                        date: m.discovered,
                        url: m.post_url,
                        link: m.post_url,
                        severity: 'CRITICAL',
                        category: `Ransomware: ${m.group_name}`,
                        warning: `🚨 CONFIRMED: ${query} appears on ${m.group_name} ransomware leak site!`,
                    },
                });
            });
        }
    } catch (e) { }

    return results;
}

async function searchDDGDark(dorkConfig, query, results) {
    try {
        const searchQuery = typeof dorkConfig === 'string' ? dorkConfig : dorkConfig.q.replace(/\{query\}/g, query);
        const cat = dorkConfig.cat || 'darkweb_mention';
        const sev = dorkConfig.sev || 'HIGH';

        const response = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: searchQuery },
            headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en-US,en;q=0.9' },
            timeout: 15000,
        });
        const $ = cheerio.load(response.data);
        $('.result').each((i, el) => {
            if (i >= 3) return;
            const title = $(el).find('.result__title').text().trim();
            const rawUrl = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (!title || !rawUrl) return;
            const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
            results.push({
                source: 'DarkWeb',
                type: cat,
                confidence: sev === 'CRITICAL' ? 0.82 : sev === 'HIGH' ? 0.72 : 0.52,
                data: {
                    query, title, url, link: url,
                    snippet: snippet.substring(0, 500),
                    severity: sev, category: formatCategory(cat), dorkUsed: searchQuery,
                },
            });
        });
    } catch (err) { }
}

async function darkWebSearch(query, queryType) {
    const results = [];
    const dorks = DARK_WEB_DORKS[queryType] || DARK_WEB_DORKS.domain;

    // 1. Check RansomWatch API (reliable free source)
    if (queryType === 'domain' || queryType === 'company') {
        const ransomResults = await checkRansomwareAPIs(query);
        results.push(...ransomResults);
    }

    // 2. Parallel DuckDuckGo searches for dark web dorks (top priority dorks first)
    const priorityDorks = dorks.slice(0, 8);
    await Promise.allSettled(priorityDorks.map(d => searchDDGDark(d, query, results)));

    // 3. Paste site searches in parallel (DDG)
    const pasteTasks = PASTE_SOURCES.slice(0, 5).map(source =>
        searchDDGDark({ q: source.dork(query), cat: 'paste_dump', sev: source.name === 'Doxbin' ? 'CRITICAL' : 'HIGH' }, query, results)
    );
    await Promise.allSettled(pasteTasks);

    // 4. Ransomware monitoring dorks
    const ransomDorks = [
        { q: `site:ransomwatch.telemetry.ltd "${query}"`, cat: 'ransomware_monitoring', sev: 'CRITICAL' },
        { q: `site:ransomlook.io "${query}"`, cat: 'ransomware_monitoring', sev: 'CRITICAL' },
        { q: `"${query}" ransomware blog data published`, cat: 'ransomware_monitoring', sev: 'CRITICAL' },
    ];
    await Promise.allSettled(ransomDorks.map(d => searchDDGDark(d, query, results)));

    // 5. Telegram breach search (DDG)
    const telegramDorks = [
        { q: `"${query}" site:t.me OR site:telegram.me`, cat: 'telegram_mention', sev: 'HIGH' },
        { q: `"${query}" telegram channel leak OR dump OR breach`, cat: 'telegram_mention', sev: 'CRITICAL' },
    ];
    await Promise.allSettled(telegramDorks.map(d => searchDDGDark(d, query, results)));

    return results;
}

function formatCategory(cat) {
    return cat.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

module.exports = { darkWebSearch };
