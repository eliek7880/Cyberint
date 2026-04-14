const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// Telegram-specific breach search patterns
const TELEGRAM_PATTERNS = {
    domain: [
        '"{query}" breach OR leak site:t.me',
        '"{query}" database dump site:t.me',
        '"{query}" hacked site:t.me OR site:telegram.me',
        '"{query}" combolist OR credentials site:t.me',
        '"{query}" telegram breach channel',
        '"{query}" telegram leak database',
        '"{query}" t.me breach OR dump OR leak',
    ],
    email: [
        '"{query}" site:t.me',
        '"{query}" telegram breach OR leak',
        '"{query}" combolist site:t.me',
        '"{query}" credentials telegram',
        '"{query}" databreach t.me',
    ],
    name: [
        '"{query}" site:t.me breach OR leak OR doxx',
        '"{query}" telegram exposed OR leaked',
    ],
    company: [
        '"{query}" site:t.me data breach',
        '"{query}" telegram ransomware OR hack',
        '"{query}" t.me database dump',
        '"{query}" telegram leak channel "{query}"',
    ],
    phone: [
        '"{query}" site:t.me',
        '"{query}" telegram breach OR leak',
    ],
};

// Known breach-related Telegram channels/groups keywords
const BREACH_KEYWORDS = [
    'breach', 'leak', 'dump', 'database', 'combolist', 'credentials',
    'hacked', 'password', 'exploit', 'ransomware', 'data', 'combo',
    'stealer', 'logs', 'fullz', 'carding', 'doxbin', 'doxx',
];

async function searchDDG(dork, query, results) {
    try {
        const response = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: dork },
            headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en-US,en;q=0.9' },
            timeout: 15000,
        });
        const $ = cheerio.load(response.data);
        $('.result').each((i, el) => {
            if (i >= 4) return;
            const title = $(el).find('.result__title').text().trim();
            const rawUrl = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (!title || !rawUrl) return;

            const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
            const isTelegram = url.includes('t.me') || url.includes('telegram.me') || title.toLowerCase().includes('telegram');
            const text = (title + ' ' + snippet).toLowerCase();
            const isBreachRelated = BREACH_KEYWORDS.some(kw => text.includes(kw));

            let severity = 'LOW';
            if (isTelegram && isBreachRelated) severity = 'CRITICAL';
            else if (isTelegram) severity = 'HIGH';
            else if (isBreachRelated) severity = 'MEDIUM';

            results.push({
                source: 'Telegram',
                type: isTelegram ? 'telegram_channel' : 'telegram_mention',
                confidence: severity === 'CRITICAL' ? 0.82 : severity === 'HIGH' ? 0.72 : 0.5,
                data: {
                    query, title, url, link: url,
                    snippet: snippet.substring(0, 500),
                    severity, platform: 'Telegram',
                    isTelegramLink: isTelegram, isBreachRelated,
                }
            });
        });
    } catch (err) { }
}

async function telegramSearch(query, queryType) {
    const results = [];
    const patterns = TELEGRAM_PATTERNS[queryType] || TELEGRAM_PATTERNS.domain;

    // Run DuckDuckGo searches in parallel (DDG is much more reliable than Google for this)
    const dorks = patterns.slice(0, 4).map(p => p.replace(/\{query\}/g, query));
    await Promise.allSettled(dorks.map(d => searchDDG(d, query, results)));

    return results;
}

module.exports = { telegramSearch };
