const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms + Math.random() * 500));

// SERVICES TO CHECK — Simulate password-reset / signup probes
const SERVICES = [
    // Google dork approach - find email mentions on each platform
    { name: 'Twitter/X', dork: '"{email}" site:twitter.com OR site:x.com', icon: '🐦' },
    { name: 'Instagram', dork: '"{email}" site:instagram.com', icon: '📸' },
    { name: 'Facebook', dork: '"{email}" site:facebook.com', icon: '📘' },
    { name: 'LinkedIn', dork: '"{email}" site:linkedin.com', icon: '💼' },
    { name: 'GitHub', dork: '"{email}" site:github.com', icon: '🐙' },
    { name: 'Reddit', dork: '"{email}" site:reddit.com', icon: '🤖' },
    { name: 'Pinterest', dork: '"{email}" site:pinterest.com', icon: '📌' },
    { name: 'Spotify', dork: '"{email}" site:open.spotify.com OR site:spotify.com', icon: '🎵' },
    { name: 'Medium', dork: '"{email}" site:medium.com', icon: '📝' },
    { name: 'StackOverflow', dork: '"{email}" site:stackoverflow.com', icon: '📚' },
    { name: 'Gravatar', dork: '"{email}" site:gravatar.com OR site:en.gravatar.com', icon: '🖼️' },
    { name: 'Flickr', dork: '"{email}" site:flickr.com', icon: '📷' },
    { name: 'Telegram', dork: '"{email}" site:t.me', icon: '✈️' },
    { name: 'Discord', dork: '"{email}" site:discord.com OR site:discordapp.com', icon: '🎮' },
    { name: 'Slack', dork: '"{email}" site:slack.com', icon: '💬' },
];

// Direct API checks via Gravatar and similar services
async function checkGravatar(email) {
    try {
        const crypto = require('crypto');
        const hash = crypto.createHash('md5').update(email.toLowerCase().trim()).digest('hex');
        const res = await axios.get(`https://en.gravatar.com/${hash}.json`, {
            timeout: 8000, validateStatus: s => s < 500,
        });
        if (res.status === 200 && res.data && res.data.entry) {
            const entry = res.data.entry[0];
            return {
                found: true,
                displayName: entry.displayName || 'N/A',
                profileUrl: entry.profileUrl,
                thumbnailUrl: entry.thumbnailUrl,
                photos: (entry.photos || []).map(p => p.value),
                accounts: (entry.accounts || []).map(a => ({ platform: a.shortname, url: a.url, name: a.display })),
                aboutMe: entry.aboutMe || '',
                currentLocation: entry.currentLocation || '',
            };
        }
    } catch (e) { }
    return null;
}

// PHONE → Social Media Reverse Lookup
const PHONE_DORKS = [
    '"{phone}" site:facebook.com OR site:linkedin.com',
    '"{phone}" site:instagram.com OR site:twitter.com',
    '"{phone}" site:t.me OR site:telegram.org',
    '"{phone}" whatsapp OR viber OR signal',
    '"{phone}" contact OR phone OR mobile',
];

async function emailPhoneProbe(query, queryType) {
    const results = [];

    if (queryType === 'email') {
        const gravatar = await checkGravatar(query);
        if (gravatar && gravatar.found) {
            results.push({
                source: 'EmailProbe',
                type: 'gravatar_profile',
                confidence: 0.92,
                data: {
                    email: query,
                    displayName: gravatar.displayName,
                    profileUrl: gravatar.profileUrl,
                    avatarUrl: gravatar.thumbnailUrl,
                    location: gravatar.currentLocation || 'N/A',
                    bio: gravatar.aboutMe || 'N/A',
                    linkedAccounts: gravatar.accounts,
                    photos: gravatar.photos,
                    link: gravatar.profileUrl,
                    severity: 'MEDIUM',
                }
            });
            // Add each linked account as separate finding
            gravatar.accounts.forEach(acc => {
                results.push({
                    source: 'EmailProbe',
                    type: 'linked_account',
                    confidence: 0.9,
                    data: {
                        email: query,
                        platform: acc.platform || acc.name,
                        accountName: acc.name,
                        url: acc.url,
                        link: acc.url,
                        foundVia: 'Gravatar',
                    }
                });
            });
        }

        for (const service of SERVICES.slice(0, 10)) {
            try {
                await delay(2500);
                const searchQuery = service.dork.replace('{email}', query);
                const url = `https://www.google.com/search?q=${encodeURIComponent(searchQuery)}&num=3`;
                const response = await axios.get(url, {
                    headers: { 'User-Agent': UA }, timeout: 12000,
                });
                const $ = cheerio.load(response.data);
                $('div.g').each((i, el) => {
                    if (i >= 2) return;
                    const title = $(el).find('h3').first().text().trim();
                    const link = $(el).find('a').first().attr('href');
                    const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();
                    if (title && link && !link.startsWith('/search')) {
                        const cleanLink = link.startsWith('/url?q=') ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0]) : link;
                        results.push({
                            source: 'EmailProbe',
                            type: 'email_social_hit',
                            confidence: 0.7,
                            data: {
                                email: query,
                                platform: service.name,
                                icon: service.icon,
                                title,
                                url: cleanLink,
                                link: cleanLink,
                                snippet: snippet.substring(0, 300),
                            }
                        });
                    }
                });
            } catch (e) { }
        }

        try {
            await delay(2000);
            const searchQuery = `"${query}" -site:google.com`;
            const url = `https://www.google.com/search?q=${encodeURIComponent(searchQuery)}&num=15`;
            const response = await axios.get(url, { headers: { 'User-Agent': UA }, timeout: 12000 });
            const $ = cheerio.load(response.data);
            $('div.g').each((i, el) => {
                if (i >= 10) return;
                const title = $(el).find('h3').first().text().trim();
                const link = $(el).find('a').first().attr('href');
                const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();
                if (title && link && !link.startsWith('/search')) {
                    const cleanLink = link.startsWith('/url?q=') ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0]) : link;
                    const platform = detectPlatform(cleanLink);
                    results.push({
                        source: 'EmailProbe',
                        type: 'email_presence',
                        confidence: 0.65,
                        data: {
                            email: query,
                            platform: platform || 'Web',
                            title,
                            url: cleanLink,
                            link: cleanLink,
                            snippet: snippet.substring(0, 300),
                        }
                    });
                }
            });
        } catch (e) { }

    } else if (queryType === 'phone') {
        for (const dork of PHONE_DORKS) {
            try {
                await delay(2500);
                const searchQuery = dork.replace('{phone}', query);
                const url = `https://www.google.com/search?q=${encodeURIComponent(searchQuery)}&num=5`;
                const response = await axios.get(url, { headers: { 'User-Agent': UA }, timeout: 12000 });
                const $ = cheerio.load(response.data);
                $('div.g').each((i, el) => {
                    if (i >= 3) return;
                    const title = $(el).find('h3').first().text().trim();
                    const link = $(el).find('a').first().attr('href');
                    const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();
                    if (title && link && !link.startsWith('/search')) {
                        const cleanLink = link.startsWith('/url?q=') ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0]) : link;
                        results.push({
                            source: 'EmailProbe',
                            type: 'phone_social_hit',
                            confidence: 0.65,
                            data: {
                                phone: query,
                                platform: detectPlatform(cleanLink) || 'Web',
                                title,
                                url: cleanLink,
                                link: cleanLink,
                                snippet: snippet.substring(0, 300),
                            }
                        });
                    }
                });
            } catch (e) { }
        }
    }

    return results;
}

function detectPlatform(url) {
    const u = url.toLowerCase();
    const platforms = {
        'facebook.com': 'Facebook', 'twitter.com': 'Twitter', 'x.com': 'Twitter/X',
        'instagram.com': 'Instagram', 'linkedin.com': 'LinkedIn', 'github.com': 'GitHub',
        'reddit.com': 'Reddit', 'pinterest.com': 'Pinterest', 'youtube.com': 'YouTube',
        'tiktok.com': 'TikTok', 'medium.com': 'Medium', 't.me': 'Telegram',
        'discord.com': 'Discord', 'stackoverflow.com': 'StackOverflow', 'quora.com': 'Quora',
        'flickr.com': 'Flickr', 'vimeo.com': 'Vimeo', 'tumblr.com': 'Tumblr',
        'soundcloud.com': 'SoundCloud', 'twitch.tv': 'Twitch', 'snapchat.com': 'Snapchat',
    };
    for (const [domain, name] of Object.entries(platforms)) {
        if (u.includes(domain)) return name;
    }
    return null;
}

module.exports = { emailPhoneProbe };
