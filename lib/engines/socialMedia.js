const axios = require('axios');
const cheerio = require('cheerio');

const PLATFORMS = [
    { name: 'GitHub', url: (u) => `https://github.com/${u}`, check: 'github.com' },
    { name: 'Twitter/X', url: (u) => `https://x.com/${u}`, check: 'x.com' },
    { name: 'LinkedIn', url: (u) => `https://www.linkedin.com/in/${u}`, check: 'linkedin.com' },
    { name: 'Instagram', url: (u) => `https://www.instagram.com/${u}`, check: 'instagram.com' },
    { name: 'Facebook', url: (u) => `https://www.facebook.com/${u}`, check: 'facebook.com' },
    { name: 'Reddit', url: (u) => `https://www.reddit.com/user/${u}`, check: 'reddit.com' },
    { name: 'Medium', url: (u) => `https://medium.com/@${u}`, check: 'medium.com' },
    { name: 'YouTube', url: (u) => `https://www.youtube.com/@${u}`, check: 'youtube.com' },
    { name: 'TikTok', url: (u) => `https://www.tiktok.com/@${u}`, check: 'tiktok.com' },
    { name: 'Pinterest', url: (u) => `https://www.pinterest.com/${u}`, check: 'pinterest.com' },
    { name: 'Keybase', url: (u) => `https://keybase.io/${u}`, check: 'keybase.io' },
    { name: 'HackerOne', url: (u) => `https://hackerone.com/${u}`, check: 'hackerone.com' },
    { name: 'Bugcrowd', url: (u) => `https://bugcrowd.com/${u}`, check: 'bugcrowd.com' },
];

const USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
];

function generateUsernames(query) {
    const clean = query.toLowerCase().trim();
    const parts = clean.split(/\s+/);
    const usernames = new Set();

    usernames.add(clean.replace(/\s+/g, ''));
    usernames.add(clean.replace(/\s+/g, '.'));
    usernames.add(clean.replace(/\s+/g, '_'));
    usernames.add(clean.replace(/\s+/g, '-'));

    if (parts.length >= 2) {
        usernames.add(parts[0] + parts[parts.length - 1]);
        usernames.add(parts[0][0] + parts[parts.length - 1]);
        usernames.add(parts[0] + '.' + parts[parts.length - 1]);
        usernames.add(parts[0] + '_' + parts[parts.length - 1]);
        usernames.add(parts[parts.length - 1] + parts[0]);
        usernames.add(parts[parts.length - 1] + '.' + parts[0]);
    }

    return [...usernames];
}

async function checkProfile(platform, username) {
    try {
        const url = platform.url(username);
        const response = await axios.get(url, {
            headers: {
                'User-Agent': USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)],
                'Accept': 'text/html,application/xhtml+xml',
            },
            timeout: 10000,
            maxRedirects: 3,
            validateStatus: (status) => status < 500,
        });

        if (response.status === 200) {
            const $ = cheerio.load(response.data);
            const title = $('title').text().trim();
            const description = $('meta[name="description"]').attr('content') || '';

            // Verify it's not a "not found" page
            const notFoundIndicators = ['not found', 'doesn\'t exist', 'page not found', 'no results', '404'];
            const pageText = (title + ' ' + description).toLowerCase();
            const isNotFound = notFoundIndicators.some(ind => pageText.includes(ind));

            if (!isNotFound) {
                return {
                    source: 'SocialMedia',
                    type: 'social_profile',
                    confidence: 0.75,
                    data: {
                        platform: platform.name,
                        username,
                        url,
                        title,
                        description: description.substring(0, 300),
                    }
                };
            }
        }
        return null;
    } catch (err) {
        return null;
    }
}

async function socialMediaSearch(query, queryType) {
    const results = [];

    if (queryType === 'email') {
        // Extract username from email
        const username = query.split('@')[0];
        const usernames = [username];
        for (const platform of PLATFORMS) {
            await new Promise(r => setTimeout(r, 800 + Math.random() * 1200));
            for (const uname of usernames) {
                const result = await checkProfile(platform, uname);
                if (result) results.push(result);
            }
        }
    } else if (queryType === 'name') {
        const usernames = generateUsernames(query).slice(0, 4); // Limit to avoid too many requests
        for (const platform of PLATFORMS.slice(0, 6)) { // Top 6 platforms
            for (const uname of usernames.slice(0, 3)) {
                await new Promise(r => setTimeout(r, 800 + Math.random() * 1200));
                const result = await checkProfile(platform, uname);
                if (result) results.push(result);
            }
        }
    } else if (queryType === 'company') {
        const companySlug = query.toLowerCase().replace(/\s+/g, '').replace(/[^a-z0-9]/g, '');
        const companyDash = query.toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, '');
        for (const platform of PLATFORMS.slice(0, 8)) {
            await new Promise(r => setTimeout(r, 800 + Math.random() * 1200));
            const result = await checkProfile(platform, companySlug);
            if (result) results.push(result);
            if (companySlug !== companyDash) {
                const result2 = await checkProfile(platform, companyDash);
                if (result2) results.push(result2);
            }
        }
    }

    return results;
}

module.exports = { socialMediaSearch };
