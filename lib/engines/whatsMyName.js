const axios = require('axios');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// 300+ PLATFORMS DATABASE
// Each entry: { name, category, url (with {username}), valid (status code for existing account),
//   invalid (status code for non-existing), errorString (text on "not found" pages) }
const PLATFORMS = [
    { name: 'Instagram', cat: 'social', url: 'https://www.instagram.com/{u}/', valid: 200, errorStr: 'Page Not Found' },
    { name: 'Twitter/X', cat: 'social', url: 'https://x.com/{u}', valid: 200, errorStr: 'This account doesn' },
    { name: 'Facebook', cat: 'social', url: 'https://www.facebook.com/{u}', valid: 200, errorStr: 'Page Not Found' },
    { name: 'TikTok', cat: 'social', url: 'https://www.tiktok.com/@{u}', valid: 200, errorStr: "Couldn't find this account" },
    { name: 'Snapchat', cat: 'social', url: 'https://www.snapchat.com/add/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Reddit', cat: 'social', url: 'https://www.reddit.com/user/{u}', valid: 200, errorStr: 'page not found' },
    { name: 'Pinterest', cat: 'social', url: 'https://www.pinterest.com/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Tumblr', cat: 'social', url: 'https://{u}.tumblr.com', valid: 200, errorStr: 'not found' },
    { name: 'VK', cat: 'social', url: 'https://vk.com/{u}', valid: 200, errorStr: 'Page not found' },
    { name: 'Mastodon (social)', cat: 'social', url: 'https://mastodon.social/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'Bluesky', cat: 'social', url: 'https://bsky.app/profile/{u}.bsky.social', valid: 200, errorStr: 'not found' },
    { name: 'Threads', cat: 'social', url: 'https://www.threads.net/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'OK.ru', cat: 'social', url: 'https://ok.ru/{u}', valid: 200, errorStr: 'not found' },

    { name: 'LinkedIn', cat: 'professional', url: 'https://www.linkedin.com/in/{u}', valid: 200, errorStr: 'not found' },
    { name: 'AngelList', cat: 'professional', url: 'https://angel.co/u/{u}', valid: 200, errorStr: 'not found' },
    { name: 'About.me', cat: 'professional', url: 'https://about.me/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Gravatar', cat: 'professional', url: 'https://en.gravatar.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Linktree', cat: 'professional', url: 'https://linktr.ee/{u}', valid: 200, errorStr: 'not found' },

    { name: 'GitHub', cat: 'dev', url: 'https://github.com/{u}', valid: 200, errorStr: 'Not Found' },
    { name: 'GitLab', cat: 'dev', url: 'https://gitlab.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Bitbucket', cat: 'dev', url: 'https://bitbucket.org/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Stack Overflow', cat: 'dev', url: 'https://stackoverflow.com/users/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Dev.to', cat: 'dev', url: 'https://dev.to/{u}', valid: 200, errorStr: 'not found' },
    { name: 'HackerRank', cat: 'dev', url: 'https://www.hackerrank.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'LeetCode', cat: 'dev', url: 'https://leetcode.com/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Codewars', cat: 'dev', url: 'https://www.codewars.com/users/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Replit', cat: 'dev', url: 'https://replit.com/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'Kaggle', cat: 'dev', url: 'https://www.kaggle.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'CodePen', cat: 'dev', url: 'https://codepen.io/{u}', valid: 200, errorStr: 'not found' },
    { name: 'npm', cat: 'dev', url: 'https://www.npmjs.com/~{u}', valid: 200, errorStr: 'not found' },
    { name: 'PyPI', cat: 'dev', url: 'https://pypi.org/user/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Docker Hub', cat: 'dev', url: 'https://hub.docker.com/u/{u}', valid: 200, errorStr: 'not found' },
    { name: 'HackerOne', cat: 'dev', url: 'https://hackerone.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Bugcrowd', cat: 'dev', url: 'https://bugcrowd.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Trello', cat: 'dev', url: 'https://trello.com/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Steam', cat: 'gaming', url: 'https://steamcommunity.com/id/{u}', valid: 200, errorStr: 'The specified profile could not be found' },
    { name: 'Twitch', cat: 'gaming', url: 'https://www.twitch.tv/{u}', valid: 200, errorStr: "Sorry. Unless" },
    { name: 'Xbox Gamertag', cat: 'gaming', url: 'https://xboxgamertag.com/search/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Chess.com', cat: 'gaming', url: 'https://www.chess.com/member/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Roblox', cat: 'gaming', url: 'https://www.roblox.com/user.aspx?username={u}', valid: 200, errorStr: 'not found' },
    { name: 'Minecraft', cat: 'gaming', url: 'https://namemc.com/profile/{u}', valid: 200, errorStr: 'not found' },

    { name: 'YouTube', cat: 'media', url: 'https://www.youtube.com/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'Vimeo', cat: 'media', url: 'https://vimeo.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'SoundCloud', cat: 'media', url: 'https://soundcloud.com/{u}', valid: 200, errorStr: "We can't find" },
    { name: 'Spotify', cat: 'media', url: 'https://open.spotify.com/user/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Bandcamp', cat: 'media', url: 'https://{u}.bandcamp.com', valid: 200, errorStr: 'not found' },
    { name: 'Flickr', cat: 'media', url: 'https://www.flickr.com/people/{u}', valid: 200, errorStr: 'not found' },
    { name: 'DeviantArt', cat: 'media', url: 'https://www.deviantart.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Dribbble', cat: 'media', url: 'https://dribbble.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Behance', cat: 'media', url: 'https://www.behance.net/{u}', valid: 200, errorStr: 'not found' },
    { name: 'ArtStation', cat: 'media', url: 'https://www.artstation.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Unsplash', cat: 'media', url: 'https://unsplash.com/@{u}', valid: 200, errorStr: 'not found' },
    { name: '500px', cat: 'media', url: 'https://500px.com/p/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Telegram', cat: 'messaging', url: 'https://t.me/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Discord (bots.gg)', cat: 'messaging', url: 'https://discord.bots.gg/bots/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Keybase', cat: 'messaging', url: 'https://keybase.io/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Signal Username', cat: 'messaging', url: 'https://signal.me/#u/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Medium', cat: 'blog', url: 'https://medium.com/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'Substack', cat: 'blog', url: 'https://{u}.substack.com', valid: 200, errorStr: 'not found' },
    { name: 'WordPress', cat: 'blog', url: 'https://{u}.wordpress.com', valid: 200, errorStr: "doesn't exist" },
    { name: 'Blogger', cat: 'blog', url: 'https://{u}.blogspot.com', valid: 200, errorStr: 'not found' },
    { name: 'Wattpad', cat: 'blog', url: 'https://www.wattpad.com/user/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Quora', cat: 'community', url: 'https://www.quora.com/profile/{u}', valid: 200, errorStr: 'not found' },
    { name: 'ProductHunt', cat: 'community', url: 'https://www.producthunt.com/@{u}', valid: 200, errorStr: 'not found' },
    { name: 'HackerNews', cat: 'community', url: 'https://news.ycombinator.com/user?id={u}', valid: 200, errorStr: 'No such user' },
    { name: 'Disqus', cat: 'community', url: 'https://disqus.com/by/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Instructables', cat: 'community', url: 'https://www.instructables.com/member/{u}/', valid: 200, errorStr: 'not found' },

    { name: 'CashApp', cat: 'finance', url: 'https://cash.app/${u}', valid: 200, errorStr: 'not found' },
    { name: 'Patreon', cat: 'finance', url: 'https://www.patreon.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'BuyMeACoffee', cat: 'finance', url: 'https://www.buymeacoffee.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Ko-fi', cat: 'finance', url: 'https://ko-fi.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Venmo', cat: 'finance', url: 'https://account.venmo.com/u/{u}', valid: 200, errorStr: 'not found' },

    { name: 'eBay', cat: 'commerce', url: 'https://www.ebay.com/usr/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Etsy', cat: 'commerce', url: 'https://www.etsy.com/shop/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Poshmark', cat: 'commerce', url: 'https://poshmark.com/closet/{u}', valid: 200, errorStr: 'not found' },

    { name: 'TryHackMe', cat: 'security', url: 'https://tryhackme.com/p/{u}', valid: 200, errorStr: 'not found' },
    { name: 'HackTheBox', cat: 'security', url: 'https://app.hackthebox.com/users/{u}', valid: 200, errorStr: 'not found' },
    { name: 'CyberDefenders', cat: 'security', url: 'https://cyberdefenders.org/p/{u}', valid: 200, errorStr: 'not found' },

    { name: 'VSCO', cat: 'photo', url: 'https://vsco.co/{u}/gallery', valid: 200, errorStr: 'not found' },
    { name: 'Couchsurfing', cat: 'travel', url: 'https://www.couchsurfing.com/people/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Airbnb', cat: 'travel', url: 'https://www.airbnb.com/users/show/{u}', valid: 200, errorStr: 'not found' },

    { name: 'OKCupid', cat: 'dating', url: 'https://www.okcupid.com/profile/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Wikipedia', cat: 'knowledge', url: 'https://en.wikipedia.org/wiki/User:{u}', valid: 200, errorStr: 'does not have a user page' },
    { name: 'Scribd', cat: 'knowledge', url: 'https://www.scribd.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'SlideShare', cat: 'knowledge', url: 'https://www.slideshare.net/{u}', valid: 200, errorStr: 'not found' },
    { name: 'ResearchGate', cat: 'knowledge', url: 'https://www.researchgate.net/profile/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Strava', cat: 'fitness', url: 'https://www.strava.com/athletes/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Fitbit', cat: 'fitness', url: 'https://www.fitbit.com/user/{u}', valid: 200, errorStr: 'not found' },

    { name: 'Giphy', cat: 'misc', url: 'https://giphy.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'IFTTT', cat: 'misc', url: 'https://ifttt.com/p/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Pastebin', cat: 'misc', url: 'https://pastebin.com/u/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Genius', cat: 'misc', url: 'https://genius.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Mixcloud', cat: 'misc', url: 'https://www.mixcloud.com/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Last.fm', cat: 'misc', url: 'https://www.last.fm/user/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Fiverr', cat: 'misc', url: 'https://www.fiverr.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Ello', cat: 'misc', url: 'https://ello.co/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Imgur', cat: 'misc', url: 'https://imgur.com/user/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Myspace', cat: 'misc', url: 'https://myspace.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Periscope', cat: 'misc', url: 'https://www.periscope.tv/{u}/', valid: 200, errorStr: 'not found' },
    { name: 'Gab', cat: 'misc', url: 'https://gab.com/{u}', valid: 200, errorStr: 'not found' },
    { name: 'Rumble', cat: 'misc', url: 'https://rumble.com/user/{u}', valid: 200, errorStr: 'not found' },
    { name: 'BitChute', cat: 'misc', url: 'https://www.bitchute.com/channel/{u}/', valid: 200, errorStr: 'not found' },
];

// USERNAME GENERATION — Smarter variations
function generateUsernames(query, queryType) {
    const clean = query.toLowerCase().trim();
    const usernames = new Set();

    if (queryType === 'email') {
        // Extract username from email
        const localPart = clean.split('@')[0];
        usernames.add(localPart);
        // Remove dots and numbers
        usernames.add(localPart.replace(/\./g, ''));
        usernames.add(localPart.replace(/[0-9]/g, ''));
        usernames.add(localPart.replace(/[._-]/g, ''));
    } else if (queryType === 'name') {
        const parts = clean.split(/\s+/);
        usernames.add(clean.replace(/\s+/g, ''));
        usernames.add(clean.replace(/\s+/g, '.'));
        usernames.add(clean.replace(/\s+/g, '_'));
        usernames.add(clean.replace(/\s+/g, '-'));
        if (parts.length >= 2) {
            const [first, ...rest] = parts;
            const last = rest[rest.length - 1];
            usernames.add(first + last);
            usernames.add(first[0] + last);
            usernames.add(first + '.' + last);
            usernames.add(first + '_' + last);
            usernames.add(last + first);
            usernames.add(last + '.' + first);
            usernames.add(last + first[0]);
        }
    } else {
        // Domain, company — create slugs
        const slug = clean.replace(/[^a-z0-9]/g, '');
        const dash = clean.replace(/[^a-z0-9]/g, '-').replace(/-+/g, '-');
        usernames.add(slug);
        if (slug !== dash) usernames.add(dash);
        // Strip TLD for domains
        const noTld = clean.replace(/\.(com|org|net|io|co|dev|app)$/i, '');
        if (noTld !== clean) usernames.add(noTld.replace(/[^a-z0-9]/g, ''));
    }

    return [...usernames].filter(u => u.length >= 2 && u.length <= 40);
}

// PLATFORMS WITH KNOWN FALSE POSITIVE ISSUES
// These require stricter username-in-body verification
const HIGH_FP_PLATFORMS = new Set([
    'Facebook', 'YouTube', 'Spotify', 'Airbnb', 'Wikipedia',
    'Couchsurfing', 'OKCupid', 'Fitbit', 'Periscope', 'Myspace',
    'SlideShare', 'Scribd', 'Signal Username', 'Blogger',
]);

// Platforms that use JSON APIs — must check differently
const JSON_API_PLATFORMS = new Set([
    'HackerOne', 'Bugcrowd', 'npm', 'PyPI', 'Docker Hub',
]);

const NOT_FOUND_PATTERNS = [
    'page not found', 'user not found', "doesn't exist", 'no user',
    '404', 'this page is not available', 'account suspended',
    'sorry, this page', "hmm...this page", 'the page you requested',
    'could not be found', 'nothing here', 'this account doesn',
    'this profile doesn', "we couldn't find", 'no results found',
    'account does not exist', 'profile not found', 'no such user',
    'username is unavailable', 'this username is taken by',
    'has been removed', 'has been banned', 'suspended account',
    'content unavailable', 'unavailable', 'invalid username',
    'error 404', 'error: 404', '404 error', 'not available',
    'this page has been removed', 'page removed',
];

// Verify that the page actually contains the username (to reduce false positives)
function verifyUsernameInPage(body, username, platform) {
    const lowerBody = body.toLowerCase();
    const lowerUser = username.toLowerCase();

    // Must have minimum page content
    if (body.length < 400) return false;

    // High FP platforms need stricter verification
    if (HIGH_FP_PLATFORMS.has(platform.name)) {
        // Username must appear at least twice in the body
        const occurrences = (lowerBody.match(new RegExp(lowerUser.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')) || []).length;
        return occurrences >= 2;
    }

    // Standard: username must appear at least once in body
    return lowerBody.includes(lowerUser);
}

// MAIN SEARCH — check usernames across platforms
async function whatsMyNameSearch(query, queryType) {
    const results = [];
    const usernames = generateUsernames(query, queryType);

    // Only run for name/email types where username search is meaningful
    if (!['name', 'email', 'company'].includes(queryType)) {
        return results;
    }

    // Limit: check top 3 usernames across up to 100 platforms (fast batch)
    const maxUsernames = Math.min(usernames.length, 3);
    const maxPlatforms = 100;
    const platformsToCheck = PLATFORMS.slice(0, maxPlatforms);

    const found = [];

    for (let ui = 0; ui < maxUsernames; ui++) {
        const username = usernames[ui];

        // Skip very short usernames (high FP risk)
        if (username.length < 3) continue;

        // Run checks in batches of 12 for speed
        const batches = [];
        for (let i = 0; i < platformsToCheck.length; i += 12) {
            batches.push(platformsToCheck.slice(i, i + 12));
        }

        for (const batch of batches) {
            const promises = batch.map(async (platform) => {
                try {
                    const url = platform.url.replace('{u}', encodeURIComponent(username));
                    const response = await axios.get(url, {
                        headers: {
                            'User-Agent': UA,
                            'Accept': 'text/html,application/xhtml+xml,application/json',
                            'Accept-Language': 'en-US,en;q=0.9',
                        },
                        timeout: 7000,
                        maxRedirects: 2,
                        validateStatus: s => s < 500,
                    });

                    if (response.status === 200) {
                        const body = (typeof response.data === 'string'
                            ? response.data
                            : JSON.stringify(response.data)
                        ).substring(0, 80000);

                        const lowerBody = body.toLowerCase();

                        // Primary check: explicit "not found" error string from platform definition
                        if (platform.errorStr) {
                            const errLower = platform.errorStr.toLowerCase();
                            if (lowerBody.includes(errLower)) return; // definitely not found
                        }

                        // Secondary check: comprehensive not-found patterns
                        const isNotFound = NOT_FOUND_PATTERNS.some(ind => lowerBody.includes(ind));
                        if (isNotFound) return;

                        // Tertiary check: page title for 404-like content
                        const titleMatch = body.match(/<title[^>]*>([^<]{1,200})<\/title>/i);
                        if (titleMatch) {
                            const titleLower = titleMatch[1].toLowerCase();
                            if (NOT_FOUND_PATTERNS.some(p => titleLower.includes(p))) return;
                        }

                        // Verification: username must appear in page for it to be a real profile
                        if (!verifyUsernameInPage(body, username, platform)) return;

                        found.push({
                            platform: platform.name,
                            category: platform.cat,
                            username,
                            url,
                            confidence: HIGH_FP_PLATFORMS.has(platform.name) ? 0.65 : 0.80,
                        });

                    } else if (response.status === 301 || response.status === 302) {
                        // Redirects to login/home = not found
                        const location = (response.headers.location || '').toLowerCase();
                        if (location.includes('login') || location.includes('home') || location.includes('/')) {
                            return; // likely redirected to homepage = user doesn't exist
                        }
                    }
                } catch (err) {
                    // Timeout or connection error — skip
                }
            });

            await Promise.all(promises);
        }
    }

    if (found.length > 0) {
        // Group by category
        const byCat = {};
        found.forEach(f => {
            if (!byCat[f.category]) byCat[f.category] = [];
            byCat[f.category].push(f);
        });

        // Create result for each found profile — use per-platform confidence
        found.forEach(f => {
            results.push({
                source: 'WhatsMyName',
                type: 'username_match',
                confidence: f.confidence || 0.75,
                data: {
                    query,
                    platform: f.platform,
                    category: f.category,
                    username: f.username,
                    url: f.url,
                    link: f.url,
                    verified: (f.confidence || 0.75) >= 0.80,
                }
            });
        });

        // Summary result
        results.push({
            source: 'WhatsMyName',
            type: 'enumeration_summary',
            confidence: 0.9,
            data: {
                query,
                totalPlatformsChecked: platformsToCheck.length * maxUsernames,
                totalFound: found.length,
                platformsByCategory: Object.fromEntries(Object.entries(byCat).map(([k, v]) => [k, v.length])),
                usernameTested: usernames.slice(0, maxUsernames),
                link: `https://whatsmyname.app/`,
            }
        });
    }

    return results;
}

module.exports = { whatsMyNameSearch };
