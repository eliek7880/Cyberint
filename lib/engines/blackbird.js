const axios = require('axios');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// ADDITIONAL PLATFORMS (not in WhatsMyName engine)
// Focus: niche communities, regional, tech, and dark/gray platforms
const BLACKBIRD_SITES = [
    { name: 'Exploit.in Forum', cat: 'hacker', url: 'https://exploit.in/members/?username={u}', type: 'dork' },
    { name: 'CrackStation', cat: 'hacker', url: 'https://crackstation.net/profile/{u}', type: 'check' },
    { name: 'Offensive Security', cat: 'hacker', url: 'https://www.offensive-security.com/labs/individual-profile/?uid={u}', type: 'check' },
    { name: 'Hack Forums', cat: 'hacker', url: 'https://hackforums.net/member.php?action=profile&username={u}', type: 'dork' },
    { name: 'RaidForums Archive', cat: 'hacker', url: 'https://raidforums.com/User-{u}', type: 'dork' },

    { name: 'Sourcehut', cat: 'dev', url: 'https://sr.ht/~{u}', type: 'check' },
    { name: 'Launchpad', cat: 'dev', url: 'https://launchpad.net/~{u}', type: 'check' },
    { name: 'Exercism', cat: 'dev', url: 'https://exercism.org/profiles/{u}', type: 'check' },
    { name: 'CoderWall', cat: 'dev', url: 'https://coderwall.com/{u}', type: 'check' },
    { name: 'Codeforces', cat: 'dev', url: 'https://codeforces.com/profile/{u}', type: 'check' },
    { name: 'Topcoder', cat: 'dev', url: 'https://www.topcoder.com/members/{u}', type: 'check' },
    { name: 'AtCoder', cat: 'dev', url: 'https://atcoder.jp/users/{u}', type: 'check' },
    { name: 'SPOJ', cat: 'dev', url: 'https://www.spoj.com/users/{u}/', type: 'check' },
    { name: 'Codeberg', cat: 'dev', url: 'https://codeberg.org/{u}', type: 'check' },
    { name: 'Gitea.com', cat: 'dev', url: 'https://gitea.com/{u}', type: 'check' },
    { name: 'Fosstodon', cat: 'dev', url: 'https://fosstodon.org/@{u}', type: 'check' },
    { name: 'Observable', cat: 'dev', url: 'https://observablehq.com/@{u}', type: 'check' },
    { name: 'Glitch', cat: 'dev', url: 'https://glitch.com/@{u}', type: 'check' },
    { name: 'Hashnode', cat: 'dev', url: 'https://{u}.hashnode.dev', type: 'check' },

    { name: 'Etherscan', cat: 'crypto', url: 'https://etherscan.io/address/{u}', type: 'check' },
    { name: 'OpenSea', cat: 'crypto', url: 'https://opensea.io/{u}', type: 'check' },
    { name: 'Rarible', cat: 'crypto', url: 'https://rarible.com/{u}', type: 'check' },

    { name: 'Minds', cat: 'alt-social', url: 'https://www.minds.com/{u}', type: 'check' },
    { name: 'Gettr', cat: 'alt-social', url: 'https://gettr.com/user/{u}', type: 'check' },
    { name: 'Truth Social', cat: 'alt-social', url: 'https://truthsocial.com/@{u}', type: 'check' },
    { name: 'Parler', cat: 'alt-social', url: 'https://parler.com/user/{u}', type: 'check' },
    { name: 'Diaspora', cat: 'alt-social', url: 'https://diaspora.social/people/{u}', type: 'check' },
    { name: 'Lemmy', cat: 'alt-social', url: 'https://lemmy.ml/u/{u}', type: 'check' },
    { name: 'Kbin', cat: 'alt-social', url: 'https://kbin.social/u/{u}', type: 'check' },
    { name: 'Cohost', cat: 'alt-social', url: 'https://cohost.org/{u}', type: 'check' },

    { name: 'Deezer', cat: 'music', url: 'https://www.deezer.com/profile/{u}', type: 'check' },
    { name: 'Discogs', cat: 'music', url: 'https://www.discogs.com/user/{u}', type: 'check' },
    { name: 'Rate Your Music', cat: 'music', url: 'https://rateyourmusic.com/~{u}', type: 'check' },
    { name: 'Apple Music', cat: 'music', url: 'https://music.apple.com/profile/{u}', type: 'check' },

    { name: 'Pixiv', cat: 'art', url: 'https://www.pixiv.net/en/users/{u}', type: 'check' },
    { name: 'Newgrounds', cat: 'art', url: 'https://{u}.newgrounds.com', type: 'check' },
    { name: 'Redbubble', cat: 'art', url: 'https://www.redbubble.com/people/{u}', type: 'check' },
    { name: 'Society6', cat: 'art', url: 'https://society6.com/{u}', type: 'check' },
    { name: 'Canva', cat: 'art', url: 'https://www.canva.com/p/{u}/', type: 'check' },
    { name: 'Figma Community', cat: 'art', url: 'https://www.figma.com/@{u}', type: 'check' },

    { name: 'Epic Games', cat: 'gaming', url: 'https://store.epicgames.com/u/{u}', type: 'check' },
    { name: 'Roblox (alt)', cat: 'gaming', url: 'https://www.roblox.com/users/profile?username={u}', type: 'check' },
    { name: 'Fortnite Tracker', cat: 'gaming', url: 'https://fortnitetracker.com/profile/all/{u}', type: 'check' },
    { name: 'Valorant Tracker', cat: 'gaming', url: 'https://tracker.gg/valorant/profile/riot/{u}', type: 'check' },
    { name: 'osu!', cat: 'gaming', url: 'https://osu.ppy.sh/users/{u}', type: 'check' },
    { name: 'Speedrun.com', cat: 'gaming', url: 'https://www.speedrun.com/user/{u}', type: 'check' },
    { name: 'Lichess', cat: 'gaming', url: 'https://lichess.org/@/{u}', type: 'check' },
    { name: 'AniList', cat: 'anime', url: 'https://anilist.co/user/{u}/', type: 'check' },
    { name: 'MyAnimeList', cat: 'anime', url: 'https://myanimelist.net/profile/{u}', type: 'check' },
    { name: 'Letterboxd', cat: 'media', url: 'https://letterboxd.com/{u}/', type: 'check' },
    { name: 'Goodreads', cat: 'media', url: 'https://www.goodreads.com/{u}', type: 'check' },
    { name: 'IMDb', cat: 'media', url: 'https://www.imdb.com/user/{u}/', type: 'check' },

    { name: 'Habr', cat: 'regional', url: 'https://habr.com/en/users/{u}/', type: 'check' },
    { name: 'Pikabu', cat: 'regional', url: 'https://pikabu.ru/@{u}', type: 'check' },
    { name: 'Zhihu', cat: 'regional', url: 'https://www.zhihu.com/people/{u}', type: 'check' },
    { name: 'Douban', cat: 'regional', url: 'https://www.douban.com/people/{u}/', type: 'check' },
    { name: 'Weibo', cat: 'regional', url: 'https://weibo.com/{u}', type: 'check' },
    { name: 'Line', cat: 'regional', url: 'https://timeline.line.me/user/{u}', type: 'check' },
    { name: 'Taringa', cat: 'regional', url: 'https://www.taringa.net/{u}', type: 'check' },

    { name: 'Coursera', cat: 'education', url: 'https://www.coursera.org/user/{u}', type: 'check' },
    { name: 'Udemy', cat: 'education', url: 'https://www.udemy.com/user/{u}/', type: 'check' },
    { name: 'Khan Academy', cat: 'education', url: 'https://www.khanacademy.org/profile/{u}', type: 'check' },
    { name: 'Duolingo', cat: 'education', url: 'https://www.duolingo.com/profile/{u}', type: 'check' },

    { name: 'XDA Forums', cat: 'forum', url: 'https://xdaforums.com/m/{u}/', type: 'check' },
    { name: 'Hacker News Bio', cat: 'forum', url: 'https://news.ycombinator.com/user?id={u}', type: 'check' },
    { name: 'F-Droid', cat: 'forum', url: 'https://forum.f-droid.org/u/{u}', type: 'check' },
    { name: 'Lobste.rs', cat: 'forum', url: 'https://lobste.rs/u/{u}', type: 'check' },

    { name: 'Upwork', cat: 'freelance', url: 'https://www.upwork.com/freelancers/~{u}', type: 'check' },
    { name: 'Freelancer', cat: 'freelance', url: 'https://www.freelancer.com/u/{u}', type: 'check' },
    { name: 'Guru', cat: 'freelance', url: 'https://www.guru.com/freelancers/{u}', type: 'check' },
    { name: 'Toptal', cat: 'freelance', url: 'https://www.toptal.com/resume/{u}', type: 'check' },

    { name: 'Replit Profile', cat: 'code', url: 'https://replit.com/@{u}', type: 'check' },
    { name: 'JSFiddle', cat: 'code', url: 'https://jsfiddle.net/user/{u}/', type: 'check' },
    { name: 'RunKit', cat: 'code', url: 'https://runkit.com/{u}', type: 'check' },
    { name: 'CodeSandbox', cat: 'code', url: 'https://codesandbox.io/u/{u}', type: 'check' },
    { name: 'StackBlitz', cat: 'code', url: 'https://stackblitz.com/@{u}', type: 'check' },

    { name: 'Linktree', cat: 'link', url: 'https://linktr.ee/{u}', type: 'check' },
    { name: 'Carrd', cat: 'link', url: 'https://{u}.carrd.co', type: 'check' },
    { name: 'Bio.link', cat: 'link', url: 'https://bio.link/{u}', type: 'check' },
    { name: 'Beacons', cat: 'link', url: 'https://beacons.ai/{u}', type: 'check' },
    { name: 'Notion', cat: 'other', url: 'https://notion.so/{u}', type: 'check' },
    { name: 'Gumroad', cat: 'commerce', url: 'https://{u}.gumroad.com', type: 'check' },
    { name: 'LeetCode (alt)', cat: 'dev', url: 'https://leetcode.com/u/{u}/', type: 'check' },
    { name: 'Twitch (alt)', cat: 'gaming', url: 'https://api.twitch.tv/helix/users?login={u}', type: 'dork' },
    { name: 'Itch.io', cat: 'gaming', url: 'https://{u}.itch.io', type: 'check' },
    { name: 'Archive.org', cat: 'other', url: 'https://archive.org/details/@{u}', type: 'check' },
    { name: 'WikiData', cat: 'other', url: 'https://www.wikidata.org/wiki/User:{u}', type: 'check' },
    { name: 'Telegram (profile)', cat: 'messaging', url: 'https://t.me/{u}', type: 'check' },
    { name: 'Wire', cat: 'messaging', url: 'https://app.wire.com/auth/#login', type: 'dork' },
];

// USERNAME GENERATION
function generateUsernames(query, queryType) {
    const clean = query.toLowerCase().trim();
    const usernames = new Set();

    if (queryType === 'email') {
        const localPart = clean.split('@')[0];
        usernames.add(localPart);
        usernames.add(localPart.replace(/\./g, ''));
        usernames.add(localPart.replace(/[0-9]/g, ''));
    } else if (queryType === 'name') {
        const parts = clean.split(/\s+/);
        usernames.add(clean.replace(/\s+/g, ''));
        usernames.add(clean.replace(/\s+/g, '_'));
        usernames.add(clean.replace(/\s+/g, '.'));
        if (parts.length >= 2) {
            usernames.add(parts[0] + parts[parts.length - 1]);
            usernames.add(parts[0][0] + parts[parts.length - 1]);
            usernames.add(parts[0] + '.' + parts[parts.length - 1]);
        }
    } else {
        usernames.add(clean.replace(/[^a-z0-9]/g, ''));
    }

    return [...usernames].filter(u => u.length >= 2 && u.length <= 40);
}

// BLACKBIRD MAIN SEARCH
async function blackbirdSearch(query, queryType) {
    const results = [];
    const usernames = generateUsernames(query, queryType);
    const maxUsernames = Math.min(usernames.length, 2);
    const found = [];

    // Only check direct-check sites (skip dork-type to avoid Google rate limits)
    const checkSites = BLACKBIRD_SITES.filter(s => s.type === 'check');
    const maxSites = 80;
    const sitesToCheck = checkSites.slice(0, maxSites);

    for (let ui = 0; ui < maxUsernames; ui++) {
        const username = usernames[ui];

        // Batch requests for speed
        const batches = [];
        for (let i = 0; i < sitesToCheck.length; i += 12) {
            batches.push(sitesToCheck.slice(i, i + 12));
        }

        for (const batch of batches) {
            const promises = batch.map(async (site) => {
                try {
                    const url = site.url.replace(/\{u\}/g, username);
                    const response = await axios.get(url, {
                        headers: {
                            'User-Agent': UA,
                            'Accept': 'text/html,application/xhtml+xml',
                        },
                        timeout: 6000,
                        maxRedirects: 3,
                        validateStatus: s => s < 500,
                    });

                    if (response.status === 200) {
                        const body = (typeof response.data === 'string' ? response.data : '').substring(0, 30000);
                        const lowerBody = body.toLowerCase();

                        const notFoundIndicators = [
                            'page not found', 'not found', "doesn't exist", 'user not found',
                            '404', 'no user', 'this page is not available', 'account suspended',
                            'sorry, this page', 'hmm...this page', 'the page you',
                            'profile not found', 'does not exist', 'could not be found',
                            'no such user', 'is not registered', 'empty page',
                        ];

                        const isNotFound = notFoundIndicators.some(ind => lowerBody.includes(ind));

                        if (!isNotFound && body.length > 500) { // Ensure it's not a blank redirect page
                            found.push({
                                platform: site.name,
                                category: site.cat,
                                username,
                                url,
                            });
                        }
                    }
                } catch (err) {
                    // timeout/connection error — skip
                }
            });

            await Promise.all(promises);
        }
    }

    // Generate results
    if (found.length > 0) {
        found.forEach(f => {
            results.push({
                source: 'Blackbird',
                type: 'username_match',
                confidence: 0.7,
                data: {
                    query,
                    platform: f.platform,
                    category: f.category,
                    username: f.username,
                    url: f.url,
                    link: f.url,
                }
            });
        });

        // Behavioral profile based on categories found
        const catCounts = {};
        found.forEach(f => { catCounts[f.category] = (catCounts[f.category] || 0) + 1; });

        const profile = [];
        if (catCounts['dev'] > 1) profile.push('🖥️ Developer/Programmer');
        if (catCounts['hacker'] > 0) profile.push('🔓 Cybersecurity/Hacker community member');
        if (catCounts['gaming'] > 1) profile.push('🎮 Active gamer');
        if (catCounts['art'] > 0) profile.push('🎨 Digital artist/designer');
        if (catCounts['music'] > 0) profile.push('🎵 Music enthusiast');
        if (catCounts['crypto'] > 0) profile.push('🪙 Cryptocurrency/Web3 user');
        if (catCounts['alt-social'] > 0) profile.push('📡 Alt-platform user');
        if (catCounts['anime'] > 0) profile.push('🇯🇵 Anime/manga fan');
        if (catCounts['education'] > 0) profile.push('📚 Online learner');
        if (catCounts['freelance'] > 0) profile.push('💼 Freelancer');
        if (catCounts['regional'] > 0) profile.push('🌍 International/regional platform user');
        if (catCounts['forum'] > 0) profile.push('💬 Forum community participant');
        if (catCounts['commerce'] > 0) profile.push('🛒 Online seller');

        results.push({
            source: 'Blackbird',
            type: 'behavioral_profile',
            confidence: 0.6,
            data: {
                query,
                totalPlatformsChecked: sitesToCheck.length * maxUsernames,
                totalFound: found.length,
                platformsByCategory: catCounts,
                usernameTested: usernames.slice(0, maxUsernames),
                profile: profile.length > 0 ? profile : ['👤 Standard online presence'],
                link: 'https://github.com/p1ngul1n0/blackbird',
            }
        });
    }

    return results;
}

module.exports = { blackbirdSearch };
