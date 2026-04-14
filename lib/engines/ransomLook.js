const axios = require('axios');

const RANSOMLOOK_API = 'https://www.ransomlook.io/api';
const RANSOMWARE_LIVE_API = 'https://api.ransomware.live/v2';

async function ransomLookSearch(query, queryType) {
    if (!['domain', 'company', 'name'].includes(queryType)) return [];
    const results = [];
    const keyword = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();

    // Source 1: RansomLook API
    try {
        const res = await axios.get(`${RANSOMLOOK_API}/victims`, {
            timeout: 15000,
            headers: { 'User-Agent': 'OSINT-Scanner/1.0' },
        });
        if (Array.isArray(res.data)) {
            const matches = res.data.filter(v => {
                const name = (v.victim || v.post_title || '').toLowerCase();
                const url = (v.url || v.website || '').toLowerCase();
                return name.includes(keyword) || url.includes(keyword);
            });
            for (const v of matches.slice(0, 20)) {
                results.push({
                    source: 'RansomLook',
                    type: 'ransomware_victim',
                    confidence: 0.85,
                    data: {
                        victim: v.victim || v.post_title || keyword,
                        group: v.group_name || v.group || 'Unknown',
                        date: v.discovered || v.published || v.date || '',
                        url: v.url || v.website || '',
                        description: v.description || '',
                        country: v.country || '',
                        sector: v.activity || v.sector || '',
                        severity: 'CRITICAL',
                        sourceApi: 'ransomlook',
                    },
                });
            }
        }
    } catch { /* RansomLook unreachable */ }

    // Source 2: ransomware.live API
    try {
        const res = await axios.get(`${RANSOMWARE_LIVE_API}/victims`, {
            timeout: 15000,
            headers: { 'User-Agent': 'OSINT-Scanner/1.0' },
        });
        if (Array.isArray(res.data)) {
            const matches = res.data.filter(v => {
                const name = (v.post_title || v.victim || '').toLowerCase();
                const url = (v.post_url || v.website || '').toLowerCase();
                return name.includes(keyword) || url.includes(keyword);
            });
            for (const v of matches.slice(0, 20)) {
                // Deduplicate against RansomLook results
                const isDupe = results.some(r =>
                    r.data.victim === (v.post_title || v.victim) &&
                    r.data.group === (v.group_name || v.group)
                );
                if (isDupe) continue;

                results.push({
                    source: 'RansomLook',
                    type: 'ransomware_victim',
                    confidence: 0.85,
                    data: {
                        victim: v.post_title || v.victim || keyword,
                        group: v.group_name || v.group || 'Unknown',
                        date: v.discovered || v.published || '',
                        url: v.post_url || v.website || '',
                        description: v.description || '',
                        country: v.country || '',
                        sector: v.activity || '',
                        severity: 'CRITICAL',
                        sourceApi: 'ransomware.live',
                    },
                });
            }
        }
    } catch { /* ransomware.live unreachable */ }

    // Source 3: RansomLook group listing (for context)
    try {
        const res = await axios.get(`${RANSOMLOOK_API}/groups`, {
            timeout: 10000,
            headers: { 'User-Agent': 'OSINT-Scanner/1.0' },
        });
        if (Array.isArray(res.data)) {
            // Get recent posts from groups mentioning the target
            for (const group of res.data.slice(0, 50)) {
                if (Array.isArray(group.posts)) {
                    const matching = group.posts.filter(p =>
                        (p.post_title || '').toLowerCase().includes(keyword)
                    );
                    for (const post of matching.slice(0, 5)) {
                        const isDupe = results.some(r =>
                            r.data.victim === post.post_title &&
                            r.data.group === group.name
                        );
                        if (isDupe) continue;

                        results.push({
                            source: 'RansomLook',
                            type: 'ransomware_post',
                            confidence: 0.8,
                            data: {
                                victim: post.post_title || keyword,
                                group: group.name || 'Unknown',
                                date: post.discovered || post.published || '',
                                groupUrl: group.url || '',
                                severity: 'HIGH',
                            },
                        });
                    }
                }
            }
        }
    } catch { /* groups endpoint unreachable */ }

    // Summary
    const uniqueGroups = [...new Set(results.filter(r => r.data.group).map(r => r.data.group))];
    results.push({
        source: 'RansomLook',
        type: 'ransomware_summary',
        confidence: 1.0,
        data: {
            totalFindings: results.length,
            uniqueGroups: uniqueGroups.length,
            groups: uniqueGroups,
            severity: results.length > 0 ? 'CRITICAL' : 'INFO',
            keyword,
        },
    });

    return results;
}

module.exports = { ransomLookSearch };
