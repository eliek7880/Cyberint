const axios = require('axios');
async function urlAnalyzerSearch(query, type) {
    const results = [];
    const domain = query.replace(/^https?:\/\//, '').split('/')[0];
    try {
        const res = await axios.get(`https://urlscan.io/api/v1/search/?q=domain:${domain}&size=5`, { timeout: 15000 });
        if (res.data.results && res.data.results.length > 0) {
            results.push({ source: 'URLAnalyzer', type: 'url_analysis', confidence: 0.85, data: {
                domain, scanCount: res.data.total || res.data.results.length,
                recentScans: res.data.results.slice(0, 5).map(s => ({
                    url: s.page?.url, title: s.page?.title, ip: s.page?.ip, server: s.page?.server, date: s.task?.time
                })),
                severity: 'INFO', link: `https://urlscan.io/search/#domain:${domain}`
            }});
        }
    } catch (e) { /* urlscan may rate limit */ }
    try {
        const res = await axios.post('http://checkurl.phishtank.com/checkurl/', `url=https://${domain}&format=json&app_key=`, {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, timeout: 15000
        });
        if (res.data && res.data.results) {
            results.push({ source: 'URLAnalyzer', type: 'phishing_check', confidence: 0.9, data: {
                domain, isPhishing: res.data.results.in_database && res.data.results.valid,
                phishId: res.data.results.phish_id, verified: res.data.results.verified === 'yes',
                severity: res.data.results.in_database ? 'CRITICAL' : 'LOW',
                link: res.data.results.phish_detail_page || ''
            }});
        }
    } catch (e) { /* phishtank may be down */ }
    if (results.length === 0) {
        results.push({ source: 'URLAnalyzer', type: 'url_analysis', confidence: 0.5, data: { domain, note: 'No URL scan results found', severity: 'LOW', link: '' }});
    }
    return results;
}
module.exports = { urlAnalyzerSearch };
