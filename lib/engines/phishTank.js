const axios = require('axios');
async function phishTankSearch(query, type) {
    const results = [];
    const domain = query.replace(/^https?:\/\//, '').split('/')[0];
    try {
        const res = await axios.post('https://urlhaus-api.abuse.ch/v1/host/', `host=${domain}`, {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, timeout: 15000
        });
        if (res.data.query_status === 'ok' && res.data.urls && res.data.urls.length > 0) {
            for (const url of res.data.urls.slice(0, 10)) {
                results.push({ source: 'PhishTank', type: 'malware_url', confidence: 0.9, data: {
                    domain, url: url.url, threat: url.threat || 'malware', status: url.url_status,
                    dateAdded: url.date_added, tags: url.tags || [],
                    severity: url.threat === 'malware_download' ? 'CRITICAL' : 'HIGH',
                    link: url.urlhaus_reference || ''
                }});
            }
        }
    } catch (e) { /* urlhaus error */ }
    return results;
}
module.exports = { phishTankSearch };
