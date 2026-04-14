const axios = require('axios');
async function fileHashSearch(query, type) {
    const results = [];
    const hash = query.trim();
    const configManager = require('../configManager');
    try {
        const vtKey = configManager.getApiKey('virustotal');
        if (vtKey) {
            const res = await axios.get(`https://www.virustotal.com/api/v3/files/${hash}`, {
                headers: { 'x-apikey': vtKey }, timeout: 15000
            });
            const attrs = res.data.data?.attributes || {};
            const stats = attrs.last_analysis_stats || {};
            results.push({ source: 'FileHash', type: 'file_hash_analysis', confidence: 0.95, data: {
                hash, fileName: attrs.meaningful_name || attrs.names?.[0] || '',
                detections: stats.malicious || 0, totalEngines: (stats.malicious || 0) + (stats.undetected || 0) + (stats.harmless || 0),
                verdict: stats.malicious > 0 ? 'MALICIOUS' : 'CLEAN', fileType: attrs.type_description || '',
                size: attrs.size, firstSubmission: attrs.first_submission_date ? new Date(attrs.first_submission_date * 1000).toISOString() : '',
                severity: stats.malicious > 5 ? 'CRITICAL' : stats.malicious > 0 ? 'HIGH' : 'LOW',
                link: `https://www.virustotal.com/gui/file/${hash}`
            }});
        }
    } catch (e) { /* VT may not have the hash */ }
    try {
        const res = await axios.post('https://mb-api.abuse.ch/api/v1/', `query=get_info&hash=${hash}`, {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, timeout: 15000
        });
        if (res.data.query_status === 'ok' && res.data.data && res.data.data.length > 0) {
            const d = res.data.data[0];
            results.push({ source: 'FileHash', type: 'malware_match', confidence: 0.95, data: {
                hash, malwareFamily: d.signature || 'Unknown', fileName: d.file_name,
                fileType: d.file_type, fileSize: d.file_size, firstSeen: d.first_seen, lastSeen: d.last_seen,
                reporter: d.reporter, tags: d.tags || [],
                severity: 'CRITICAL', link: `https://bazaar.abuse.ch/sample/${hash}/`
            }});
        }
    } catch (e) { /* MalwareBazaar may not have it */ }
    if (results.length === 0) {
        results.push({ source: 'FileHash', type: 'file_hash_analysis', confidence: 0.3, data: { hash, verdict: 'NOT_FOUND', note: 'Hash not found in databases', severity: 'LOW', link: '' }});
    }
    return results;
}
module.exports = { fileHashSearch };
