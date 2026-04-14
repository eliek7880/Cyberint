const axios = require('axios');
async function gitlabSecretsSearch(query, type) {
    const results = [];
    const searchTerm = query.replace(/^https?:\/\//, '').split('/')[0];
    try {
        const res = await axios.get(`https://gitlab.com/api/v4/search?scope=blobs&search=${encodeURIComponent(searchTerm)}`, { timeout: 15000 });
        if (Array.isArray(res.data)) {
            for (const item of res.data.slice(0, 10)) {
                const isSecret = /api[_-]?key|password|secret|token|credential|private[_-]?key/i.test(item.data || '');
                if (isSecret || item.filename?.match(/\.(env|key|pem|yml|yaml|conf|cfg)$/)) {
                    results.push({ source: 'GitLabSecrets', type: 'code_exposure', confidence: 0.8, data: {
                        platform: 'GitLab', project: item.project_id, filename: item.filename,
                        snippet: (item.data || '').substring(0, 200), ref: item.ref,
                        severity: isSecret ? 'HIGH' : 'MEDIUM',
                        link: `https://gitlab.com/search?search=${encodeURIComponent(searchTerm)}&scope=blobs`
                    }});
                }
            }
        }
    } catch (e) { /* GitLab rate limit */ }
    try {
        const res = await axios.get(`https://sourcegraph.com/.api/search/stream?q=${encodeURIComponent(searchTerm + ' type:file count:5')}`, {
            timeout: 15000, headers: { Accept: 'text/event-stream' }
        });
        // Sourcegraph SSE: try to extract JSON from response
        const matches = (res.data || '').match(/\{"type":"content".*?\}/g) || [];
        for (const m of matches.slice(0, 5)) {
            try {
                const parsed = JSON.parse(m);
                if (parsed.name) {
                    results.push({ source: 'GitLabSecrets', type: 'code_exposure', confidence: 0.7, data: {
                        platform: 'Sourcegraph', repo: parsed.repository || '', filename: parsed.name || parsed.path || '',
                        snippet: (parsed.content || '').substring(0, 200),
                        severity: 'MEDIUM', link: `https://sourcegraph.com/search?q=${encodeURIComponent(searchTerm)}`
                    }});
                }
            } catch (pe) { /* skip */ }
        }
    } catch (e) { /* sourcegraph error */ }
    return results;
}
module.exports = { gitlabSecretsSearch };
