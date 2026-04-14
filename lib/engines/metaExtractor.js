const axios = require('axios');
async function metaExtractorSearch(query, type) {
    const results = [];
    const domain = query.replace(/^https?:\/\//, '').split('/')[0];
    const paths = ['/robots.txt', '/favicon.ico', '/sitemap.xml', '/humans.txt', '/.well-known/security.txt'];
    for (const p of paths) {
        try {
            const res = await axios.head(`https://${domain}${p}`, { timeout: 8000, validateStatus: s => s < 500 });
            if (res.status === 200) {
                results.push({ source: 'MetaExtractor', type: 'metadata_extraction', confidence: 0.7, data: {
                    file: p, domain, contentType: res.headers['content-type'] || '',
                    server: res.headers['server'] || '', lastModified: res.headers['last-modified'] || '',
                    contentLength: res.headers['content-length'] || '', etag: res.headers['etag'] || '',
                    xPoweredBy: res.headers['x-powered-by'] || '',
                    severity: p === '/.well-known/security.txt' ? 'INFO' : (res.headers['x-powered-by'] ? 'MEDIUM' : 'LOW'),
                    link: `https://${domain}${p}`
                }});
            }
        } catch (e) { /* file not accessible */ }
    }
    return results;
}
module.exports = { metaExtractorSearch };
