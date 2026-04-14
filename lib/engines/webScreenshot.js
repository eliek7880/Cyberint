const axios = require('axios');

async function webScreenshotSearch(query, queryType) {
    if (!['domain', 'url'].includes(queryType)) return [];
    
    // Ensure URL format
    let targetUrl = query;
    if (queryType === 'domain' && !query.startsWith('http')) {
        targetUrl = `https://${query}`; // Assume https for modern screenshotting
    }

    const results = [];
    
    try {
        // Use free microlink.io API to get screenshots without needing local Chrome
        // Rate limit: 50 requests/day for free tier, but good enough for demo/base OSINT tool
        const apiUrl = `https://api.microlink.io/?url=${encodeURIComponent(targetUrl)}&screenshot=true&meta=false`;
        
        const res = await axios.get(apiUrl, { timeout: 15000 });
        
        if (res.data && res.data.data && res.data.data.screenshot) {
            const screenshotUrl = res.data.data.screenshot.url;
            results.push({
                source: 'WebScreenshot',
                type: 'website_screenshot',
                confidence: 1.0,
                data: {
                    url: targetUrl,
                    screenshotUrl: screenshotUrl,
                    severity: 'INFO',
                    warning: `📸 Interface screenshot captured for ${targetUrl}`
                }
            });
        }
    } catch (e) {
        // Microlink might throw 429 or timeout
        results.push({
            source: 'WebScreenshot',
            type: 'scan_error',
            confidence: 0,
            data: { error: `Failed to capture screenshot: ${e.message}` }
        });
    }

    return results;
}

module.exports = { webScreenshotSearch };
