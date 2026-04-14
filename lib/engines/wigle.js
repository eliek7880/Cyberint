const axios = require('axios');
async function wigleSearch(query, type) {
    const results = [];
    const configManager = require('../configManager');
    const apiKey = configManager.getApiKey('wigle');
    if (!apiKey) {
        results.push({ source: 'WiGLE', type: 'wifi_network', confidence: 0.3, data: {
            note: 'WiGLE API key not configured. Add key in Settings to enable WiFi network OSINT.',
            severity: 'LOW', link: 'https://wigle.net/'
        }});
        return results;
    }
    try {
        const searchParam = type === 'mac' ? `netid=${encodeURIComponent(query)}` : `city=${encodeURIComponent(query)}`;
        const res = await axios.get(`https://api.wigle.net/api/v2/network/search?${searchParam}`, {
            headers: { Authorization: `Basic ${Buffer.from(apiKey + ':').toString('base64')}` }, timeout: 15000
        });
        if (res.data.results && res.data.results.length > 0) {
            for (const net of res.data.results.slice(0, 15)) {
                results.push({ source: 'WiGLE', type: 'wifi_network', confidence: 0.8, data: {
                    ssid: net.ssid, encryption: net.encryption, channel: net.channel,
                    lat: net.trilat, lon: net.trilong, firstSeen: net.firsttime, lastSeen: net.lasttime,
                    netid: net.netid, type: net.type,
                    severity: net.encryption === 'none' ? 'HIGH' : 'LOW',
                    link: `https://wigle.net/search?netid=${net.netid}`
                }});
            }
        }
    } catch (e) {
        results.push({ source: 'WiGLE', type: 'engine_error', confidence: 0, data: { error: e.message } });
    }
    return results;
}
module.exports = { wigleSearch };
