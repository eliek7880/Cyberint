const axios = require('axios');
async function macLookupSearch(query, type) {
    const results = [];
    const mac = query.trim().replace(/[:-]/g, '').substring(0, 12).toUpperCase();
    const formatted = mac.match(/.{1,2}/g)?.join(':') || mac;
    try {
        const res = await axios.get(`https://api.macvendors.com/${encodeURIComponent(formatted)}`, { timeout: 10000 });
        if (res.data && typeof res.data === 'string') {
            const isVirtual = /vmware|virtual|hyper-v|parallels|qemu|xen/i.test(res.data);
            results.push({ source: 'MACLookup', type: 'mac_vendor', confidence: 0.9, data: {
                mac: formatted, vendor: res.data, oui_prefix: mac.substring(0, 6),
                is_virtual: isVirtual,
                severity: isVirtual ? 'MEDIUM' : 'LOW',
                link: `https://macvendors.com/?q=${formatted}`
            }});
        }
    } catch (e) {
        if (e.response?.status === 404) {
            results.push({ source: 'MACLookup', type: 'mac_vendor', confidence: 0.6, data: { mac: formatted, vendor: 'Unknown/Not found', oui_prefix: mac.substring(0, 6), severity: 'LOW', link: '' }});
        } else {
            results.push({ source: 'MACLookup', type: 'engine_error', confidence: 0, data: { error: e.message } });
        }
    }
    return results;
}
module.exports = { macLookupSearch };
