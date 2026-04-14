const axios = require('axios');
const cheerio = require('cheerio');
async function passiveDNSSearch(query, type) {
    const results = [];
    const domain = query.replace(/^https?:\/\//, '').split('/')[0];
    try {
        const res = await axios.get(`https://rapiddns.io/s/${domain}?full=1`, { timeout: 15000, headers: { 'User-Agent': 'Mozilla/5.0' } });
        const $ = cheerio.load(res.data);
        const records = [];
        $('table tbody tr').each((i, el) => {
            if (i > 50) return;
            const cols = $(el).find('td');
            if (cols.length >= 3) {
                records.push({ name: $(cols[0]).text().trim(), type: $(cols[1]).text().trim(), value: $(cols[2]).text().trim() });
            }
        });
        if (records.length > 0) {
            results.push({ source: 'PassiveDNS', type: 'passive_dns_record', confidence: 0.8, data: {
                domain, totalRecords: records.length, records: records.slice(0, 30),
                uniqueIPs: [...new Set(records.filter(r => r.type === 'A').map(r => r.value))],
                severity: records.length > 20 ? 'MEDIUM' : 'LOW', link: `https://rapiddns.io/s/${domain}`
            }});
        }
    } catch (e) { /* rapiddns may be down */ }
    try {
        const res = await axios.get(`https://www.circl.lu/pdns/query/${domain}`, { timeout: 15000, headers: { Accept: 'application/json' } });
        if (Array.isArray(res.data) && res.data.length > 0) {
            results.push({ source: 'PassiveDNS', type: 'passive_dns_record', confidence: 0.85, data: {
                domain, source: 'CIRCL', totalRecords: res.data.length,
                records: res.data.slice(0, 20).map(r => ({ name: r.rrname, type: r.rrtype, value: r.rdata, firstSeen: r.time_first, lastSeen: r.time_last })),
                severity: 'INFO', link: 'https://www.circl.lu/services/passive-dns/'
            }});
        }
    } catch (e) { /* CIRCL may require auth */ }
    return results;
}
module.exports = { passiveDNSSearch };
