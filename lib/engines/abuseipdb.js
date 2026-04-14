const axios = require('axios');
const dns = require('dns').promises;
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function abuseipdbSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];

    const apiKey = getApiKey('abuseipdb');
    if (!apiKey) return [];

    let targetIP = query;

    // Resolve domain to IP if needed
    if (queryType === 'domain') {
        try {
            const addresses = await dns.resolve4(query);
            targetIP = addresses[0];
        } catch (e) {
            return [];
        }
    }

    if (!targetIP) return [];

    const results = [];

    try {
        const res = await axios.get('https://api.abuseipdb.com/api/v2/check', {
            params: {
                ipAddress: targetIP,
                maxAgeInDays: 90,
                verbose: true,
            },
            headers: {
                'Key': apiKey,
                'Accept': 'application/json',
                'User-Agent': UA,
            },
            timeout: 15000,
            validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data && res.data.data) {
            const d = res.data.data;
            const score = d.abuseConfidenceScore || 0;

            let severity = 'INFO';
            if (score >= 80) severity = 'CRITICAL';
            else if (score >= 50) severity = 'HIGH';
            else if (score >= 20) severity = 'MEDIUM';
            else if (d.totalReports > 0) severity = 'LOW';

            results.push({
                source: 'AbuseIPDB',
                type: 'ip_abuse_report',
                confidence: score > 0 ? Math.min(0.99, 0.5 + score / 200) : 0.3,
                data: {
                    query,
                    ip: d.ipAddress,
                    abuseScore: score,
                    totalReports: d.totalReports || 0,
                    numDistinctUsers: d.numDistinctUsers || 0,
                    lastReportedAt: d.lastReportedAt || null,
                    countryCode: d.countryCode || 'N/A',
                    countryName: d.countryName || 'N/A',
                    usageType: d.usageType || 'N/A',
                    isp: d.isp || 'N/A',
                    domain: d.domain || 'N/A',
                    isTor: d.isTor || false,
                    isPublic: d.isPublic !== false,
                    isWhitelisted: d.isWhitelisted || false,
                    recentReports: (d.reports || []).slice(0, 10).map(r => ({
                        reportedAt: r.reportedAt,
                        comment: (r.comment || '').substring(0, 200),
                        categories: r.categories || [],
                        countryCode: r.reporterCountryCode,
                    })),
                    severity,
                    link: `https://www.abuseipdb.com/check/${d.ipAddress}`,
                    warning: score >= 50
                        ? `🚨 IP ${d.ipAddress} has ${score}% abuse confidence score — ${d.totalReports} reports from ${d.numDistinctUsers} users`
                        : score > 0
                            ? `⚠️ IP ${d.ipAddress} has ${d.totalReports} abuse report(s) (${score}% confidence)`
                            : `✅ IP ${d.ipAddress} has no abuse reports in the last 90 days`,
                },
            });
        }
    } catch (e) { }

    return results;
}

module.exports = { abuseipdbSearch };
