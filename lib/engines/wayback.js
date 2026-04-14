const axios = require('axios');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const delay = ms => new Promise(r => setTimeout(r, ms));

async function waybackSearch(query, queryType) {
    if (queryType !== 'domain') return [];
    const results = [];

    // 1. CDX API — get all snapshots for this domain
    try {
        const res = await axios.get(`https://web.archive.org/cdx/search/cdx`, {
            params: {
                url: `*.${query}`,
                output: 'json',
                fl: 'timestamp,original,mimetype,statuscode,digest',
                collapse: 'urlkey',
                limit: 200,
                filter: 'statuscode:200',
            },
            timeout: 15000,
        });

        if (res.data && Array.isArray(res.data) && res.data.length > 1) {
            const rows = res.data.slice(1); // Skip header row
            const urls = [...new Set(rows.map(r => r[1]))];
            const timestamps = rows.map(r => r[0]).sort();

            // Find interesting archived pages
            const interestingPatterns = /admin|login|api|backup|config|\.env|\.git|test|staging|dev|internal|secret|private|dashboard|phpmyadmin|wp-admin/i;
            const interestingPages = urls.filter(u => interestingPatterns.test(u));

            // Find old subdomains
            const subdomains = [...new Set(urls.map(u => {
                try { return new URL(u).hostname; } catch (e) { return null; }
            }).filter(h => h && h.endsWith(query) && h !== query))];

            results.push({
                source: 'Wayback',
                type: 'wayback_summary',
                confidence: 0.9,
                data: {
                    domain: query,
                    totalSnapshots: rows.length,
                    uniqueUrls: urls.length,
                    oldestSnapshot: timestamps[0] ? formatWaybackDate(timestamps[0]) : null,
                    newestSnapshot: timestamps[timestamps.length - 1] ? formatWaybackDate(timestamps[timestamps.length - 1]) : null,
                    historicalSubdomains: subdomains.slice(0, 50),
                    interestingPages: interestingPages.slice(0, 30),
                    severity: interestingPages.length > 5 ? 'HIGH' : 'MEDIUM',
                    link: `https://web.archive.org/web/*/${query}`,
                },
            });

            // Individual interesting pages
            interestingPages.slice(0, 15).forEach(url => {
                const ts = rows.find(r => r[1] === url)?.[0];
                const category = getUrlCategory(url);
                results.push({
                    source: 'Wayback',
                    type: 'wayback_finding',
                    confidence: 0.7,
                    data: {
                        url,
                        archivedUrl: ts ? `https://web.archive.org/web/${ts}/${url}` : null,
                        link: ts ? `https://web.archive.org/web/${ts}/${url}` : url,
                        category,
                        timestamp: ts ? formatWaybackDate(ts) : null,
                        severity: category === 'admin_panel' || category === 'config_file' ? 'HIGH' : 'MEDIUM',
                        message: `Archived ${category.replace(/_/g, ' ')} page found`,
                    },
                });
            });

            // Historical subdomains
            if (subdomains.length > 0) {
                results.push({
                    source: 'Wayback',
                    type: 'wayback_subdomains',
                    confidence: 0.8,
                    data: {
                        domain: query,
                        subdomains: subdomains.slice(0, 50),
                        totalFound: subdomains.length,
                        severity: 'MEDIUM',
                        message: `${subdomains.length} historical subdomain(s) discovered via Wayback Machine`,
                    },
                });
            }
        }
    } catch (e) { }

    // 2. Check for deleted sensitive pages (in parallel)
    const sensitiveUrls = [
        `https://${query}/.env`,
        `https://${query}/.git/config`,
        `https://${query}/wp-config.php`,
        `https://${query}/phpinfo.php`,
        `https://${query}/server-status`,
        `https://${query}/backup.sql`,
        `https://${query}/.htpasswd`,
        `https://${query}/robots.txt`,
    ];

    const sensitiveChecks = sensitiveUrls.map(url =>
        axios.get(`https://web.archive.org/cdx/search/cdx`, {
            params: {
                url,
                output: 'json',
                fl: 'timestamp,statuscode',
                limit: 1,
                filter: 'statuscode:200',
            },
            timeout: 8000,
        }).then(res => {
            if (res.data && res.data.length > 1) {
                const ts = res.data[1][0];
                results.push({
                    source: 'Wayback',
                    type: 'sensitive_archive',
                    confidence: 0.85,
                    data: {
                        url,
                        archivedUrl: `https://web.archive.org/web/${ts}/${url}`,
                        link: `https://web.archive.org/web/${ts}/${url}`,
                        timestamp: formatWaybackDate(ts),
                        severity: 'CRITICAL',
                        warning: `🚨 Sensitive file "${url.split('/').pop()}" was archived — may contain credentials or configs!`,
                    },
                });
            }
        }).catch(() => { /* ignore */ })
    );

    await Promise.allSettled(sensitiveChecks);

    return results;
}

function formatWaybackDate(ts) {
    if (!ts || ts.length < 8) return ts;
    return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}`;
}

function getUrlCategory(url) {
    const u = url.toLowerCase();
    if (/admin|dashboard|panel|cpanel/.test(u)) return 'admin_panel';
    if (/login|signin|auth/.test(u)) return 'login_page';
    if (/api|swagger|graphql/.test(u)) return 'api_endpoint';
    if (/\.env|config|\.git|\.htaccess/.test(u)) return 'config_file';
    if (/backup|dump|\.sql|\.bak/.test(u)) return 'backup_file';
    if (/test|staging|dev|internal/.test(u)) return 'dev_environment';
    if (/phpmyadmin|adminer|wp-admin/.test(u)) return 'db_admin';
    return 'interesting_page';
}

module.exports = { waybackSearch };
