const axios = require('axios');
const cheerio = require('cheerio');

const COMMON_PATTERNS = [
    '{first}.{last}',
    '{first}{last}',
    '{f}{last}',
    '{first}_{last}',
    '{first}-{last}',
    '{last}.{first}',
    '{last}{first}',
    '{first}',
    '{last}',
    '{f}.{last}',
    '{first}{l}',
];

function generateEmailPatterns(name, domain) {
    const parts = name.toLowerCase().trim().split(/\s+/);
    if (parts.length < 2) return [`${parts[0]}@${domain}`];

    const first = parts[0];
    const last = parts[parts.length - 1];
    const f = first[0];
    const l = last[0];

    return COMMON_PATTERNS.map(pattern =>
        pattern
            .replace('{first}', first)
            .replace('{last}', last)
            .replace('{f}', f)
            .replace('{l}', l)
        + '@' + domain
    );
}

async function emailHunter(query, queryType) {
    const results = [];

    if (queryType === 'domain') {
        // Try to find emails associated with this domain
        try {
            const searchUrl = `https://www.google.com/search?q=%22%40${encodeURIComponent(query)}%22+email&num=20`;
            const response = await axios.get(searchUrl, {
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                    'Accept': 'text/html',
                },
                timeout: 15000,
            });

            const $ = cheerio.load(response.data);
            const pageText = $('body').text();
            const emailRegex = new RegExp(`[a-zA-Z0-9._%+\\-]+@${query.replace('.', '\\.')}`, 'gi');
            const foundEmails = [...new Set(pageText.match(emailRegex) || [])];

            foundEmails.forEach(email => {
                results.push({
                    source: 'EmailHunter',
                    type: 'discovered_email',
                    confidence: 0.8,
                    data: {
                        email,
                        domain: query,
                        method: 'google_search',
                    }
                });
            });

            // Also try common email patterns
            const commonPrefixes = ['info', 'contact', 'admin', 'support', 'hello', 'sales', 'security', 'abuse', 'webmaster', 'postmaster'];
            commonPrefixes.forEach(prefix => {
                results.push({
                    source: 'EmailHunter',
                    type: 'predicted_email',
                    confidence: 0.4,
                    data: {
                        email: `${prefix}@${query}`,
                        domain: query,
                        method: 'common_pattern',
                    }
                });
            });
        } catch (err) {
            results.push({
                source: 'EmailHunter',
                type: 'error',
                confidence: 0,
                data: { error: err.message }
            });
        }
    } else if (queryType === 'email') {
        // Validate and gather info about a specific email
        const [localPart, domain] = query.split('@');

        results.push({
            source: 'EmailHunter',
            type: 'email_analysis',
            confidence: 0.9,
            data: {
                email: query,
                localPart,
                domain,
                format: detectFormat(localPart),
                possibleNames: guessNameFromEmail(localPart),
            }
        });

        // Search for this email online
        try {
            const searchUrl = `https://www.google.com/search?q=%22${encodeURIComponent(query)}%22&num=10`;
            const response = await axios.get(searchUrl, {
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                    'Accept': 'text/html',
                },
                timeout: 15000,
            });

            const $ = cheerio.load(response.data);
            $('div.g').each((i, el) => {
                const title = $(el).find('h3').first().text().trim();
                const link = $(el).find('a').first().attr('href');
                const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();

                if (title && link) {
                    results.push({
                        source: 'EmailHunter',
                        type: 'email_mention',
                        confidence: 0.6,
                        data: {
                            email: query,
                            title,
                            url: link,
                            snippet: snippet.substring(0, 300),
                        }
                    });
                }
            });
        } catch (err) {
            // Silent fail for search
        }
    } else if (queryType === 'name') {
        // Generate possible email patterns for well-known domains
        const popularDomains = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'protonmail.com'];
        popularDomains.forEach(domain => {
            const patterns = generateEmailPatterns(query, domain);
            patterns.slice(0, 3).forEach(email => {
                results.push({
                    source: 'EmailHunter',
                    type: 'predicted_email',
                    confidence: 0.2,
                    data: {
                        email,
                        name: query,
                        method: 'name_pattern_prediction',
                    }
                });
            });
        });
    }

    return results;
}

function detectFormat(localPart) {
    if (localPart.includes('.')) return 'dot_separated';
    if (localPart.includes('_')) return 'underscore_separated';
    if (localPart.includes('-')) return 'hyphen_separated';
    return 'single_word';
}

function guessNameFromEmail(localPart) {
    const cleaned = localPart.replace(/[0-9]/g, '');
    const parts = cleaned.split(/[._\-]+/).filter(Boolean);
    if (parts.length >= 2) {
        return {
            firstName: parts[0].charAt(0).toUpperCase() + parts[0].slice(1),
            lastName: parts[parts.length - 1].charAt(0).toUpperCase() + parts[parts.length - 1].slice(1),
        };
    }
    return { firstName: parts[0] ? parts[0].charAt(0).toUpperCase() + parts[0].slice(1) : '', lastName: '' };
}

module.exports = { emailHunter };
