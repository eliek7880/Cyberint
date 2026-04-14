const axios = require('axios');
const cheerio = require('cheerio');

const USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0',
];

const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 1000));
function getUA() { return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)]; }

// TECHNOLOGY FINGERPRINTS
const TECH_SIGNATURES = {
    'WordPress': [/wp-content|wp-includes|wp-json/i, /<meta name="generator" content="WordPress/i],
    'Drupal': [/sites\/default\/files|drupal\.js/i, /<meta name="generator" content="Drupal/i],
    'Joomla': [/\/media\/jui\/|\/templates\/|com_content/i, /<meta name="generator" content="Joomla/i],
    'Shopify': [/cdn\.shopify\.com|shopify\.com/i],
    'Squarespace': [/squarespace\.com|static1\.squarespace/i],
    'Wix': [/wix\.com|wixstatic\.com/i],
    'React': [/react|__NEXT_DATA__|_next\//i],
    'Vue.js': [/vue\.js|__vue__|v-app/i],
    'Angular': [/ng-version|angular\.io/i],
    'jQuery': [/jquery[\.\-]?\d|jquery\.min\.js/i],
    'Bootstrap': [/bootstrap\.min\.(css|js)/i],
    'Tailwind CSS': [/tailwindcss|tailwind\.min\.css/i],
    'Laravel': [/laravel_session|laravel/i],
    'Django': [/csrfmiddlewaretoken|django/i],
    'Express.js': [/X-Powered-By.*Express/i],
    'Rails': [/X-Request-Id.*\w{8}-\w{4}/i],
    'PHP': [/X-Powered-By.*PHP|\.php/i],
    'ASP.NET': [/X-AspNet-Version|\.aspx|__VIEWSTATE/i],
    'Nginx': [/Server.*nginx/i],
    'Apache': [/Server.*Apache/i],
    'Cloudflare': [/cf-ray|cloudflare/i],
    'AWS': [/amazonaws\.com|x-amz-/i],
    'Google Analytics': [/google-analytics\.com|gtag|UA-\d+/i],
    'Google Tag Manager': [/googletagmanager\.com|GTM-/i],
    'Hotjar': [/hotjar\.com|hj\./i],
    'Intercom': [/intercom\.io|intercomSettings/i],
    'Zendesk': [/zendesk\.com|zE\(/i],
    'reCAPTCHA': [/google\.com\/recaptcha/i],
    'Stripe': [/js\.stripe\.com|Stripe\(/i],
    'PayPal': [/paypal\.com\/sdk|paypalobjects/i],
};

// SECURITY HEADERS TO CHECK
const SECURITY_HEADERS = [
    { name: 'Strict-Transport-Security', expected: true, severity: 'HIGH', desc: 'HSTS not configured — vulnerable to SSL stripping' },
    { name: 'Content-Security-Policy', expected: true, severity: 'MEDIUM', desc: 'No CSP — vulnerable to XSS' },
    { name: 'X-Content-Type-Options', expected: true, severity: 'LOW', desc: 'Missing X-Content-Type-Options' },
    { name: 'X-Frame-Options', expected: true, severity: 'MEDIUM', desc: 'Missing X-Frame-Options — vulnerable to clickjacking' },
    { name: 'X-XSS-Protection', expected: true, severity: 'LOW', desc: 'Missing XSS protection header' },
    { name: 'Referrer-Policy', expected: true, severity: 'LOW', desc: 'No referrer policy set' },
    { name: 'Permissions-Policy', expected: true, severity: 'LOW', desc: 'No permissions policy' },
    { name: 'Server', expected: false, severity: 'MEDIUM', desc: 'Server header exposed — reveals technology' },
    { name: 'X-Powered-By', expected: false, severity: 'MEDIUM', desc: 'X-Powered-By exposed — reveals framework' },
];

async function webScraper(query, queryType) {
    const results = [];
    const urls = getTargetUrls(query, queryType);

    for (const target of urls) {
        try {
            await delay(1000);

            const response = await axios.get(target.url, {
                headers: {
                    'User-Agent': getUA(),
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                },
                timeout: 15000,
                maxRedirects: 5,
                validateStatus: s => s < 500,
            });

            if (response.status === 200) {
                const $ = cheerio.load(response.data);
                const body = response.data;

                $('script, style, noscript').remove();

                const pageTitle = $('title').text().trim();
                const metaDesc = $('meta[name="description"]').attr('content') || '';
                const metaKeywords = $('meta[name="keywords"]').attr('content') || '';
                const canonical = $('link[rel="canonical"]').attr('href') || '';
                const ogImage = $('meta[property="og:image"]').attr('content') || '';
                const bodyText = $('body').text().replace(/\s+/g, ' ').trim().substring(0, 8000);

                // Extract everything
                const emails = extractEmails(bodyText + ' ' + body);
                const phones = extractPhones(bodyText);
                const socialLinks = extractSocialLinks($);
                const headers = [];
                $('h1, h2, h3').each((i, el) => {
                    const text = $(el).text().trim();
                    if (text && text.length < 200) headers.push(text);
                });

                // Forms detection
                const forms = [];
                $('form').each((i, el) => {
                    const action = $(el).attr('action') || '';
                    const method = ($(el).attr('method') || 'GET').toUpperCase();
                    const inputs = [];
                    $(el).find('input, select, textarea').each((j, inp) => {
                        inputs.push({
                            type: $(inp).attr('type') || 'text',
                            name: $(inp).attr('name') || '',
                            id: $(inp).attr('id') || '',
                        });
                    });
                    forms.push({ action, method, inputCount: inputs.length, inputs: inputs.slice(0, 10) });
                });

                // External scripts
                const externalScripts = [];
                $('script[src]').each((i, el) => {
                    const src = $(el).attr('src');
                    if (src && (src.startsWith('http') || src.startsWith('//'))) {
                        externalScripts.push(src);
                    }
                });

                // Links analysis
                const internalLinks = [];
                const externalLinks = [];
                $('a[href]').each((i, el) => {
                    const href = $(el).attr('href');
                    if (!href) return;
                    if (href.startsWith('/') || href.includes(query)) {
                        internalLinks.push(href);
                    } else if (href.startsWith('http')) {
                        externalLinks.push(href);
                    }
                });

                // Meta tags
                const metaTags = {};
                $('meta').each((i, el) => {
                    const name = $(el).attr('name') || $(el).attr('property') || '';
                    const content = $(el).attr('content') || '';
                    if (name && content) metaTags[name] = content.substring(0, 200);
                });

                // JSON-LD
                const jsonLd = [];
                $('script[type="application/ld+json"]').each((i, el) => {
                    try { jsonLd.push(JSON.parse($(el).html())); } catch (e) { }
                });

                // Technology detection
                const technologies = detectTechnologies(body, response.headers);

                // Security headers analysis
                const security = analyzeSecurityHeaders(response.headers);

                // Cookies
                const cookies = (response.headers['set-cookie'] || []).map(c => {
                    const parts = c.split(';');
                    return {
                        name: parts[0].split('=')[0].trim(),
                        httpOnly: c.toLowerCase().includes('httponly'),
                        secure: c.toLowerCase().includes('secure'),
                        sameSite: (c.match(/samesite=(\w+)/i) || [])[1] || 'None',
                    };
                });

                results.push({
                    source: 'WebScraper',
                    type: 'page_data',
                    confidence: target.confidence || 0.6,
                    data: {
                        url: target.url,
                        purpose: target.purpose,
                        title: pageTitle,
                        description: metaDesc.substring(0, 500),
                        keywords: metaKeywords.substring(0, 300),
                        canonical,
                        ogImage,
                        emails,
                        phones,
                        socialLinks,
                        headings: headers.slice(0, 30),
                        forms: forms.slice(0, 10),
                        technologies,
                        externalScripts: [...new Set(externalScripts)].slice(0, 30),
                        internalLinks: [...new Set(internalLinks)].length,
                        externalLinks: [...new Set(externalLinks)].slice(0, 20),
                        metaTags,
                        structuredData: jsonLd.length > 0 ? jsonLd : undefined,
                        textPreview: bodyText.substring(0, 1500),
                        responseHeaders: {
                            server: response.headers['server'],
                            poweredBy: response.headers['x-powered-by'],
                            contentType: response.headers['content-type'],
                        },
                        security,
                        cookies: cookies.slice(0, 10),
                        severity: security.missingCritical > 0 ? 'HIGH' : 'INFO',
                    }
                });
            }
        } catch (err) {
            results.push({
                source: 'WebScraper',
                type: 'scrape_error',
                confidence: 0,
                data: { url: target.url, error: err.message },
            });
        }
    }

    if (queryType === 'domain') {
        try {
            await delay(500);
            const robotsRes = await axios.get(`https://${query}/robots.txt`, {
                headers: { 'User-Agent': getUA() },
                timeout: 8000,
                validateStatus: s => s < 500,
            });
            if (robotsRes.status === 200 && robotsRes.data) {
                const robotsText = robotsRes.data;
                const disallowed = [];
                const sitemaps = [];
                robotsText.split('\n').forEach(line => {
                    const l = line.trim();
                    if (l.toLowerCase().startsWith('disallow:')) {
                        disallowed.push(l.split(':').slice(1).join(':').trim());
                    }
                    if (l.toLowerCase().startsWith('sitemap:')) {
                        sitemaps.push(l.split(':').slice(1).join(':').trim());
                    }
                });

                // Interesting disallowed paths
                const interesting = disallowed.filter(d =>
                    /admin|login|dashboard|api|internal|private|secret|backup|config|\.git|\.env|wp-admin|phpmyadmin/i.test(d)
                );

                results.push({
                    source: 'WebScraper',
                    type: 'robots_txt',
                    confidence: 0.9,
                    data: {
                        url: `https://${query}/robots.txt`,
                        totalDisallowed: disallowed.length,
                        interestingPaths: interesting,
                        sitemaps,
                        severity: interesting.length > 3 ? 'HIGH' : 'MEDIUM',
                        rawText: robotsText.substring(0, 2000),
                        link: `https://${query}/robots.txt`,
                    },
                });
            }
        } catch (e) { }

        try {
            await delay(500);
            const sitemapRes = await axios.get(`https://${query}/sitemap.xml`, {
                headers: { 'User-Agent': getUA() },
                timeout: 8000,
                validateStatus: s => s < 500,
            });
            if (sitemapRes.status === 200 && sitemapRes.data) {
                const $ = cheerio.load(sitemapRes.data, { xmlMode: true });
                const urls = [];
                $('url loc, sitemap loc').each((i, el) => {
                    urls.push($(el).text());
                });

                results.push({
                    source: 'WebScraper',
                    type: 'sitemap_analysis',
                    confidence: 0.85,
                    data: {
                        url: `https://${query}/sitemap.xml`,
                        totalUrls: urls.length,
                        sampleUrls: urls.slice(0, 30),
                        severity: 'INFO',
                        link: `https://${query}/sitemap.xml`,
                    },
                });
            }
        } catch (e) { }

        try {
            await delay(500);
            const secRes = await axios.get(`https://${query}/.well-known/security.txt`, {
                headers: { 'User-Agent': getUA() },
                timeout: 8000,
                validateStatus: s => s < 500,
            });
            if (secRes.status === 200 && secRes.data && secRes.data.length < 5000) {
                results.push({
                    source: 'WebScraper',
                    type: 'security_txt',
                    confidence: 0.9,
                    data: {
                        url: `https://${query}/.well-known/security.txt`,
                        content: secRes.data.substring(0, 2000),
                        severity: 'INFO',
                        link: `https://${query}/.well-known/security.txt`,
                    },
                });
            }
        } catch (e) { }
    }

    return results;
}

function getTargetUrls(query, queryType) {
    const urls = [];
    switch (queryType) {
        case 'domain':
            urls.push({ url: `https://${query}`, purpose: 'main_site', confidence: 0.9 });
            urls.push({ url: `https://${query}/about`, purpose: 'about_page', confidence: 0.7 });
            urls.push({ url: `https://${query}/contact`, purpose: 'contact_page', confidence: 0.8 });
            urls.push({ url: `https://${query}/team`, purpose: 'team_page', confidence: 0.7 });
            urls.push({ url: `https://${query}/privacy`, purpose: 'privacy_policy', confidence: 0.5 });
            urls.push({ url: `https://${query}/terms`, purpose: 'terms_of_service', confidence: 0.4 });
            urls.push({ url: `https://${query}/careers`, purpose: 'careers_page', confidence: 0.5 });
            urls.push({ url: `https://${query}/login`, purpose: 'login_page', confidence: 0.6 });
            urls.push({ url: `https://${query}/api`, purpose: 'api_endpoint', confidence: 0.5 });
            urls.push({ url: `https://${query}/status`, purpose: 'status_page', confidence: 0.4 });
            break;
        case 'company':
            const slug = query.toLowerCase().replace(/\s+/g, '-').replace(/[^a-z0-9-]/g, '');
            urls.push({ url: `https://www.crunchbase.com/organization/${slug}`, purpose: 'crunchbase', confidence: 0.7 });
            urls.push({ url: `https://www.linkedin.com/company/${slug}`, purpose: 'linkedin', confidence: 0.7 });
            urls.push({ url: `https://github.com/${slug}`, purpose: 'github', confidence: 0.5 });
            break;
        case 'name':
            const nameSlug = query.toLowerCase().replace(/\s+/g, '-');
            urls.push({ url: `https://www.linkedin.com/in/${nameSlug}`, purpose: 'linkedin', confidence: 0.5 });
            urls.push({ url: `https://github.com/${nameSlug}`, purpose: 'github', confidence: 0.4 });
            break;
    }
    return urls;
}

function detectTechnologies(body, headers) {
    const detected = [];
    const headerStr = Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n');
    const combined = body + '\n' + headerStr;

    for (const [tech, patterns] of Object.entries(TECH_SIGNATURES)) {
        for (const pattern of patterns) {
            if (pattern.test(combined)) {
                detected.push(tech);
                break;
            }
        }
    }
    return [...new Set(detected)];
}

function analyzeSecurityHeaders(headers) {
    const issues = [];
    let missingCritical = 0;

    for (const h of SECURITY_HEADERS) {
        const present = !!headers[h.name.toLowerCase()];
        if (h.expected && !present) {
            issues.push({ header: h.name, status: 'MISSING', severity: h.severity, description: h.desc });
            if (h.severity === 'HIGH' || h.severity === 'CRITICAL') missingCritical++;
        } else if (!h.expected && present) {
            issues.push({ header: h.name, status: 'EXPOSED', severity: h.severity, description: h.desc, value: headers[h.name.toLowerCase()] });
        }
    }

    return { issues, missingCritical, grade: missingCritical === 0 ? 'A' : missingCritical <= 2 ? 'B' : missingCritical <= 4 ? 'C' : 'F' };
}

function extractEmails(text) {
    const emailRegex = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
    return [...new Set(text.match(emailRegex) || [])];
}

function extractPhones(text) {
    const phoneRegex = /(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}/g;
    const matches = text.match(phoneRegex) || [];
    return [...new Set(matches.filter(p => p.replace(/\D/g, '').length >= 7))];
}

function extractSocialLinks($) {
    const socialDomains = ['twitter.com', 'x.com', 'facebook.com', 'linkedin.com', 'instagram.com', 'github.com', 'youtube.com', 'reddit.com', 'tiktok.com', 'pinterest.com', 'medium.com', 'discord.gg', 'discord.com', 'telegram.me', 't.me', 'mastodon.social', 'threads.net'];
    const links = [];
    $('a[href]').each((i, el) => {
        const href = $(el).attr('href');
        if (href) {
            for (const domain of socialDomains) {
                if (href.includes(domain)) { links.push(href); break; }
            }
        }
    });
    return [...new Set(links)];
}

module.exports = { webScraper };
