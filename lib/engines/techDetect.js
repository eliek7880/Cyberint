const axios = require('axios');
const cheerio = require('cheerio');

// Technology fingerprints: headers, meta tags, scripts, and HTML patterns
const TECH_SIGNATURES = {
    // Web Servers
    'Nginx': { headers: ['server:nginx'] },
    'Apache': { headers: ['server:apache'] },
    'IIS': { headers: ['server:microsoft-iis'] },
    'Cloudflare': { headers: ['server:cloudflare', 'cf-ray'] },
    'LiteSpeed': { headers: ['server:litespeed'] },

    // Frameworks
    'React': { scripts: ['react', 'react-dom', '__NEXT_DATA__', '_next/'], html: ['data-reactroot', 'data-reactid'] },
    'Next.js': { scripts: ['_next/static', '__NEXT_DATA__'], html: ['__next'] },
    'Vue.js': { scripts: ['vue.js', 'vue.min.js', 'vue.runtime'], html: ['data-v-', 'v-cloak'] },
    'Nuxt.js': { scripts: ['_nuxt/', '__NUXT__'] },
    'Angular': { scripts: ['angular', 'ng-version', 'zone.js'], html: ['ng-app', 'ng-controller', '_nghost'] },
    'Svelte': { scripts: ['svelte'], html: ['svelte-'] },
    'jQuery': { scripts: ['jquery.min.js', 'jquery.js', 'jquery-'] },
    'Bootstrap': { scripts: ['bootstrap.min.js', 'bootstrap.js'], html: ['class="container', 'class="row', 'class="col-'] },
    'Tailwind CSS': { html: ['class="flex', 'class="grid', 'class="bg-', 'class="text-', 'class="p-', 'class="m-'] },

    // CMS
    'WordPress': { scripts: ['wp-content', 'wp-includes', 'wp-json'], html: ['wp-', 'wordpress'], headers: ['x-powered-by:wp engine'] },
    'Drupal': { scripts: ['drupal.js'], html: ['drupal', 'sites/default'], headers: ['x-drupal-cache', 'x-generator:drupal'] },
    'Joomla': { scripts: ['joomla'], html: ['/media/jui/', '/templates/'], headers: ['x-content-encoded-by:joomla'] },
    'Shopify': { scripts: ['shopify', 'cdn.shopify.com'], html: ['shopify'] },
    'Magento': { scripts: ['mage/', 'magento'], html: ['magento', 'mage-'] },
    'Wix': { scripts: ['static.wixstatic.com', 'wix-code'], html: ['wixsite'] },
    'Squarespace': { scripts: ['squarespace'], html: ['squarespace'] },
    'Ghost': { scripts: ['ghost'], html: ['ghost-'] },

    // Analytics & Marketing
    'Google Analytics': { scripts: ['google-analytics.com', 'googletagmanager.com', 'gtag/'] },
    'Google Tag Manager': { scripts: ['googletagmanager.com/gtm.js'] },
    'Facebook Pixel': { scripts: ['connect.facebook.net', 'fbevents.js', 'fbq('] },
    'Hotjar': { scripts: ['hotjar.com', 'static.hotjar.com'] },
    'Mixpanel': { scripts: ['mixpanel.com', 'mixpanel.init'] },
    'Segment': { scripts: ['segment.com', 'analytics.js'] },
    'HubSpot': { scripts: ['hubspot.com', 'hs-scripts.com', 'hs-analytics'] },

    // Security
    'Cloudflare WAF': { headers: ['cf-ray', 'cf-cache-status'] },
    'AWS WAF': { headers: ['x-amzn-requestid'] },
    'reCAPTCHA': { scripts: ['google.com/recaptcha', 'recaptcha'] },
    'hCaptcha': { scripts: ['hcaptcha.com', 'hcaptcha'] },

    // Hosting / CDN
    'AWS': { headers: ['x-amz-', 'x-amzn-', 'amazons3'], html: ['amazonaws.com'] },
    'Vercel': { headers: ['x-vercel-id', 'server:vercel'] },
    'Netlify': { headers: ['x-nf-request-id', 'server:netlify'] },
    'Heroku': { headers: ['via:1.1 vegur'] },
    'GitHub Pages': { headers: ['server:github.com'], html: ['github.io'] },

    // Email
    'Google Workspace': { headers: ['x-goog-'] },
    'Mailchimp': { scripts: ['mailchimp.com', 'chimpstatic.com'] },
    'SendGrid': { scripts: ['sendgrid'] },
};

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

async function techDetect(query, queryType) {
    const results = [];

    if (queryType !== 'domain') return results;

    const domain = query.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const url = `https://${domain}`;

    try {
        const response = await axios.get(url, {
            headers: {
                'User-Agent': UA,
                'Accept': 'text/html,application/xhtml+xml',
            },
            timeout: 15000,
            maxRedirects: 5,
            validateStatus: (s) => s < 500,
        });

        const headers = response.headers;
        const html = response.data;
        const $ = cheerio.load(html);
        const bodyHtml = html.toLowerCase();

        // Collect all script srcs
        const scriptSrcs = [];
        $('script[src]').each((_, el) => {
            scriptSrcs.push($(el).attr('src').toLowerCase());
        });
        const inlineScripts = [];
        $('script:not([src])').each((_, el) => {
            inlineScripts.push($(el).html().toLowerCase().substring(0, 2000));
        });
        const allScripts = [...scriptSrcs, ...inlineScripts].join(' ');

        // Detect technologies
        const detected = [];
        const categories = {};

        for (const [tech, fingerprint] of Object.entries(TECH_SIGNATURES)) {
            let found = false;
            let evidence = [];

            // Check headers
            if (fingerprint.headers) {
                for (const h of fingerprint.headers) {
                    const [key, val] = h.split(':');
                    const headerVal = headers[key] || '';
                    if (val ? headerVal.toLowerCase().includes(val) : headerVal) {
                        found = true;
                        evidence.push(`Header: ${key}: ${headerVal}`);
                    }
                }
            }

            // Check scripts
            if (fingerprint.scripts) {
                for (const pattern of fingerprint.scripts) {
                    if (allScripts.includes(pattern.toLowerCase())) {
                        found = true;
                        evidence.push(`Script: ${pattern}`);
                    }
                }
            }

            // Check HTML
            if (fingerprint.html) {
                for (const pattern of fingerprint.html) {
                    if (bodyHtml.includes(pattern.toLowerCase())) {
                        found = true;
                        evidence.push(`HTML: ${pattern}`);
                    }
                }
            }

            if (found) {
                detected.push({ name: tech, evidence });
                const category = categorize(tech);
                if (!categories[category]) categories[category] = [];
                categories[category].push(tech);
            }
        }

        // Security headers check
        const securityHeaders = checkSecurityHeaders(headers);

        results.push({
            source: 'TechDetect',
            type: 'technology_stack',
            confidence: 0.9,
            data: {
                domain,
                url,
                technologiesDetected: detected.length,
                technologies: detected,
                byCategory: categories,
                statusCode: response.status,
                contentType: headers['content-type'] || null,
                serverHeader: headers['server'] || null,
            }
        });

        results.push({
            source: 'TechDetect',
            type: 'security_headers',
            confidence: 0.95,
            data: {
                domain,
                securityScore: securityHeaders.score,
                grade: securityHeaders.grade,
                headers: securityHeaders.details,
                missing: securityHeaders.missing,
                recommendation: securityHeaders.score < 50
                    ? 'CRITICAL: Multiple security headers missing. High risk of attacks.'
                    : securityHeaders.score < 75
                        ? 'WARNING: Some important security headers are missing.'
                        : 'Good: Most security headers are present.',
            }
        });

        // Extract meta information
        const metaInfo = {};
        $('meta[name], meta[property]').each((_, el) => {
            const name = $(el).attr('name') || $(el).attr('property');
            const content = $(el).attr('content');
            if (name && content) metaInfo[name] = content.substring(0, 200);
        });

        if (Object.keys(metaInfo).length > 0) {
            results.push({
                source: 'TechDetect',
                type: 'meta_information',
                confidence: 0.85,
                data: {
                    domain,
                    title: $('title').text().trim(),
                    meta: metaInfo,
                }
            });
        }

    } catch (err) {
        results.push({
            source: 'TechDetect',
            type: 'error',
            confidence: 0,
            data: { domain, error: err.message }
        });
    }

    return results;
}

function checkSecurityHeaders(headers) {
    const checks = [
        { name: 'Strict-Transport-Security', key: 'strict-transport-security', weight: 20 },
        { name: 'Content-Security-Policy', key: 'content-security-policy', weight: 20 },
        { name: 'X-Content-Type-Options', key: 'x-content-type-options', weight: 10 },
        { name: 'X-Frame-Options', key: 'x-frame-options', weight: 10 },
        { name: 'X-XSS-Protection', key: 'x-xss-protection', weight: 10 },
        { name: 'Referrer-Policy', key: 'referrer-policy', weight: 10 },
        { name: 'Permissions-Policy', key: 'permissions-policy', weight: 10 },
        { name: 'X-DNS-Prefetch-Control', key: 'x-dns-prefetch-control', weight: 5 },
        { name: 'Cross-Origin-Embedder-Policy', key: 'cross-origin-embedder-policy', weight: 5 },
    ];

    let score = 0;
    const details = {};
    const missing = [];

    for (const check of checks) {
        const value = headers[check.key];
        if (value) {
            score += check.weight;
            details[check.name] = { present: true, value };
        } else {
            missing.push(check.name);
            details[check.name] = { present: false };
        }
    }

    const grade = score >= 90 ? 'A+' : score >= 80 ? 'A' : score >= 70 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

    return { score, grade, details, missing };
}

function categorize(tech) {
    const cats = {
        'Web Server': ['Nginx', 'Apache', 'IIS', 'LiteSpeed'],
        'CDN / Proxy': ['Cloudflare', 'Cloudflare WAF', 'AWS WAF'],
        'JavaScript Framework': ['React', 'Vue.js', 'Angular', 'Svelte', 'jQuery'],
        'Web Framework': ['Next.js', 'Nuxt.js', 'Bootstrap', 'Tailwind CSS'],
        'CMS': ['WordPress', 'Drupal', 'Joomla', 'Shopify', 'Magento', 'Wix', 'Squarespace', 'Ghost'],
        'Analytics': ['Google Analytics', 'Google Tag Manager', 'Facebook Pixel', 'Hotjar', 'Mixpanel', 'Segment', 'HubSpot'],
        'Security': ['reCAPTCHA', 'hCaptcha'],
        'Hosting': ['AWS', 'Vercel', 'Netlify', 'Heroku', 'GitHub Pages'],
        'Email / Marketing': ['Google Workspace', 'Mailchimp', 'SendGrid'],
    };

    for (const [cat, techs] of Object.entries(cats)) {
        if (techs.includes(tech)) return cat;
    }
    return 'Other';
}

module.exports = { techDetect };
