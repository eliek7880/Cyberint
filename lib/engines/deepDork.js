const axios = require('axios');
const cheerio = require('cheerio');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

// Advanced dorks for finding sensitive exposed content
const DEEP_DORKS = {
    domain: [
        // Admin panels
        { dork: 'site:{query} inurl:admin OR inurl:login OR inurl:dashboard OR inurl:panel', category: 'admin_panel', severity: 'HIGH' },
        // Exposed files
        { dork: 'site:{query} filetype:sql OR filetype:bak OR filetype:log OR filetype:env', category: 'exposed_files', severity: 'CRITICAL' },
        { dork: 'site:{query} filetype:pdf OR filetype:xlsx OR filetype:docx', category: 'documents', severity: 'LOW' },
        { dork: 'site:{query} filetype:conf OR filetype:cfg OR filetype:ini', category: 'config_files', severity: 'CRITICAL' },
        // Directory listing
        { dork: 'site:{query} intitle:"index of" OR intitle:"directory listing"', category: 'directory_listing', severity: 'HIGH' },
        // Sensitive strings
        { dork: 'site:{query} "password" OR "passwd" OR "pwd" filetype:txt OR filetype:log', category: 'credentials_exposed', severity: 'CRITICAL' },
        // Database exposure
        { dork: 'site:{query} inurl:phpmyadmin OR inurl:adminer OR inurl:dbadmin', category: 'database_admin', severity: 'CRITICAL' },
        // API endpoints
        { dork: 'site:{query} inurl:api inurl:v1 OR inurl:v2 OR inurl:swagger OR inurl:graphql', category: 'api_endpoints', severity: 'MEDIUM' },
        // Git exposure
        { dork: 'site:{query} inurl:.git OR inurl:.env OR inurl:.htaccess', category: 'git_exposure', severity: 'CRITICAL' },
        // Error pages with info
        { dork: 'site:{query} "error" OR "exception" OR "stack trace" OR "debug"', category: 'error_disclosure', severity: 'MEDIUM' },
        // Backup files
        { dork: 'site:{query} inurl:backup OR inurl:dump OR inurl:old OR inurl:copy', category: 'backup_files', severity: 'HIGH' },
        // S3 buckets
        { dork: '"{query}" site:s3.amazonaws.com OR site:storage.googleapis.com', category: 'cloud_storage', severity: 'HIGH' },
        // Sensitive directories
        { dork: 'site:{query} inurl:wp-config OR inurl:configuration.php OR inurl:settings.py', category: 'config_exposure', severity: 'CRITICAL' },
    ],
    company: [
        { dork: '"{query}" filetype:pdf confidential OR internal OR restricted', category: 'confidential_docs', severity: 'HIGH' },
        { dork: '"{query}" inurl:sharepoint OR inurl:onedrive OR inurl:docs.google.com', category: 'shared_docs', severity: 'MEDIUM' },
        { dork: '"{query}" site:linkedin.com "employees" OR "people"', category: 'employee_info', severity: 'LOW' },
        { dork: '"{query}" site:glassdoor.com OR site:indeed.com', category: 'job_listings', severity: 'LOW' },
        { dork: '"{query}" acquisition OR merger OR funding', category: 'corporate_intel', severity: 'LOW' },
        { dork: '"{query}" password OR credentials OR api_key site:trello.com OR site:pastebin.com', category: 'credential_leak', severity: 'CRITICAL' },
    ],
    email: [
        { dork: '"{query}" filetype:pdf OR filetype:doc', category: 'documents', severity: 'LOW' },
        { dork: '"{query}" password OR login OR credentials', category: 'credential_exposure', severity: 'HIGH' },
        { dork: '"{query}" site:pastebin.com OR site:ghostbin.com OR site:paste.ee', category: 'paste_exposure', severity: 'HIGH' },
        { dork: '"{query}" inurl:signup OR inurl:register', category: 'registration_traces', severity: 'MEDIUM' },
    ],
    name: [
        { dork: '"{query}" resume OR curriculum vitae filetype:pdf', category: 'resume', severity: 'LOW' },
        { dork: '"{query}" address OR phone OR email', category: 'personal_info', severity: 'MEDIUM' },
        { dork: '"{query}" site:court OR lawsuit OR legal', category: 'legal_records', severity: 'MEDIUM' },
        { dork: '"{query}" site:voter OR property records', category: 'public_records', severity: 'LOW' },
    ],
    phone: [
        { dork: '"{query}" name OR owner OR contact', category: 'owner_identification', severity: 'MEDIUM' },
        { dork: '"{query}" scam OR spam OR fraud', category: 'scam_reports', severity: 'HIGH' },
        { dork: '"{query}" site:truecaller.com OR site:whocallsme.com', category: 'caller_id', severity: 'MEDIUM' },
    ],
};

async function deepDork(query, queryType) {
    const results = [];
    const dorks = DEEP_DORKS[queryType] || [];
    const startTime = Date.now();
    const MAX_ELAPSED = 100000; // 100s safety

    for (const dorkConfig of dorks) {
        if (Date.now() - startTime > MAX_ELAPSED) break;
        try {
            await new Promise(r => setTimeout(r, 800 + Math.random() * 1200));

            const searchQuery = dorkConfig.dork.replace(/\{query\}/g, query);
            const url = `https://www.google.com/search?q=${encodeURIComponent(searchQuery)}&num=10`;

            const response = await axios.get(url, {
                headers: {
                    'User-Agent': UA,
                    'Accept': 'text/html,application/xhtml+xml',
                    'Accept-Language': 'en-US,en;q=0.9',
                },
                timeout: 10000,
            });

            const $ = cheerio.load(response.data);

            $('div.g, div[data-sokoban-container]').each((i, el) => {
                if (i >= 5) return;
                const title = $(el).find('h3').first().text().trim();
                const link = $(el).find('a').first().attr('href');
                const snippet = $(el).find('.VwiC3b, .IsZvec, .s3v9rd').first().text().trim();

                if (title && link && !link.startsWith('/search')) {
                    const cleanLink = link.startsWith('/url?q=')
                        ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0])
                        : link;

                    results.push({
                        source: 'DeepDork',
                        type: dorkConfig.category,
                        confidence: dorkConfig.severity === 'CRITICAL' ? 0.9 :
                            dorkConfig.severity === 'HIGH' ? 0.8 :
                                dorkConfig.severity === 'MEDIUM' ? 0.65 : 0.5,
                        data: {
                            query,
                            category: dorkConfig.category,
                            severity: dorkConfig.severity,
                            title,
                            url: cleanLink,
                            snippet: snippet.substring(0, 500),
                            dorkUsed: searchQuery,
                            warning: dorkConfig.severity === 'CRITICAL'
                                ? '🚨 CRITICAL: Potentially sensitive data exposed!'
                                : dorkConfig.severity === 'HIGH'
                                    ? '⚠️ HIGH: Sensitive information may be accessible'
                                    : null,
                        }
                    });
                }
            });
        } catch (err) {
            // Silent fail — Google may rate-limit
            if (err.response && err.response.status === 429) {
                await new Promise(r => setTimeout(r, 3000));
            }
        }
    }

    return results;
}

module.exports = { deepDork };
