const axios = require('axios');
const cheerio = require('cheerio');

const USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:123.0) Gecko/20100101 Firefox/123.0',
];

function getRandomUA() { return USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)]; }
const delay = ms => new Promise(r => setTimeout(r, ms + Math.random() * 1500));

// 60+ DORK CATEGORIES — MAXIMUM DEPTH DORKING
function buildDorks(query, queryType) {
    const dorks = [];
    switch (queryType) {
        case 'domain':
            dorks.push({ q: `site:${query}`, cat: 'sitemap', sev: 'LOW' });
            dorks.push({ q: `"${query}" -site:${query}`, cat: 'external_mentions', sev: 'LOW' });
            dorks.push({ q: `inurl:${query}`, cat: 'url_mentions', sev: 'LOW' });
            dorks.push({ q: `"@${query}" email`, cat: 'email_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} inurl:login OR inurl:signin OR inurl:auth`, cat: 'login_pages', sev: 'MEDIUM' });

            dorks.push({ q: `site:${query} inurl:admin OR inurl:dashboard OR inurl:panel`, cat: 'admin_panels', sev: 'HIGH' });
            dorks.push({ q: `site:${query} inurl:wp-admin OR inurl:wp-login`, cat: 'wordpress_admin', sev: 'HIGH' });
            dorks.push({ q: `site:${query} inurl:cpanel OR inurl:webmail OR inurl:phpmyadmin`, cat: 'hosting_panels', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} intitle:"dashboard" OR intitle:"control panel"`, cat: 'dashboard_exposure', sev: 'HIGH' });

            dorks.push({ q: `site:${query} filetype:sql OR filetype:bak OR filetype:old`, cat: 'database_dumps', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} filetype:log OR filetype:txt "error" OR "exception"`, cat: 'log_files', sev: 'HIGH' });
            dorks.push({ q: `site:${query} filetype:env OR filetype:cfg OR filetype:conf OR filetype:ini`, cat: 'config_files', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} filetype:pdf OR filetype:xlsx OR filetype:docx`, cat: 'documents', sev: 'LOW' });
            dorks.push({ q: `site:${query} filetype:xml OR filetype:json "api" OR "key" OR "token"`, cat: 'api_config', sev: 'HIGH' });
            dorks.push({ q: `site:${query} filetype:csv OR filetype:xls "email" OR "password" OR "user"`, cat: 'data_files', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} filetype:pem OR filetype:key OR filetype:crt`, cat: 'ssl_keys', sev: 'CRITICAL' });

            dorks.push({ q: `site:${query} intitle:"index of" OR intitle:"directory listing"`, cat: 'directory_listing', sev: 'HIGH' });
            dorks.push({ q: `site:${query} intitle:"index of" "parent directory"`, cat: 'open_dirs', sev: 'HIGH' });

            dorks.push({ q: `site:${query} inurl:.git OR inurl:.svn OR inurl:.hg`, cat: 'vcs_exposure', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} inurl:.env OR "DB_PASSWORD" OR "DB_HOST"`, cat: 'env_exposure', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} inurl:composer.json OR inurl:package.json OR inurl:requirements.txt`, cat: 'dependency_files', sev: 'MEDIUM' });

            dorks.push({ q: `site:${query} inurl:phpmyadmin OR inurl:adminer OR inurl:dbadmin`, cat: 'db_admin', sev: 'CRITICAL' });
            dorks.push({ q: `site:${query} "mysql" OR "postgres" "error" OR "warning"`, cat: 'db_errors', sev: 'HIGH' });

            dorks.push({ q: `site:${query} inurl:api inurl:v1 OR inurl:v2 OR inurl:v3`, cat: 'api_versions', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} inurl:swagger OR inurl:graphql OR inurl:rest`, cat: 'api_docs', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} "api_key" OR "apikey" OR "access_token"`, cat: 'api_keys_exposed', sev: 'CRITICAL' });

            dorks.push({ q: `site:${query} "stack trace" OR "traceback" OR "debug"`, cat: 'error_pages', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} "Internal Server Error" OR "500" inurl:error`, cat: 'server_errors', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} "phpinfo()" OR "PHP Version"`, cat: 'php_info', sev: 'HIGH' });

            dorks.push({ q: `site:${query} inurl:backup OR inurl:dump OR inurl:archive`, cat: 'backup_files', sev: 'HIGH' });
            dorks.push({ q: `site:${query} inurl:old OR inurl:copy OR inurl:bkp OR inurl:temp`, cat: 'temp_files', sev: 'HIGH' });

            dorks.push({ q: `"${query}" site:s3.amazonaws.com OR site:storage.googleapis.com`, cat: 'cloud_storage', sev: 'HIGH' });
            dorks.push({ q: `"${query}" site:blob.core.windows.net OR site:digitaloceanspaces.com`, cat: 'cloud_storage_azure', sev: 'HIGH' });
            dorks.push({ q: `"${query}" bucket OR "storage" "public" OR "open"`, cat: 'open_buckets', sev: 'CRITICAL' });

            dorks.push({ q: `"${query}" "password" OR "passwd" OR "credentials" filetype:txt OR filetype:log`, cat: 'credential_leak', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" site:pastebin.com OR site:paste.ee OR site:rentry.co`, cat: 'paste_leak', sev: 'HIGH' });
            dorks.push({ q: `"${query}" site:trello.com OR site:notion.so`, cat: 'project_mgmt_leak', sev: 'MEDIUM' });

            dorks.push({ q: `site:*.${query} -www`, cat: 'subdomain_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `site:*.${query} inurl:dev OR inurl:staging OR inurl:test`, cat: 'dev_subdomains', sev: 'HIGH' });
            dorks.push({ q: `site:*.${query} inurl:api OR inurl:internal OR inurl:vpn`, cat: 'internal_subdomains', sev: 'HIGH' });

            dorks.push({ q: `site:${query} "wp-content" OR "wp-includes"`, cat: 'wordpress', sev: 'LOW' });
            dorks.push({ q: `site:${query} "powered by" OR "built with" OR "running"`, cat: 'tech_footer', sev: 'LOW' });
            dorks.push({ q: `site:${query} inurl:xmlrpc.php OR inurl:wp-json`, cat: 'wordpress_api', sev: 'MEDIUM' });

            dorks.push({ q: `site:${query} inurl:jenkins OR inurl:gitlab OR inurl:jira`, cat: 'devops_tools', sev: 'HIGH' });
            dorks.push({ q: `"${query}" site:github.com OR site:gitlab.com`, cat: 'source_repos', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" dockerfile OR docker-compose OR kubernetes`, cat: 'container_configs', sev: 'MEDIUM' });

            dorks.push({ q: `"${query}" privacy policy OR terms of service OR GDPR`, cat: 'legal_docs', sev: 'LOW' });
            dorks.push({ q: `"${query}" acquisition OR merger OR IPO OR funding`, cat: 'corporate_intel', sev: 'LOW' });

            dorks.push({ q: `site:${query} inurl:upload OR inurl:file OR inurl:download`, cat: 'file_upload', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} "not for public" OR "confidential" OR "internal use only"`, cat: 'confidential', sev: 'HIGH' });
            dorks.push({ q: `site:${query} inurl:cgi-bin OR inurl:cgi`, cat: 'cgi_scripts', sev: 'MEDIUM' });
            dorks.push({ q: `site:${query} "robots.txt" OR "sitemap.xml"`, cat: 'crawl_files', sev: 'LOW' });
            break;

        case 'name':
            dorks.push({ q: `"${query}" site:linkedin.com`, cat: 'linkedin', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:twitter.com OR site:x.com`, cat: 'twitter', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:facebook.com`, cat: 'facebook', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:instagram.com`, cat: 'instagram', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:github.com`, cat: 'github', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:reddit.com`, cat: 'reddit', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:medium.com OR site:dev.to`, cat: 'blogs', sev: 'LOW' });
            dorks.push({ q: `"${query}" email OR contact OR "@"`, cat: 'contact_info', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" resume OR CV filetype:pdf`, cat: 'resume', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" phone OR mobile OR tel`, cat: 'phone_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" address OR location OR lives in`, cat: 'address_info', sev: 'HIGH' });
            dorks.push({ q: `"${query}" court OR lawsuit OR arrest OR indictment`, cat: 'legal_records', sev: 'HIGH' });
            dorks.push({ q: `"${query}" site:voter OR property records OR ownership`, cat: 'public_records', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" speaker OR conference OR presentation filetype:pdf`, cat: 'speaking', sev: 'LOW' });
            dorks.push({ q: `"${query}" patent OR publication OR research`, cat: 'publications', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:slideshare.net OR site:speakerdeck.com`, cat: 'presentations', sev: 'LOW' });
            dorks.push({ q: `"${query}" "password" OR "leaked" OR "breach"`, cat: 'breach_mentions', sev: 'HIGH' });
            dorks.push({ q: `"${query}" doxxed OR dox OR doxbin`, cat: 'doxxing', sev: 'CRITICAL' });
            break;

        case 'company':
            dorks.push({ q: `"${query}" site:linkedin.com/company`, cat: 'linkedin_company', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:crunchbase.com`, cat: 'crunchbase', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:glassdoor.com`, cat: 'glassdoor', sev: 'LOW' });
            dorks.push({ q: `"${query}" employees OR team OR staff OR engineers`, cat: 'employee_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" "@" email OR contact`, cat: 'email_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" CTO OR CEO OR founder OR director`, cat: 'executive_discovery', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" filetype:pdf confidential OR internal OR restricted`, cat: 'confidential_docs', sev: 'HIGH' });
            dorks.push({ q: `"${query}" password OR credentials OR api_key site:pastebin.com`, cat: 'credential_leak', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" site:github.com password OR secret OR api_key`, cat: 'code_leak', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" acquisition OR merger OR funding OR revenue`, cat: 'financial_intel', sev: 'LOW' });
            dorks.push({ q: `"${query}" vulnerability OR CVE OR security advisory`, cat: 'vuln_mentions', sev: 'HIGH' });
            dorks.push({ q: `"${query}" data breach OR security incident OR hacked`, cat: 'breach_news', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" ransomware OR attack OR compromised`, cat: 'attack_news', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" site:indeed.com OR site:lever.co OR site:greenhouse.io`, cat: 'job_listings', sev: 'LOW' });
            dorks.push({ q: `"${query}" inurl:sharepoint OR inurl:confluence OR inurl:wiki`, cat: 'internal_docs', sev: 'HIGH' });
            break;

        case 'email':
            dorks.push({ q: `"${query}"`, cat: 'direct_search', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:linkedin.com`, cat: 'linkedin', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:github.com`, cat: 'github', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:twitter.com OR site:x.com`, cat: 'twitter', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:facebook.com`, cat: 'facebook', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:instagram.com`, cat: 'instagram', sev: 'LOW' });
            dorks.push({ q: `"${query}" site:stackoverflow.com OR site:stackexchange.com`, cat: 'stackoverflow', sev: 'LOW' });
            dorks.push({ q: `"${query}" password OR leak OR breach OR dump`, cat: 'breach_search', sev: 'CRITICAL' });
            dorks.push({ q: `"${query}" site:pastebin.com OR site:paste.ee OR site:ghostbin.com`, cat: 'paste_exposure', sev: 'HIGH' });
            dorks.push({ q: `"${query}" site:trello.com OR site:slack.com OR site:notion.so`, cat: 'collab_tools', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" register OR signup OR account`, cat: 'account_traces', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" filetype:pdf OR filetype:doc`, cat: 'documents', sev: 'LOW' });
            dorks.push({ q: `"${query}" "api_key" OR "secret" OR "token" site:github.com`, cat: 'code_secrets', sev: 'CRITICAL' });
            break;

        case 'phone':
            dorks.push({ q: `"${query}"`, cat: 'direct_search', sev: 'LOW' });
            dorks.push({ q: `"${query}" name OR owner OR contact OR person`, cat: 'owner_id', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" site:facebook.com OR site:linkedin.com`, cat: 'social_links', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" site:truecaller.com OR site:whocallsme.com OR site:callerinfo.me`, cat: 'caller_lookup', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" scam OR spam OR fraud OR complaint`, cat: 'scam_reports', sev: 'HIGH' });
            dorks.push({ q: `"${query}" business OR company OR office`, cat: 'business_link', sev: 'LOW' });
            dorks.push({ q: `"${query}" address OR location`, cat: 'address_link', sev: 'MEDIUM' });
            dorks.push({ q: `"${query}" sim swap OR port out OR cloned`, cat: 'sim_fraud', sev: 'CRITICAL' });
            break;
    }
    return dorks;
}

async function googleDork(query, queryType) {
    const results = [];
    let allDorks = buildDorks(query, queryType);

    // Limit to top 20 most valuable dorks to stay within timeout
    // Prioritize: CRITICAL > HIGH > MEDIUM > LOW
    const sevOrder = { 'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3 };
    allDorks.sort((a, b) => (sevOrder[a.sev] || 3) - (sevOrder[b.sev] || 3));
    const dorks = allDorks.slice(0, 20);

    const startTime = Date.now();
    const MAX_ELAPSED = 100000; // 100s safety — leave headroom for the 120s cap

    // Process dorks in batches
    const batchSize = 3;
    for (let i = 0; i < dorks.length; i += batchSize) {
        // Elapsed-time safety cut
        if (Date.now() - startTime > MAX_ELAPSED) break;

        const batch = dorks.slice(i, i + batchSize);

        for (const dorkConfig of batch) {
            if (Date.now() - startTime > MAX_ELAPSED) break;
            try {
                await delay(800);

                const url = `https://www.google.com/search?q=${encodeURIComponent(dorkConfig.q)}&num=10`;
                const response = await axios.get(url, {
                    headers: {
                        'User-Agent': getRandomUA(),
                        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                        'Accept-Language': 'en-US,en;q=0.9',
                        'Accept-Encoding': 'gzip, deflate',
                        'Connection': 'keep-alive',
                        'Cache-Control': 'no-cache',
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
                            source: 'Google',
                            type: 'search_result',
                            confidence: dorkConfig.sev === 'CRITICAL' ? 0.9 : dorkConfig.sev === 'HIGH' ? 0.8 : 0.65,
                            data: {
                                dork: dorkConfig.q,
                                category: dorkConfig.cat,
                                severity: dorkConfig.sev,
                                title,
                                url: cleanLink,
                                link: cleanLink,
                                snippet: snippet.substring(0, 500),
                                emails: extractEmails(snippet + ' ' + title),
                                phones: extractPhones(snippet + ' ' + title),
                                warning: dorkConfig.sev === 'CRITICAL' ? '🚨 Critical finding!' : null,
                            }
                        });
                    }
                });
            } catch (err) {
                if (err.response && err.response.status === 429) {
                    // Rate limited — back off
                    await delay(5000);
                }
            }
        }
        // Shorter delay between batches
        if (i + batchSize < dorks.length) await delay(1500);
    }

    // Generate summary
    if (results.length > 0) {
        const byCat = {};
        results.forEach(r => { const c = r.data.category; if (!byCat[c]) byCat[c] = 0; byCat[c]++; });
        const critical = results.filter(r => r.data.severity === 'CRITICAL').length;

        results.unshift({
            source: 'Google',
            type: 'dork_summary',
            confidence: 0.9,
            data: {
                totalResults: results.length,
                dorksExecuted: dorks.length,
                categories: Object.keys(byCat).length,
                criticalFindings: critical,
                breakdown: byCat,
                severity: critical > 0 ? 'CRITICAL' : 'MEDIUM',
            },
        });
    }

    return results;
}

function extractEmails(text) {
    const emailRegex = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
    return [...new Set(text.match(emailRegex) || [])];
}

function extractPhones(text) {
    const phoneRegex = /(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}/g;
    return [...new Set(text.match(phoneRegex) || [])];
}

module.exports = { googleDork };
