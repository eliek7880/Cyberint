const axios = require('axios');
const cheerio = require('cheerio');
const { getApiKey } = require('../configManager');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const delay = (ms) => new Promise(r => setTimeout(r, ms));

// BREACH DORK COLLECTION (DuckDuckGo-optimized)
const BREACH_DORKS = {
    email: [
        '"{query}" breach OR leak OR dump',
        '"{query}" combolist OR credential OR password leaked',
        '"{query}" infostealer OR stealer logs OR redline',
        '"{query}" darknet OR dark web data for sale',
        '"{query}" pastebin OR paste.ee site mention',
        '"{query}" data breach notification',
    ],
    domain: [
        '"{query}" data breach OR leak OR ransomware',
        '"{query}" database exposed OR hacked OR exfiltration',
        '"{query}" security incident OR CVE OR compromise',
        '"{query}" lockbit OR alphv OR blackcat victim',
        '"{query}" employee credentials OR API key leaked',
        '"{query}" S3 bucket OR elasticsearch OR redis exposed',
    ],
    name: [
        '"{query}" data breach OR leak OR doxxed',
        '"{query}" credentials leaked OR personal information exposed',
        '"{query}" stealer logs OR infostealer',
    ],
    company: [
        '"{query}" data breach OR security incident OR ransomware',
        '"{query}" customer records exposed OR hacked database',
        '"{query}" lockbit OR alphv OR clop ransomware victim',
        '"{query}" SEC 8-K cybersecurity incident OR GDPR breach',
        '"{query}" initial access broker OR dark web data sale',
    ],
    phone: [
        '"{query}" breach OR leak OR exposed',
        '"{query}" sim swap OR data breach phone numbers',
    ],
};

const BREACH_NEWS_SITES = [
    { name: 'BleepingComputer', dork: q => `site:bleepingcomputer.com "${q}" breach OR hack` },
    { name: 'DataBreaches.net', dork: q => `site:databreaches.net "${q}"` },
    { name: 'KrebsOnSecurity', dork: q => `site:krebsonsecurity.com "${q}"` },
    { name: 'TheRecord', dork: q => `site:therecord.media "${q}" breach` },
    { name: 'HackerOne', dork: q => `site:hackerone.com "${q}"` },
    { name: 'TechCrunch', dork: q => `site:techcrunch.com "${q}" data breach` },
    { name: 'Pastebin', dork: q => `site:pastebin.com "${q}"` },
    { name: 'GitHub Gists', dork: q => `site:gist.github.com "${q}"` },
    { name: 'DataBreach.com', dork: q => `site:databreach.com "${q}"` },
];

// Deep leak discovery dorks — search for actual downloadable leaks
const LEAK_DOWNLOAD_DORKS = {
    email: [
        '"{query}" filetype:sql OR filetype:csv OR filetype:txt "password" OR "passwd"',
        '"{query}" site:raidforums.com OR site:breachforums.is OR site:breachforums.st',
        '"{query}" leak download OR dump download OR database download',
        '"{query}" pastebin OR ghostbin OR dpaste OR paste.ee credentials',
        '"{query}" mega.nz OR anonfiles OR gofile OR mediafire leak',
    ],
    domain: [
        '"{query}" database dump download OR leaked database',
        '"{query}" sql dump OR csv dump OR data leak download',
        '"{query}" site:raidforums.com OR site:breachforums.is OR site:breachforums.st',
        '"{query}" ransomware leak site OR data published',
        '"{query}" mega.nz OR anonfiles OR gofile OR mediafire dump',
        '"{query}" combolist OR credential stuffing list download',
    ],
    name: [
        '"{query}" doxxed OR personal data dump download',
        '"{query}" leaked records download OR exposed data',
    ],
    company: [
        '"{query}" database leak download OR ransomware published data',
        '"{query}" breach dump torrent OR magnet OR download link',
        '"{query}" employee data OR customer records dump download',
    ],
};

async function breachSearch(query, queryType) {
    const results = [];
    const foundBreachNames = new Set();

    const apiTasks = [];

    if (queryType === 'email') {
        apiTasks.push(checkHIBP(query, results, foundBreachNames));
        apiTasks.push(checkXposedOrNot(query, results, foundBreachNames));
        apiTasks.push(checkEmailRep(query, results, foundBreachNames));
        apiTasks.push(checkProxyNovaCOMB(query, results, foundBreachNames));
        apiTasks.push(checkHaveIBeenSold(query, results, foundBreachNames));
        apiTasks.push(checkLeakPeek(query, results, foundBreachNames));
    }

    if (queryType === 'email' || queryType === 'domain') {
        apiTasks.push(checkHudsonRock(query, queryType, results, foundBreachNames));
        apiTasks.push(checkIntelX(query, queryType, results, foundBreachNames));
        apiTasks.push(checkDataBreachCom(query, queryType, results, foundBreachNames));
    }

    // These run for all types
    apiTasks.push(checkBreachDirectory(query, queryType, results, foundBreachNames));
    apiTasks.push(checkLeakLookup(query, queryType, results, foundBreachNames));
    apiTasks.push(checkLeakCheck(query, queryType, results, foundBreachNames));
    apiTasks.push(checkDeHashed(query, queryType, results, foundBreachNames));

    // API key-based sources
    const dehashedKey = getApiKey('dehashed');
    if (dehashedKey) {
        apiTasks.push(checkDeHashedAPI(query, queryType, dehashedKey, results, foundBreachNames));
    }

    await Promise.allSettled(apiTasks);

    const dorks = (BREACH_DORKS[queryType] || BREACH_DORKS.email).slice(0, 4);
    const searchTasks = dorks.map(d => searchDuckDuckGo(d.replace('{query}', query), query, results));
    await Promise.allSettled(searchTasks);

    const siteTasks = BREACH_NEWS_SITES.slice(0, 6).map(s => searchBreachSource(s, query, results));
    await Promise.allSettled(siteTasks);

    if (queryType === 'email' || queryType === 'domain') {
        await searchGitHub(query, queryType, results).catch(() => {});
    }

    if (queryType === 'domain') {
        await searchWayback(query, results).catch(() => {});
    }

    await searchLeakDownloads(query, queryType, results, foundBreachNames).catch(() => {});

    if (foundBreachNames.size > 0) {
        await scrapeLeakDetails(query, queryType, foundBreachNames, results).catch(() => {});
    }

    return results;
}

// 1. HIBP
async function checkHIBP(email, results, foundBreachNames) {
    const apiKey = getApiKey('hibp');
    try {
        const headers = { 'User-Agent': 'OSINT-DeepScraper', 'Accept': 'application/json' };

        if (apiKey) {
            headers['hibp-api-key'] = apiKey;
            const [breachRes, pasteRes] = await Promise.allSettled([
                axios.get(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`, {
                    headers, timeout: 12000, validateStatus: s => s < 500,
                }),
                (async () => {
                    await delay(1600);
                    return axios.get(`https://haveibeenpwned.com/api/v3/pasteaccount/${encodeURIComponent(email)}`, {
                        headers, timeout: 12000, validateStatus: s => s < 500,
                    });
                })(),
            ]);

            if (breachRes.status === 'fulfilled' && breachRes.value.status === 200 && Array.isArray(breachRes.value.data)) {
                breachRes.value.data.forEach(b => {
                    foundBreachNames.add(b.Name);
                    results.push({
                        source: 'BreachDetector', type: 'confirmed_breach', confidence: 0.98,
                        data: {
                            email, breachName: b.Name, breachTitle: b.Title, breachDomain: b.Domain,
                            breachDate: b.BreachDate, addedDate: b.AddedDate, pwnCount: b.PwnCount,
                            description: stripHtml(b.Description || ''), dataClasses: b.DataClasses,
                            isVerified: b.IsVerified, isSensitive: b.IsSensitive,
                            severity: b.PwnCount > 1000000 ? 'CRITICAL' : b.PwnCount > 100000 ? 'HIGH' : 'MEDIUM',
                            link: `https://haveibeenpwned.com/PwnedWebsites#${b.Name}`,
                            checkedVia: 'HIBP API v3',
                        }
                    });
                });
            }
            if (pasteRes.status === 'fulfilled' && pasteRes.value.status === 200 && Array.isArray(pasteRes.value.data)) {
                pasteRes.value.data.forEach(p => {
                    results.push({
                        source: 'BreachDetector', type: 'paste_exposure', confidence: 0.85,
                        data: {
                            email, pasteSource: p.Source, pasteId: p.Id,
                            pasteTitle: p.Title || 'Untitled', pasteDate: p.Date,
                            emailCount: p.EmailCount,
                            link: p.Source === 'Pastebin' ? `https://pastebin.com/${p.Id}` : `https://haveibeenpwned.com`,
                            severity: 'HIGH', checkedVia: 'HIBP API v3'
                        }
                    });
                });
            }
        } else {
            // No API key — try the unofficial unified search (browser-only endpoint)
            const res = await axios.get(`https://haveibeenpwned.com/unifiedsearch/${encodeURIComponent(email)}`, {
                headers: {
                    ...headers,
                    'Referer': 'https://haveibeenpwned.com/',
                    'Origin': 'https://haveibeenpwned.com',
                },
                timeout: 12000, validateStatus: s => s < 500,
            });
            if (res.status === 200 && res.data) {
                (res.data.Breaches || []).forEach(b => {
                    foundBreachNames.add(b.Name);
                    results.push({
                        source: 'BreachDetector', type: 'confirmed_breach', confidence: 0.95,
                        data: {
                            email, breachName: b.Name, breachTitle: b.Title, breachDomain: b.Domain,
                            breachDate: b.BreachDate, pwnCount: b.PwnCount,
                            description: stripHtml(b.Description || ''),
                            dataClasses: b.DataClasses, isVerified: b.IsVerified,
                            severity: b.PwnCount > 1000000 ? 'CRITICAL' : b.PwnCount > 100000 ? 'HIGH' : 'MEDIUM',
                            link: `https://haveibeenpwned.com/PwnedWebsites#${b.Name}`,
                            checkedVia: 'HIBP (no API key)',
                        }
                    });
                });
                (res.data.Pastes || []).forEach(p => {
                    results.push({
                        source: 'BreachDetector', type: 'paste_exposure', confidence: 0.82,
                        data: {
                            email, pasteSource: p.Source, pasteId: p.Id,
                            pasteTitle: p.Title || 'Untitled', pasteDate: p.Date,
                            link: p.Source === 'Pastebin' ? `https://pastebin.com/${p.Id}` : p.Id,
                            severity: 'HIGH', checkedVia: 'HIBP (no API key)'
                        }
                    });
                });
            } else {
                // No API key and unified search failed — add informational note
                results.push({
                    source: 'BreachDetector', type: 'hibp_check', confidence: 0.3,
                    data: {
                        email, status: 'HIBP check limited — add API key for full results',
                        note: 'Add HIBP API key in Settings for reliable breach checking',
                        link: 'https://haveibeenpwned.com/API/Key',
                        severity: 'INFO', checkedVia: 'HIBP'
                    }
                });
            }
        }
    } catch (err) {
        results.push({
            source: 'BreachDetector', type: 'hibp_check', confidence: 0.2,
            data: {
                email, status: 'HIBP check failed',
                note: 'Add HIBP API key in Settings for reliable results',
                link: 'https://haveibeenpwned.com/API/Key',
                severity: 'INFO', checkedVia: 'HIBP'
            }
        });
    }
}

// 2. XposedOrNot (free email breach check + analytics)
async function checkXposedOrNot(email, results, foundBreachNames) {
    try {
        const [checkRes, analyticsRes] = await Promise.allSettled([
            axios.get(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, {
                headers: { 'Accept': 'application/json', 'User-Agent': UA },
                timeout: 12000, validateStatus: s => s < 500,
            }),
            axios.get(`https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email)}`, {
                headers: { 'Accept': 'application/json', 'User-Agent': UA },
                timeout: 12000, validateStatus: s => s < 500,
            }),
        ]);

        let breachNames = [];
        let exposedData = [];
        let exposedYears = [];
        let riskScore = null;

        // Parse check-email response
        if (checkRes.status === 'fulfilled' && checkRes.value.status === 200 && checkRes.value.data) {
            const d = checkRes.value.data;
            const rawBreaches = d.breaches || d.ExposedBreaches?.breaches_details || [];
            breachNames = Array.isArray(rawBreaches) ? rawBreaches.map(b => typeof b === 'string' ? b : (b.breach || b.name || 'Unknown')) : [];
            breachNames.forEach(n => { if (n && n !== 'Unknown') foundBreachNames.add(n); });
        }

        // Parse analytics response (richer data)
        if (analyticsRes.status === 'fulfilled' && analyticsRes.value.status === 200 && analyticsRes.value.data) {
            const a = analyticsRes.value.data;
            if (a.BreachMetrics) {
                exposedData = a.BreachMetrics.xposed_data?.[0]?.split(';').filter(Boolean) || [];
                exposedYears = Object.keys(a.BreachMetrics.year || {});
                riskScore = a.BreachMetrics.risk?.[0]?.risk_label || null;
            }
            // Also get breach names from analytics if check failed
            if (breachNames.length === 0 && a.ExposedBreaches?.breaches_details) {
                breachNames = a.ExposedBreaches.breaches_details;
                breachNames.forEach(n => { if (n && n !== 'Unknown') foundBreachNames.add(n); });
            }
        }

        if (breachNames.length > 0) {
            results.push({
                source: 'BreachDetector', type: 'xposed_check', confidence: 0.88,
                data: {
                    email,
                    breachCount: breachNames.length,
                    breachNames: breachNames.slice(0, 30),
                    dataTypes: exposedData,
                    breachYears: exposedYears,
                    riskScore,
                    severity: breachNames.length > 8 ? 'CRITICAL' : breachNames.length > 3 ? 'HIGH' : 'MEDIUM',
                    link: `https://xposedornot.com/xposed?email=${encodeURIComponent(email)}`,
                    checkedVia: 'XposedOrNot',
                }
            });
        }
    } catch (err) { }
}

// 3. ProxyNova COMB (Collection of Many Breaches — 3.2B records)
//    Deep search: paginated fetch of all credential pairs
async function checkProxyNovaCOMB(email, results, foundBreachNames) {
    try {
        // First request: get count + first page
        const res = await axios.get(`https://api.proxynova.com/comb`, {
            params: { query: email, start: 0, limit: 100 },
            headers: { 'Accept': 'application/json', 'User-Agent': UA },
            timeout: 15000, validateStatus: s => s < 500,
        });
        if (res.status !== 200 || !res.data) return;

        const d = res.data;
        const count = d.count || 0;
        let allLines = d.lines || [];

        if (count === 0 && allLines.length === 0) return;

        // Deep fetch: paginate to get more results (up to 500 total)
        const maxFetch = 500;
        if (count > allLines.length && allLines.length > 0) {
            const pages = Math.min(Math.ceil(Math.min(count, maxFetch) / 100), 4); // max 4 extra pages
            const pagePromises = [];
            for (let p = 1; p <= pages; p++) {
                pagePromises.push(
                    axios.get(`https://api.proxynova.com/comb`, {
                        params: { query: email, start: p * 100, limit: 100 },
                        headers: { 'Accept': 'application/json', 'User-Agent': UA },
                        timeout: 12000, validateStatus: s => s < 500,
                    }).then(r => (r.status === 200 && r.data?.lines) ? r.data.lines : []).catch(() => [])
                );
            }
            const extraPages = await Promise.all(pagePromises);
            extraPages.forEach(lines => { allLines = allLines.concat(lines); });
        }

        foundBreachNames.add('COMB-Collection');

        // Parse credential pairs from lines (format: email:password or user:hash)
        const credentials = [];
        const uniquePasswords = new Set();
        allLines.forEach(line => {
            const str = String(line);
            const colonIdx = str.indexOf(':');
            if (colonIdx > 0) {
                const user = str.substring(0, colonIdx).trim();
                const pass = str.substring(colonIdx + 1).trim();
                if (pass && pass.length > 0 && !uniquePasswords.has(pass)) {
                    uniquePasswords.add(pass);
                    // Mask middle of password for display
                    const masked = pass.length <= 3 ? '***'
                        : pass.substring(0, 2) + '*'.repeat(Math.min(pass.length - 3, 10)) + pass.substring(pass.length - 1);
                    credentials.push({
                        username: user,
                        password_masked: masked,
                        password_length: pass.length,
                        is_hash: /^[a-f0-9]{32,}$/i.test(pass),
                    });
                }
            }
        });

        results.push({
            source: 'BreachDetector', type: 'comb_exposure', confidence: 0.95,
            data: {
                email,
                recordCount: count,
                fetchedRecords: allLines.length,
                credentials: credentials.slice(0, 50),
                uniquePasswords: uniquePasswords.size,
                hasPlaintextPasswords: credentials.some(c => !c.is_hash && c.password_length > 0),
                hasHashedPasswords: credentials.some(c => c.is_hash),
                note: `Found ${count.toLocaleString()} record(s) in COMB dataset (Collection of Many Breaches — 3.2 billion records). ${uniquePasswords.size} unique credential(s) extracted.`,
                severity: uniquePasswords.size > 5 ? 'CRITICAL' : count > 1 ? 'CRITICAL' : 'HIGH',
                link: `https://www.proxynova.com/tools/comb/?query=${encodeURIComponent(email)}`,
                downloadInfo: count > 0 ? `Search ProxyNova COMB for full results: https://www.proxynova.com/tools/comb/` : null,
                checkedVia: 'ProxyNova COMB (deep scan)',
            }
        });
    } catch (err) { }
}

// 4. EmailRep.io (free email reputation + breach signals)
async function checkEmailRep(email, results, foundBreachNames) {
    try {
        const res = await axios.get(`https://emailrep.io/${encodeURIComponent(email)}`, {
            headers: { 'User-Agent': 'OSINT-DeepScraper', 'Accept': 'application/json' },
            timeout: 12000, validateStatus: s => s < 500,
        });
        if (res.status === 200 && res.data && res.data.details) {
            const d = res.data;
            const det = d.details;
            results.push({
                source: 'BreachDetector', type: 'email_reputation', confidence: 0.85,
                data: {
                    email, reputation: d.reputation, suspicious: d.suspicious,
                    breachCount: det.credentials_leaked_count || 0,
                    dataBreaches: det.data_breach || false,
                    credentialsLeaked: det.credentials_leaked || false,
                    maliciousActivity: det.malicious_activity || false,
                    spamSender: det.spam_sender || false,
                    profilesFound: det.profiles || [],
                    firstSeen: det.first_seen || 'N/A',
                    lastSeen: det.last_seen || 'N/A',
                    severity: det.credentials_leaked ? 'CRITICAL' : det.data_breach ? 'HIGH' : det.malicious_activity ? 'MEDIUM' : 'LOW',
                    link: `https://emailrep.io/${encodeURIComponent(email)}`,
                    checkedVia: 'EmailRep.io',
                }
            });
            if (det.data_breach) foundBreachNames.add('EmailRep-detected');
        }
    } catch (err) { }
}

// 5. HudsonRock Cavalier (free OSINT + paid API v3)
async function checkHudsonRock(query, queryType, results, foundBreachNames) {
    const hudsonApiKey = getApiKey('hudsonrock');

    if (hudsonApiKey) {
        try {
            await checkHudsonRockPaid(query, queryType, hudsonApiKey, results, foundBreachNames);
            return; // paid API succeeded, skip free
        } catch (err) {
            console.warn(`[HudsonRock] Paid API failed, falling back to free: ${err.message}`);
        }
    }

    try {
        // Determine endpoint based on query type
        let typeParam, paramName;
        if (queryType === 'email') { typeParam = 'email'; paramName = 'email'; }
        else if (queryType === 'ip') { typeParam = 'ip'; paramName = 'ip'; }
        else if (queryType === 'name' || queryType === 'username') { typeParam = 'username'; paramName = 'username'; }
        else { typeParam = 'domain'; paramName = 'domain'; }

        const res = await axios.get(`https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-${typeParam}`, {
            params: { [paramName]: query },
            headers: { 'User-Agent': UA, 'Accept': 'application/json' },
            timeout: 15000, validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data) {
            const d = res.data;
            const stealerLogs = d.stealers || (Array.isArray(d.data) && d.data.length && d.data[0]?.computer_name ? d.data : []);

            // Case 1: Detailed stealer logs available (rare on free tier)
            if (Array.isArray(stealerLogs) && stealerLogs.length > 0) {
                foundBreachNames.add('Infostealer-Log');
                stealerLogs.slice(0, 15).forEach(log => {
                    results.push({
                        source: 'BreachDetector', type: 'infostealer_log', confidence: 0.93,
                        data: {
                            query,
                            computer_name: log.computer_name || 'N/A',
                            operating_system: log.operating_system || 'N/A',
                            malware_path: log.malware_path || 'N/A',
                            date_compromised: log.date_compromised || log.date || 'N/A',
                            ip: log.ip || 'N/A',
                            stealer_family: log.stealer_family || 'Unknown',
                            antiviruses: Array.isArray(log.antiviruses) ? log.antiviruses.join(', ') : (log.antiviruses || 'N/A'),
                            top_logins: (log.top_logins || []).slice(0, 5).map(l => typeof l === 'string' ? l : (l.url || l.login || JSON.stringify(l))).join(', '),
                            passwords_count: log.top_passwords ? log.top_passwords.length : 0,
                            severity: 'CRITICAL',
                            link: `https://cavalier.hudsonrock.com/`,
                            checkedVia: 'HudsonRock Cavalier (Infostealers)',
                        }
                    });
                });
            }

            // Case 2: Extract ALL summary intelligence (free API response)
            // Free API for domains returns: total, employees, users, third_parties, data.employees_urls, data.clients_urls, stats
            const employees = d.employees || d.compromised_employees || (d.stats?.totalEmployees) || 0;
            const users = d.users || d.compromised_users || (d.stats?.totalUsers) || 0;
            const thirdParties = d.third_parties || d.third_party || 0;
            const total = d.total || d.count || (employees + users + thirdParties) || 0;
            const lastEmployeeCompromised = d.last_employee_compromised || null;
            const lastUserCompromised = d.last_user_compromised || null;
            const totalCorporateServices = d.total_corporate_services || 0;
            const totalUrls = d.totalUrls || 0;

            // Extract compromised URLs (employees_urls / clients_urls / all_urls)
            const empUrls = d.data?.employees_urls || d.data?.employee_urls || [];
            const clientUrls = d.data?.clients_urls || d.data?.client_urls || [];
            const allUrls = d.data?.all_urls || [...empUrls, ...clientUrls];

            // Extract stats URLs
            const statsEmpUrls = d.stats?.employees_urls || [];
            const statsClientUrls = d.stats?.clients_urls || [];

            if (total > 0 || employees > 0 || users > 0 || totalCorporateServices > 0) {
                foundBreachNames.add('Infostealer-Log');

                // Build a rich intelligence summary
                const details = [];
                if (employees > 0) details.push(`${employees} employee credential(s) compromised`);
                if (users > 0) details.push(`${users} user credential(s) compromised`);
                if (thirdParties > 0) details.push(`${thirdParties} third-party service(s) exposed`);
                if (totalCorporateServices > 0) details.push(`${totalCorporateServices} corporate service(s) affected`);
                if (totalUrls > 0) details.push(`${totalUrls} compromised URL(s) found`);

                const recency = [];
                if (lastEmployeeCompromised) {
                    const daysAgo = Math.floor((Date.now() - new Date(lastEmployeeCompromised).getTime()) / 86400000);
                    recency.push(`Last employee compromised: ${new Date(lastEmployeeCompromised).toISOString().split('T')[0]} (${daysAgo} days ago)`);
                }
                if (lastUserCompromised) {
                    const daysAgo = Math.floor((Date.now() - new Date(lastUserCompromised).getTime()) / 86400000);
                    recency.push(`Last user compromised: ${new Date(lastUserCompromised).toISOString().split('T')[0]} (${daysAgo} days ago)`);
                }

                // Build compromised URLs list
                const compromisedUrls = allUrls.slice(0, 15).map(u => {
                    if (typeof u === 'string') return u;
                    return `${u.url || ''} (${u.type || 'unknown'}, seen ${u.occurrence || 1}x)`;
                }).filter(Boolean);

                // Determine severity based on recency and employee count
                let severity = 'HIGH';
                let confidence = 0.88;
                if (lastEmployeeCompromised || lastUserCompromised) {
                    const mostRecent = new Date(Math.max(
                        lastEmployeeCompromised ? new Date(lastEmployeeCompromised).getTime() : 0,
                        lastUserCompromised ? new Date(lastUserCompromised).getTime() : 0
                    ));
                    const daysAgo = Math.floor((Date.now() - mostRecent.getTime()) / 86400000);
                    if (daysAgo < 30) { severity = 'CRITICAL'; confidence = 0.93; }
                    else if (daysAgo < 90) { severity = 'CRITICAL'; confidence = 0.90; }
                    else if (daysAgo < 365) { severity = 'HIGH'; confidence = 0.88; }
                    else { severity = 'MEDIUM'; confidence = 0.80; }
                }
                if (employees >= 10) { severity = 'CRITICAL'; confidence = Math.max(confidence, 0.92); }

                results.push({
                    source: 'BreachDetector', type: 'infostealer_log', confidence,
                    data: {
                        query,
                        total_records: total,
                        employees_compromised: employees,
                        users_compromised: users,
                        third_parties_compromised: thirdParties,
                        total_corporate_services: totalCorporateServices,
                        compromised_urls_count: totalUrls || compromisedUrls.length,
                        compromised_urls: compromisedUrls.join('\n'),
                        last_employee_compromised: lastEmployeeCompromised ? new Date(lastEmployeeCompromised).toISOString().split('T')[0] : 'N/A',
                        last_user_compromised: lastUserCompromised ? new Date(lastUserCompromised).toISOString().split('T')[0] : 'N/A',
                        note: details.join(' · '),
                        recency_info: recency.join(' | '),
                        severity,
                        link: `https://cavalier.hudsonrock.com/`,
                        checkedVia: 'HudsonRock Cavalier',
                    }
                });
            }
        }
    } catch (err) {
        console.warn(`[HudsonRock] Free API error for ${query}: ${err.message}`);
    }
}

async function checkHudsonRockPaid(query, queryType, apiKey, results, foundBreachNames) {
    let endpoint, body;

    if (queryType === 'email') {
        endpoint = 'https://api.hudsonrock.com/json/v3/search-by-login/emails';
        body = { emails: [query] };
    } else if (queryType === 'ip') {
        endpoint = 'https://api.hudsonrock.com/json/v3/search-by-ip';
        body = { ips: [query] };
    } else {
        endpoint = 'https://api.hudsonrock.com/json/v3/search-by-domain';
        body = { domains: [query] };
    }

    const res = await axios.post(endpoint, body, {
        headers: { 'api-key': apiKey, 'Content-Type': 'application/json', 'Accept': 'application/json' },
        timeout: 20000, validateStatus: s => s < 500,
    });

    if (res.status === 200 && res.data && Array.isArray(res.data.data) && res.data.data.length > 0) {
        foundBreachNames.add('Infostealer-Log');
        const records = res.data.data;

        records.slice(0, 20).forEach(log => {
            // Extract credentials summary
            const creds = (log.credentials || []).slice(0, 10);
            const credSummary = creds.map(c => {
                const domain = c.domain || c.url || '';
                const type = c.type || 'unknown';
                return `${domain} (${type})`;
            }).join(', ');

            const employeeAt = Array.isArray(log.employeeAt) ? log.employeeAt.join(', ') : (log.employeeAt || 'N/A');
            const clientAt = Array.isArray(log.clientAt) ? log.clientAt.slice(0, 10).join(', ') : (log.clientAt || 'N/A');

            results.push({
                source: 'BreachDetector', type: 'infostealer_log', confidence: 0.96,
                data: {
                    query,
                    computer_name: log.computer_name || 'N/A',
                    operating_system: log.operating_system || 'N/A',
                    malware_path: log.malware_path || 'N/A',
                    stealer_family: log.stealer_family || 'Unknown',
                    date_compromised: log.date_compromised ? new Date(log.date_compromised).toISOString().split('T')[0] : 'N/A',
                    date_uploaded: log.date_uploaded ? new Date(log.date_uploaded).toISOString().split('T')[0] : 'N/A',
                    ip: log.ip || 'N/A',
                    employee_at: employeeAt,
                    client_at: clientAt,
                    credentials_count: (log.credentials || []).length,
                    credentials_summary: credSummary || 'N/A',
                    antiviruses: Array.isArray(log.antiviruses) ? log.antiviruses.join(', ') : (log.antiviruses || 'N/A'),
                    severity: 'CRITICAL',
                    link: `https://cavalier.hudsonrock.com/`,
                    checkedVia: 'HudsonRock Cavalier API v3 (Full)',
                }
            });
        });
    }
}

// 6. IntelX Phonebook (free demo)
async function checkIntelX(query, queryType, results, foundBreachNames) {
    try {
        const ixKey = getApiKey('intelx') || '9df61df0-84f7-4dc7-b34c-8ccfb8646ace';
        const searchRes = await axios.post('https://2.intelx.io/phonebook/search', {
            term: query, maxresults: 20, media: 0, sort: 2, terminate: []
        }, { headers: { 'x-key': ixKey, 'Content-Type': 'application/json' }, timeout: 12000, validateStatus: s => s < 500 });

        if (searchRes.status === 200 && searchRes.data?.id) {
            await delay(3000);
            const resultRes = await axios.get(`https://2.intelx.io/phonebook/search/result?id=${searchRes.data.id}&limit=30&offset=0`, {
                headers: { 'x-key': ixKey }, timeout: 12000, validateStatus: s => s < 500,
            });
            if (resultRes.status === 200 && resultRes.data?.selectors) {
                const selectors = resultRes.data.selectors || [];
                if (selectors.length > 0) {
                    const emailHits = selectors.filter(s => s.selectortypeh === 'Email Address');
                    const domainHits = selectors.filter(s => s.selectortypeh === 'Domain');
                    const urlHits = selectors.filter(s => s.selectortypeh === 'URL');
                    results.push({
                        source: 'BreachDetector', type: 'intelx_exposure', confidence: 0.8,
                        data: {
                            query, totalMentions: selectors.length,
                            emailsFound: emailHits.length, domainsFound: domainHits.length, urlsFound: urlHits.length,
                            exposedEmails: emailHits.slice(0, 15).map(s => s.selectorvalue),
                            exposedDomains: domainHits.slice(0, 10).map(s => s.selectorvalue),
                            severity: emailHits.length > 5 ? 'HIGH' : emailHits.length > 0 ? 'MEDIUM' : 'LOW',
                            link: `https://intelx.io/?s=${encodeURIComponent(query)}`,
                            checkedVia: 'Intelligence X Phonebook',
                        }
                    });
                }
            }
        }
    } catch (err) { }
}

// 7. BreachDirectory.org (free API via RapidAPI or direct)
async function checkBreachDirectory(query, queryType, results, foundBreachNames) {
    const rapidKey = getApiKey('rapidapi');
    try {
        if (rapidKey) {
            // RapidAPI endpoint (reliable)
            const res = await axios.get(`https://breachdirectory.p.rapidapi.com/`, {
                params: { func: 'auto', term: query },
                headers: {
                    'X-RapidAPI-Key': rapidKey,
                    'X-RapidAPI-Host': 'breachdirectory.p.rapidapi.com',
                    'User-Agent': UA,
                },
                timeout: 12000, validateStatus: s => s < 500,
            });
            if (res.status === 200 && res.data?.result) {
                const entries = Array.isArray(res.data.result) ? res.data.result : [];
                entries.slice(0, 20).forEach(entry => {
                    const src = entry.sources || entry.source || 'Unknown';
                    if (typeof src === 'string') foundBreachNames.add(src);
                    results.push({
                        source: 'BreachDetector', type: 'confirmed_breach', confidence: 0.92,
                        data: {
                            query, breachName: src, breachTitle: `${src} Breach`,
                            hashedPassword: entry.password ? '***REDACTED***' : null,
                            sha1: entry.sha1 || null,
                            severity: entry.password ? 'CRITICAL' : 'HIGH',
                            leakedFields: entry.fields || (entry.password ? ['email', 'password'] : ['email']),
                            link: `https://breachdirectory.org/`,
                            checkedVia: 'BreachDirectory (RapidAPI)',
                        }
                    });
                });
            }
        } else {
            // Fallback: search breach directory via DuckDuckGo
            await searchDuckDuckGoForSite('breachdirectory.org', query, results, 'BreachDirectory');
        }
    } catch (err) {
        await searchDuckDuckGoForSite('breachdirectory.org', query, results, 'BreachDirectory');
    }
}

// 8. Leak-Lookup.com (free public API)
async function checkLeakLookup(query, queryType, results, foundBreachNames) {
    try {
        const typeMap = { email: 'email_address', domain: 'domain', phone: 'phone', name: 'name' };
        const searchType = typeMap[queryType] || 'email_address';
        const res = await axios.get(`https://leak-lookup.com/api/search`, {
            params: { key: 'public', type: searchType, query },
            headers: { 'User-Agent': UA, 'Accept': 'application/json' },
            timeout: 12000, validateStatus: s => s < 500,
        });
        if (res.status === 200 && res.data && !res.data.error) {
            const entries = res.data.message || res.data.data || {};
            if (typeof entries === 'object' && !Array.isArray(entries)) {
                Object.entries(entries).forEach(([breachName, records]) => {
                    foundBreachNames.add(breachName);
                    const recCount = Array.isArray(records) ? records.length : 0;
                    results.push({
                        source: 'BreachDetector', type: 'confirmed_breach', confidence: 0.88,
                        data: {
                            query, breachName, breachTitle: `${breachName} Database`,
                            recordsFound: recCount,
                            leakedFields: recCount > 0 && typeof records[0] === 'object' ? Object.keys(records[0]) : [],
                            severity: recCount > 0 ? 'CRITICAL' : 'HIGH',
                            link: `https://leak-lookup.com/search`,
                            checkedVia: 'Leak-Lookup',
                        }
                    });
                });
            }
        }
    } catch (err) { }
}

// 9. LeakCheck (free public search)
async function checkLeakCheck(query, queryType, results, foundBreachNames) {
    const apiKey = getApiKey('leakcheck');
    try {
        const params = apiKey
            ? { key: apiKey, check: query, type: queryType === 'email' ? 'email' : 'domain' }
            : { check: query };
        const endpoint = apiKey
            ? 'https://leakcheck.io/api/v2/query'
            : 'https://leakcheck.io/api/public';

        const res = await axios.get(endpoint, {
            params,
            headers: { 'User-Agent': UA, 'Accept': 'application/json' },
            timeout: 12000, validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data) {
            const d = res.data;
            const sources = d.sources || d.result || [];
            if (d.found || (Array.isArray(sources) && sources.length > 0)) {
                sources.forEach(s => { if (s.name) foundBreachNames.add(s.name); });
                results.push({
                    source: 'BreachDetector', type: 'leakcheck_found', confidence: 0.88,
                    data: {
                        query, found: true,
                        breachCount: sources.length || d.count || 1,
                        breachSources: sources.slice(0, 20).map(s => s.name || 'Unknown'),
                        dates: sources.filter(s => s.date).map(s => s.date),
                        severity: sources.length > 3 ? 'CRITICAL' : sources.length > 0 ? 'HIGH' : 'MEDIUM',
                        link: 'https://leakcheck.io/',
                        checkedVia: apiKey ? 'LeakCheck API' : 'LeakCheck (public)',
                    }
                });
            }
        }
    } catch (err) { }
}

// 10. DeHashed (Google dork fallback / API if key present)
async function checkDeHashed(query, queryType, results, foundBreachNames) {
    // Free dork approach via DuckDuckGo
    await searchDuckDuckGoForSite('dehashed.com', query, results, 'DeHashed');
}

async function checkDeHashedAPI(query, queryType, apiKey, results, foundBreachNames) {
    try {
        // DeHashed uses BasicAuth with email:apikey
        const email = getApiKey('dehashed_email') || '';
        const encodedAuth = Buffer.from(`${email}:${apiKey}`).toString('base64');

        const typeMap = { email: 'email', domain: 'domain', name: 'name', phone: 'phone' };
        const searchField = typeMap[queryType] || 'email';

        const res = await axios.get(`https://api.dehashed.com/search`, {
            params: { query: `${searchField}:${query}`, size: 20 },
            headers: {
                'Authorization': `Basic ${encodedAuth}`,
                'Accept': 'application/json',
                'User-Agent': UA,
            },
            timeout: 12000, validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data?.entries) {
            const entries = res.data.entries || [];
            const totalEntries = res.data.total || entries.length;
            if (entries.length > 0) {
                foundBreachNames.add('DeHashed-Direct');
                entries.slice(0, 15).forEach(entry => {
                    const dbName = entry.database_name || 'Unknown';
                    foundBreachNames.add(dbName);
                    results.push({
                        source: 'BreachDetector', type: 'confirmed_breach', confidence: 0.95,
                        data: {
                            query, breachName: dbName, breachTitle: `${dbName} Database`,
                            email: entry.email || null,
                            username: entry.username || null,
                            hashedPassword: entry.hashed_password ? '***HASH FOUND***' : null,
                            ipAddress: entry.ip_address || null,
                            phone: entry.phone || null,
                            name: entry.name || null,
                            vin: entry.vin || null,
                            address: entry.address || null,
                            totalRecords: totalEntries,
                            severity: entry.hashed_password || entry.password ? 'CRITICAL' : 'HIGH',
                            link: `https://dehashed.com/search?query=${encodeURIComponent(query)}`,
                            checkedVia: 'DeHashed API',
                        }
                    });
                });
            }
        }
    } catch (err) { }
}

// 11. LeakPeek (free email check)
async function checkLeakPeek(email, results, foundBreachNames) {
    try {
        // Try their search endpoint
        const res = await axios.get(`https://leakpeek.com/api/search`, {
            params: { query: email, type: 'email' },
            headers: { 'User-Agent': UA, 'Accept': 'application/json' },
            timeout: 12000, validateStatus: s => s < 500,
        });
        if (res.status === 200 && res.data?.results) {
            const entries = res.data.results || [];
            entries.slice(0, 10).forEach(entry => {
                const src = entry.source || entry.database || 'Unknown';
                foundBreachNames.add(src);
                results.push({
                    source: 'BreachDetector', type: 'leakpeek_found', confidence: 0.82,
                    data: {
                        email, breachName: src,
                        leakedData: entry.fields || Object.keys(entry).filter(k => !['source', 'database'].includes(k)),
                        severity: 'HIGH',
                        link: 'https://leakpeek.com/',
                        checkedVia: 'LeakPeek',
                    }
                });
            });
        }
    } catch (err) {
        // Silent fail — not a critical source
    }
}

// 12. HaveIBeenSold (data broker check)
async function checkHaveIBeenSold(email, results, foundBreachNames) {
    try {
        const res = await axios.post('https://haveibeensold.app/api/v2/email/check', { email }, {
            headers: { 'User-Agent': UA, 'Content-Type': 'application/json' },
            timeout: 10000, validateStatus: s => s < 500,
        });
        if (res.status === 200 && res.data) {
            const d = res.data;
            if (d.result === true || d.sold === true || d.found === true) {
                foundBreachNames.add('DataBroker-sold');
                results.push({
                    source: 'BreachDetector', type: 'data_broker_sold', confidence: 0.78,
                    data: {
                        email, sold: true,
                        note: 'Email found being sold by data brokers',
                        severity: 'HIGH',
                        link: 'https://haveibeensold.app/',
                        checkedVia: 'HaveIBeenSold',
                    }
                });
            }
        }
    } catch (err) { }
}

// LEAK DETAIL SCRAPING
// For every confirmed breach found, search for what was leaked
async function scrapeLeakDetails(query, queryType, foundBreachNames, results) {
    const breachNames = [...foundBreachNames]
        .filter(n => !n.includes('-detected') && !n.includes('-sold') && !n.includes('COMB') && !n.includes('Infostealer'))
        .slice(0, 8);

    const detailTasks = breachNames.map(async (breachName) => {
        try {
            const sq = `"${breachName}" breach leaked data what was exposed records compromised`;
            const detail = await fetchDuckDuckGoSnippet(sq);
            if (detail) {
                const allText = (detail.featured + ' ' + detail.snippets.join(' ')).toLowerCase();
                const leakedDataTypes = extractLeakedDataTypes(allText);
                const recordCount = extractRecordCount(allText);
                const breachDate = extractBreachDate(allText);

                results.push({
                    source: 'BreachDetector', type: 'leak_detail', confidence: 0.72,
                    data: {
                        query, breachName,
                        leakSummary: detail.featured ? detail.featured.substring(0, 500) : detail.snippets[0]?.substring(0, 400) || 'Details found',
                        leakedDataTypes,
                        estimatedRecords: recordCount,
                        breachDate: breachDate || 'Unknown',
                        damageAssessment: assessDamage(leakedDataTypes),
                        sourceArticles: detail.articles.slice(0, 3),
                        severity: leakedDataTypes.includes('passwords') || leakedDataTypes.includes('credit cards') || leakedDataTypes.includes('ssn') ? 'CRITICAL' : leakedDataTypes.includes('emails') ? 'HIGH' : 'MEDIUM',
                        link: detail.articles[0]?.url || `https://duckduckgo.com/?q=${encodeURIComponent(breachName + ' breach')}`,
                        checkedVia: 'Leak Detail Scraper',
                    }
                });
            }
        } catch (err) { }
    });

    await Promise.allSettled(detailTasks);
}

// SEARCH UTILITIES (DuckDuckGo — less rate limiting than Google)
async function fetchDuckDuckGoSnippet(searchQuery) {
    try {
        const res = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: searchQuery },
            headers: {
                'User-Agent': UA,
                'Accept': 'text/html',
                'Accept-Language': 'en-US,en;q=0.9',
            },
            timeout: 15000,
        });
        const $ = cheerio.load(res.data);
        const articles = [];
        const snippets = [];
        let featured = '';

        // DDG result selector
        $('.result').each((i, el) => {
            if (i >= 4) return;
            const title = $(el).find('.result__title').text().trim();
            const url = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (title && url) {
                articles.push({ title, url: url.startsWith('http') ? url : `https://${url}` });
                if (snippet) snippets.push(snippet);
            }
        });

        // Featured snippet
        featured = $('.c-base__title, .c-info__title').first().text().trim();

        return { featured, snippets, articles };
    } catch (err) {
        return null;
    }
}

async function searchDuckDuckGo(searchQuery, query, results) {
    try {
        const res = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: searchQuery },
            headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en-US,en;q=0.9' },
            timeout: 15000,
        });
        const $ = cheerio.load(res.data);
        $('.result').each((i, el) => {
            if (i >= 4) return;
            const title = $(el).find('.result__title').text().trim();
            const rawUrl = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (title && rawUrl) {
                const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
                const text = (title + ' ' + snippet).toLowerCase();
                let severity = 'INFO';
                if (text.includes('password') || text.includes('credential') || text.includes('dump') || text.includes('combolist')) severity = 'CRITICAL';
                else if (text.includes('breach') || text.includes('leak') || text.includes('hack') || text.includes('ransomware')) severity = 'HIGH';
                else if (text.includes('exposed') || text.includes('compromised') || text.includes('vulnerability')) severity = 'MEDIUM';
                results.push({
                    source: 'BreachDetector', type: 'breach_mention', confidence: severity === 'CRITICAL' ? 0.82 : severity === 'HIGH' ? 0.7 : 0.5,
                    data: { query, title, url, link: url, snippet: snippet.substring(0, 500), severity, dorkUsed: searchQuery }
                });
            }
        });
    } catch (err) { }
}

async function searchDuckDuckGoForSite(site, query, results, sourceName) {
    try {
        const dork = `site:${site} "${query}"`;
        const res = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: dork },
            headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en-US,en;q=0.9' },
            timeout: 15000,
        });
        const $ = cheerio.load(res.data);
        $('.result').each((i, el) => {
            if (i >= 3) return;
            const title = $(el).find('.result__title').text().trim();
            const rawUrl = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (title && rawUrl) {
                const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
                results.push({
                    source: 'BreachDetector', type: 'breach_source_hit', confidence: 0.65,
                    data: { query, breachSource: sourceName, title, url, link: url, snippet: snippet.substring(0, 400), severity: 'HIGH', checkedVia: `${sourceName} (DDG)` }
                });
            }
        });
    } catch (err) { }
}

async function searchBreachSource(source, query, results) {
    try {
        const dork = source.dork(query);
        const res = await axios.get(`https://html.duckduckgo.com/html/`, {
            params: { q: dork },
            headers: { 'User-Agent': UA, 'Accept': 'text/html', 'Accept-Language': 'en-US,en;q=0.9' },
            timeout: 15000,
        });
        const $ = cheerio.load(res.data);
        $('.result').each((i, el) => {
            if (i >= 3) return;
            const title = $(el).find('.result__title').text().trim();
            const rawUrl = $(el).find('.result__url').text().trim();
            const snippet = $(el).find('.result__snippet').text().trim();
            if (title && rawUrl) {
                const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
                results.push({
                    source: 'BreachDetector', type: 'breach_source_hit', confidence: 0.65,
                    data: { query, breachSource: source.name, title, url, link: url, snippet: snippet.substring(0, 400), severity: 'HIGH' }
                });
            }
        });
    } catch (err) { }
}

async function searchGitHub(query, queryType, results) {
    try {
        const ghQuery = queryType === 'email' ? `"${query}"` : `"${query}" password OR secret OR api_key OR token`;
        const response = await axios.get(`https://github.com/search`, {
            params: { q: ghQuery, type: 'code' },
            headers: { 'User-Agent': UA, 'Accept': 'text/html' },
            timeout: 15000, validateStatus: s => s < 500,
        });
        if (response.status === 200) {
            const $ = cheerio.load(response.data);
            const codeResults = [];
            $('[data-testid="results-list"] > div, .code-list-item').each((i, el) => {
                if (i >= 5) return;
                const repoLink = $(el).find('a[href*="/blob/"]').first().attr('href');
                const repoName = $(el).find('a').first().text().trim();
                if (repoLink) {
                    codeResults.push({ repo: repoName, url: `https://github.com${repoLink}`, link: `https://github.com${repoLink}` });
                }
            });
            if (codeResults.length > 0) {
                results.push({
                    source: 'BreachDetector', type: 'github_exposure', confidence: 0.72,
                    data: {
                        query, platform: 'GitHub', exposedIn: codeResults,
                        severity: 'HIGH',
                        note: 'Credentials or sensitive data found in public GitHub repositories',
                        link: `https://github.com/search?q=${encodeURIComponent(ghQuery)}&type=code`
                    }
                });
            }
        }
    } catch (err) { }
}

async function searchWayback(domain, results) {
    try {
        const response = await axios.get(`https://web.archive.org/cdx/search/cdx`, {
            params: {
                url: `${domain}/*`, output: 'json', limit: 100,
                fl: 'timestamp,original,statuscode,mimetype',
            },
            timeout: 15000, headers: { 'Accept': 'application/json' },
        });
        if (Array.isArray(response.data) && response.data.length > 1) {
            const snapshots = response.data.slice(1);
            const sensitivePatterns = ['.env', '.sql', '.bak', 'backup', '.log', 'admin', '.git', 'phpinfo', 'config', 'password', 'credentials', '.pem', '.key', 'wp-config', '.htpasswd', '.htaccess', 'database', 'dump', 'secret', 'private'];
            const sensitiveFiles = snapshots.filter(s => sensitivePatterns.some(p => (s[1] || '').toLowerCase().includes(p)));
            if (sensitiveFiles.length > 0) {
                results.push({
                    source: 'BreachDetector', type: 'wayback_exposure', confidence: 0.6,
                    data: {
                        domain,
                        sensitiveUrls: sensitiveFiles.slice(0, 20).map(s => ({
                            timestamp: s[0], url: s[1],
                            archiveUrl: `https://web.archive.org/web/${s[0]}/${s[1]}`,
                            link: `https://web.archive.org/web/${s[0]}/${s[1]}`,
                            status: s[2],
                        })),
                        severity: 'MEDIUM',
                        note: 'Historically exposed sensitive files found in Wayback Machine archives',
                        link: `https://web.archive.org/web/*/${domain}/*`,
                    }
                });
            }
            results.push({
                source: 'BreachDetector', type: 'wayback_history', confidence: 0.5,
                data: {
                    domain, totalSnapshots: snapshots.length,
                    oldestSnapshot: snapshots[0] ? `https://web.archive.org/web/${snapshots[0][0]}/${snapshots[0][1]}` : null,
                    link: `https://web.archive.org/web/*/${domain}`,
                    note: 'Historical snapshots from Internet Archive'
                }
            });
        }
    } catch (err) { }
}

// DATA EXTRACTION HELPERS
function extractLeakedDataTypes(text) {
    const checks = [
        ['passwords', /password|passwd|credential/i],
        ['emails', /email|e-mail/i],
        ['usernames', /username|user name|login/i],
        ['names', /full name|first name|last name|real name/i],
        ['phone numbers', /phone number|mobile|telephone/i],
        ['addresses', /address|street|city|zip|postal/i],
        ['IP addresses', /ip address|ip addr/i],
        ['credit cards', /credit card|card number|cvv|payment card/i],
        ['SSN', /social security|ssn|national id/i],
        ['dates of birth', /date of birth|dob|birthday/i],
        ['hashed passwords', /hashed password|bcrypt|sha1|sha256|md5/i],
        ['security questions', /security question|secret question/i],
        ['bank accounts', /bank account|banking|financial/i],
        ['medical records', /medical|health|patient/i],
        ['passport', /passport|travel document/i],
        ['driver license', /driver.?s? licen/i],
        ['geolocation', /geolocation|gps|location data/i],
        ['browsing history', /browsing history|search history|web history/i],
        ['chat messages', /chat message|chat log|conversation/i],
        ['photos', /photo|image|picture/i],
    ];
    return checks.filter(([, regex]) => regex.test(text)).map(([label]) => label);
}

function extractRecordCount(text) {
    const patterns = [
        /(\d+(?:\.\d+)?)\s*(billion|million|thousand|m|b|k)\s*(?:record|account|user|customer|row|entry)/i,
        /(?:record|account|user|customer)s?\s*(?:of|:)?\s*(\d[\d,]+)/i,
        /(\d[\d,]+)\s*(?:record|account|user|customer)/i,
    ];
    for (const p of patterns) {
        const m = text.match(p);
        if (m) {
            let num = parseFloat(m[1].replace(/,/g, ''));
            const suffix = (m[2] || '').toLowerCase();
            if (suffix === 'billion' || suffix === 'b') num *= 1e9;
            else if (suffix === 'million' || suffix === 'm') num *= 1e6;
            else if (suffix === 'thousand' || suffix === 'k') num *= 1e3;
            return num > 0 ? num.toLocaleString() : null;
        }
    }
    return null;
}

function extractBreachDate(text) {
    const m = text.match(/(january|february|march|april|may|june|july|august|september|october|november|december)\s+\d{4}/i)
        || text.match(/(\d{4})[/-](\d{2})[/-](\d{2})/);
    return m ? m[0] : null;
}

function assessDamage(leakedDataTypes) {
    const critical = ['passwords', 'credit cards', 'SSN', 'bank accounts', 'medical records', 'passport', 'driver license'];
    const high = ['emails', 'phone numbers', 'addresses', 'dates of birth'];
    const critCount = leakedDataTypes.filter(t => critical.includes(t)).length;
    const highCount = leakedDataTypes.filter(t => high.includes(t)).length;
    if (critCount >= 2) return 'SEVERE — Multiple critical data types exposed. Immediate risk of identity theft, financial fraud, and account takeover.';
    if (critCount === 1) return 'HIGH — Critical data exposed. Change passwords immediately and monitor financial accounts.';
    if (highCount >= 2) return 'MODERATE — Personal information exposed. Risk of phishing, social engineering, and targeted attacks.';
    if (highCount === 1) return 'LOW-MODERATE — Some personal data exposed. Basic risk of spam and phishing.';
    return 'INFORMATIONAL — Minimal data exposed. Low immediate risk.';
}

function stripHtml(html) {
    return html.replace(/<[^>]*>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').trim();
}

// 13. DataBreach.com (26B+ leaked records)
async function checkDataBreachCom(query, queryType, results, foundBreachNames) {
    try {
        // Try Telefunc RPC endpoint
        const res = await axios.post('https://databreach.com/_telefunc', JSON.stringify({
            file: '/app/rpc/search.telefunc.ts',
            name: 'public_search',
            args: [query],
        }), {
            headers: {
                'Content-Type': 'text/plain',
                'User-Agent': UA,
                'Accept': '*/*',
                'Origin': 'https://databreach.com',
                'Referer': 'https://databreach.com/',
            },
            timeout: 15000, validateStatus: s => s < 500,
        });

        if (res.status === 200 && res.data) {
            const data = res.data;
            // Telefunc returns { ret: ... } wrapper
            const ret = data.ret || data;
            const records = Array.isArray(ret) ? ret : (ret.results || ret.data || ret.entries || []);

            if (records.length > 0) {
                foundBreachNames.add('DataBreach.com');
                const breachNames = new Set();
                const leakedFields = new Set();
                const leakEntries = [];

                records.slice(0, 30).forEach(entry => {
                    const breach = entry.breach_name || entry.source || entry.database || entry.name || 'Unknown';
                    breachNames.add(breach);
                    // Collect leaked field types
                    Object.keys(entry).forEach(k => {
                        if (!['id', '_id', 'breach_name', 'source', 'database'].includes(k) && entry[k]) {
                            leakedFields.add(k);
                        }
                    });
                    leakEntries.push({
                        breach: breach,
                        email: entry.email || null,
                        username: entry.username || null,
                        hasPassword: !!(entry.password || entry.hashed_password || entry.hash),
                        passwordType: entry.password ? 'plaintext' : entry.hashed_password ? 'hashed' : entry.hash ? 'hash' : null,
                        phone: entry.phone || null,
                        name: entry.name || entry.full_name || null,
                        ip: entry.ip || entry.ip_address || null,
                        address: entry.address || null,
                    });
                });

                breachNames.forEach(n => foundBreachNames.add(n));
                const hasPlaintext = leakEntries.some(e => e.passwordType === 'plaintext');

                results.push({
                    source: 'BreachDetector', type: 'databreach_found', confidence: 0.93,
                    data: {
                        query,
                        totalRecords: records.length,
                        breachSources: [...breachNames],
                        leakedFields: [...leakedFields],
                        entries: leakEntries.slice(0, 20),
                        hasPlaintextPasswords: hasPlaintext,
                        severity: hasPlaintext ? 'CRITICAL' : leakEntries.some(e => e.hasPassword) ? 'CRITICAL' : 'HIGH',
                        note: `Found in ${breachNames.size} breach(es) on DataBreach.com (26B+ records). ${hasPlaintext ? '⚠️ PLAINTEXT PASSWORDS FOUND!' : ''}`,
                        link: `https://databreach.com/`,
                        downloadInfo: 'View full breach details at https://databreach.com/',
                        checkedVia: 'DataBreach.com',
                    }
                });
                return;
            }
        }
    } catch (err) { /* Telefunc failed, try scraping */ }

    // Fallback: scrape the web page for results
    try {
        const pageRes = await axios.get(`https://databreach.com/`, {
            headers: { 'User-Agent': UA, 'Accept': 'text/html' },
            timeout: 12000, validateStatus: s => s < 500,
        });
        if (pageRes.status === 200) {
            // Even if we can't search directly, we can look for breach listings
            const $ = cheerio.load(pageRes.data);
            // Check for public breach listing pages
            const breachLinks = [];
            $('a[href*="/breach/"]').each((i, el) => {
                if (i >= 10) return;
                const href = $(el).attr('href');
                const text = $(el).text().trim();
                if (href && text) breachLinks.push({ name: text, url: href.startsWith('http') ? href : `https://databreach.com${href}` });
            });
            // Also dork DDG for this specific target on databreach.com
            await searchDuckDuckGoForSite('databreach.com', query, results, 'DataBreach.com');
        }
    } catch (err) {
        // Final fallback: DDG search
        await searchDuckDuckGoForSite('databreach.com', query, results, 'DataBreach.com');
    }
}

// DEEP LEAK DOWNLOAD SEARCH
// Searches for actual download links, dump files, and leak archives
async function searchLeakDownloads(query, queryType, results, foundBreachNames) {
    const dorks = (LEAK_DOWNLOAD_DORKS[queryType] || LEAK_DOWNLOAD_DORKS.email).slice(0, 4);

    // Also search for each known breach name's download
    const breachDownloadDorks = [...foundBreachNames]
        .filter(n => !n.includes('-detected') && !n.includes('-sold') && !n.includes('COMB') && !n.includes('Infostealer') && !n.includes('DataBreach'))
        .slice(0, 5)
        .map(name => `"${name}" database download OR dump OR leak torrent OR mega.nz`);

    const allDorks = [...dorks.map(d => d.replace('{query}', query)), ...breachDownloadDorks];

    const downloadLinks = [];
    const seenUrls = new Set();

    const tasks = allDorks.map(async (dork) => {
        try {
            const snippet = await fetchDuckDuckGoSnippet(dork);
            if (!snippet) return;

            snippet.articles.forEach(article => {
                if (seenUrls.has(article.url)) return;
                seenUrls.add(article.url);

                const text = (article.title + ' ' + (snippet.snippets.join(' '))).toLowerCase();
                const url = article.url.toLowerCase();

                // Detect download-related URLs
                const isDownloadLink = /mega\.nz|anonfiles|gofile|mediafire|dropbox|drive\.google|onedrive|wetransfer|sendspace|zippyshare|1fichier|uploaded\.net/.test(url);
                const isForumLink = /raidforums|breachforums|breached\.|xss\.is|exploit\.in|nulled\.|cracked\.|leakbase/.test(url);
                const isPasteLink = /pastebin|ghostbin|paste\.ee|dpaste|hastebin|justpaste/.test(url);
                const isDumpMention = /dump|download|torrent|magnet|leaked database|data leak|combolist|credential list/.test(text);
                const isFileLink = /\.sql|\.csv|\.txt|\.gz|\.zip|\.tar|\.rar|\.7z|\.db|\.json/.test(url) || /\.sql|\.csv|\.txt|\.gz|\.zip|\.tar|\.rar/.test(text);

                if (isDownloadLink || isForumLink || isPasteLink || (isDumpMention && isFileLink)) {
                    let linkType = 'mention';
                    if (isDownloadLink) linkType = 'file_host';
                    else if (isForumLink) linkType = 'forum';
                    else if (isPasteLink) linkType = 'paste';
                    else if (isFileLink) linkType = 'direct_file';

                    downloadLinks.push({
                        title: article.title,
                        url: article.url,
                        linkType,
                        context: snippet.snippets[0]?.substring(0, 300) || '',
                        dorkUsed: dork,
                    });
                }
            });
        } catch (err) { }
    });

    await Promise.allSettled(tasks);

    if (downloadLinks.length > 0) {
        // Categorize links
        const fileHosts = downloadLinks.filter(l => l.linkType === 'file_host');
        const forums = downloadLinks.filter(l => l.linkType === 'forum');
        const pastes = downloadLinks.filter(l => l.linkType === 'paste');
        const directFiles = downloadLinks.filter(l => l.linkType === 'direct_file');

        results.push({
            source: 'BreachDetector', type: 'leak_download_found', confidence: 0.75,
            data: {
                query,
                totalLinks: downloadLinks.length,
                fileHostLinks: fileHosts.slice(0, 10),
                forumLinks: forums.slice(0, 10),
                pasteLinks: pastes.slice(0, 10),
                directFileLinks: directFiles.slice(0, 10),
                allLinks: downloadLinks.slice(0, 30),
                severity: fileHosts.length > 0 || directFiles.length > 0 ? 'CRITICAL' : forums.length > 0 ? 'HIGH' : 'MEDIUM',
                note: `Found ${downloadLinks.length} potential leak download link(s): ${fileHosts.length} file host(s), ${forums.length} forum post(s), ${pastes.length} paste(s), ${directFiles.length} direct file(s)`,
                link: downloadLinks[0]?.url || `https://duckduckgo.com/?q=${encodeURIComponent(query + ' leak download')}`,
                checkedVia: 'Deep Leak Search',
            }
        });
    }

    // Also search for the specific breach dumps on known leak aggregator sites
    const aggregatorDorks = [
        `"${query}" site:leak.sx OR site:snusbase.com OR site:leakpeek.com`,
        `"${query}" site:haveibeenpwned.com OR site:dehashed.com OR site:leakcheck.io`,
    ];
    const aggTasks = aggregatorDorks.map(dork => searchDuckDuckGo(dork, query, results));
    await Promise.allSettled(aggTasks);
}

module.exports = { breachSearch };
