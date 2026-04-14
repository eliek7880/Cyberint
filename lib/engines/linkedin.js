const axios = require('axios');
const cheerio = require('cheerio');

const UA_LIST = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0',
];
const ua = () => UA_LIST[Math.floor(Math.random() * UA_LIST.length)];
const delay = (ms) => new Promise(r => setTimeout(r, ms + Math.random() * 1500));

// DORK TEMPLATES — maximized coverage

const COMPANY_DORKS_CURRENT = [
    // C-Suite & Executives
    'site:linkedin.com/in/ "{query}" CEO OR CTO OR CFO OR COO OR CISO OR CIO OR CMO OR "Chief"',
    'site:linkedin.com/in/ "{query}" founder OR co-founder OR "co founder" OR "founding"',
    // Leadership
    'site:linkedin.com/in/ "{query}" VP OR "Vice President" OR SVP OR EVP OR "Managing Director"',
    'site:linkedin.com/in/ "{query}" Director OR "Head of" OR "Global Head"',
    // Engineering & Tech
    'site:linkedin.com/in/ "{query}" engineer OR developer OR programmer OR architect OR "tech lead"',
    'site:linkedin.com/in/ "{query}" devops OR SRE OR "site reliability" OR "platform engineer" OR cloud',
    'site:linkedin.com/in/ "{query}" "software engineer" OR "senior engineer" OR "staff engineer" OR "principal engineer"',
    'site:linkedin.com/in/ "{query}" "data scientist" OR "data engineer" OR "machine learning" OR AI OR "data analyst"',
    // Security & IT
    'site:linkedin.com/in/ "{query}" security OR cybersecurity OR "information security" OR "security engineer" OR "SOC" OR "penetration tester"',
    'site:linkedin.com/in/ "{query}" "system administrator" OR "network engineer" OR "IT manager" OR infrastructure',
    // Product & Design
    'site:linkedin.com/in/ "{query}" "product manager" OR "product owner" OR "product designer" OR UX OR "UI designer"',
    // Sales & Marketing
    'site:linkedin.com/in/ "{query}" sales OR "account executive" OR "business development" OR SDR OR BDR',
    'site:linkedin.com/in/ "{query}" marketing OR "content manager" OR "growth" OR "digital marketing" OR SEO',
    // HR & People
    'site:linkedin.com/in/ "{query}" HR OR "human resources" OR recruiter OR "talent acquisition" OR "people operations"',
    // Finance & Legal
    'site:linkedin.com/in/ "{query}" finance OR accounting OR "financial analyst" OR controller OR treasurer',
    'site:linkedin.com/in/ "{query}" legal OR counsel OR compliance OR regulatory OR attorney OR lawyer',
    // Operations & Support
    'site:linkedin.com/in/ "{query}" operations OR "project manager" OR "program manager" OR logistics OR "supply chain"',
    'site:linkedin.com/in/ "{query}" "customer success" OR support OR "customer service" OR "solutions engineer"',
    // Management
    'site:linkedin.com/in/ "{query}" manager OR lead OR supervisor OR "team lead" OR principal',
    // General employees
    'site:linkedin.com/in/ "{query}" employee',
    'site:linkedin.com/in/ "{query}" "works at" OR "working at"',
    // Company page & posts
    'site:linkedin.com/company/ "{query}"',
    'site:linkedin.com "{query}" company hiring OR jobs OR "open positions"',
    'site:linkedin.com "{query}" "meet the team" OR "our team" OR "team members"',
];

const COMPANY_DORKS_FORMER = [
    'site:linkedin.com/in/ "previously" "{query}"',
    'site:linkedin.com/in/ "formerly" "{query}"',
    'site:linkedin.com/in/ "ex-{query}" OR "former {query}"',
    'site:linkedin.com/in/ "{query}" "left" OR "departed" OR "moved on"',
    'site:linkedin.com/in/ "past:" "{query}"',
    'site:linkedin.com/in/ "{query}" "worked at" -"works at"',
];

const NAME_DORKS = [
    'site:linkedin.com/in/ "{query}"',
    'site:linkedin.com/in/ "{query}" -company -hiring',
    '"{query}" linkedin.com/in/ profile',
    '"{query}" site:linkedin.com/in/',
    '"{query}" linkedin profile resume',
    'site:linkedin.com/in/ "{query}" engineer OR developer OR manager OR director',
    'site:linkedin.com/in/ "{query}" CEO OR CTO OR founder',
];

const EMAIL_DORKS = [
    'site:linkedin.com/in/ "{query}"',
    '"{query}" linkedin',
    '"{query}" site:linkedin.com',
];

const DOMAIN_DORKS = [
    'site:linkedin.com/in/ "@{query}"',
    'site:linkedin.com/in/ "{query}" employee',
    'site:linkedin.com/company/ "{query}"',
    'site:linkedin.com/in/ "{query}" engineer OR developer OR manager',
    'site:linkedin.com/in/ "{query}" CEO OR CTO OR founder OR CISO',
    'site:linkedin.com/in/ "{query}" security OR devops OR cloud',
    'site:linkedin.com/in/ "{query}" "works at"',
    'site:linkedin.com/in/ "{query}" HR OR recruiter OR sales',
    'site:linkedin.com/in/ "{query}" VP OR director OR "head of"',
    'site:linkedin.com/in/ "previously" "{query}"',
    'site:linkedin.com/in/ "formerly" "{query}"',
];

// JOB TITLE CLASSIFICATION

const TITLE_KEYWORDS = {
    executive: ['ceo', 'cto', 'cfo', 'coo', 'ciso', 'cio', 'cmo', 'cro', 'founder', 'co-founder', 'president', 'chief'],
    leadership: ['vp', 'vice president', 'svp', 'evp', 'director', 'head of', 'global head', 'managing director'],
    management: ['manager', 'lead', 'supervisor', 'team lead', 'principal', 'program manager', 'project manager'],
    engineering: ['engineer', 'developer', 'programmer', 'architect', 'devops', 'sre', 'software', 'full stack', 'backend', 'frontend', 'data engineer', 'platform', 'tech lead'],
    data_science: ['data scientist', 'machine learning', 'ml engineer', 'data analyst', 'ai ', 'deep learning', 'nlp'],
    security: ['security', 'cybersecurity', 'infosec', 'penetration', 'vulnerability', 'soc analyst', 'threat', 'red team', 'blue team'],
    it: ['system admin', 'it ', 'network', 'infrastructure', 'cloud', 'database', 'dba'],
    product: ['product manager', 'product owner', 'product designer', 'ux', 'ui designer', 'design'],
    hr: ['human resources', 'recruiter', 'talent', 'people operations', 'hr ', 'hiring'],
    sales: ['sales', 'account executive', 'business development', 'bdr', 'sdr', 'enterprise'],
    marketing: ['marketing', 'content', 'social media', 'brand', 'growth', 'seo', 'digital marketing'],
    finance: ['finance', 'accounting', 'controller', 'treasurer', 'financial', 'analyst'],
    legal: ['legal', 'counsel', 'compliance', 'regulatory', 'attorney', 'lawyer'],
    operations: ['operations', 'logistics', 'supply chain', 'warehouse', 'procurement'],
    support: ['customer success', 'support', 'customer service', 'solutions engineer', 'customer experience'],
};

// Common email patterns
const EMAIL_PATTERNS = [
    '{first}.{last}', '{first}{last}', '{f}{last}', '{first}_{last}',
    '{first}', '{last}.{first}', '{f}.{last}', '{first}-{last}',
];

// MAIN SEARCH FUNCTION

async function linkedinSearch(query, queryType) {
    const results = [];
    const seenUrls = new Set();
    const seenNames = new Set();

    const isCompanySearch = queryType === 'company' || queryType === 'domain';

    // Pick dork set
    let dorks;
    if (isCompanySearch) {
        dorks = [...COMPANY_DORKS_CURRENT, ...COMPANY_DORKS_FORMER];
    } else if (queryType === 'name') {
        dorks = NAME_DORKS;
    } else if (queryType === 'email') {
        dorks = EMAIL_DORKS;
    } else if (queryType === 'domain') {
        dorks = DOMAIN_DORKS;
    } else {
        dorks = NAME_DORKS;
    }

    const googleDorks = dorks.slice(0, 18);
    for (const dorkTemplate of googleDorks) {
        try {
            await delay(2000 + Math.random() * 2000);
            const searchQuery = dorkTemplate.replace(/\{query\}/g, query);

            // Page 1
            const p1 = await scrapeGoogle(searchQuery, 0);
            processSearchResults(p1, results, seenUrls, seenNames, query, queryType, 'Google');

            // Page 2 for company searches (more depth)
            if (isCompanySearch && p1.length >= 6) {
                await delay(1500 + Math.random() * 1500);
                const p2 = await scrapeGoogle(searchQuery, 10);
                processSearchResults(p2, results, seenUrls, seenNames, query, queryType, 'Google');
            }
        } catch (err) { /* rate limited — continue */ }
    }

    const ddgDorks = isCompanySearch ? [
        `site:linkedin.com/in/ "${query}" employee`,
        `site:linkedin.com/in/ "${query}" works at`,
        `site:linkedin.com/in/ "${query}" engineer OR developer`,
        `site:linkedin.com/in/ "${query}" manager OR director OR VP`,
        `site:linkedin.com/in/ "${query}" CEO OR CTO OR founder`,
        `site:linkedin.com/in/ "previously" "${query}"`,
        `site:linkedin.com/in/ "formerly" "${query}"`,
        `site:linkedin.com/company/ "${query}"`,
    ] : [
        `site:linkedin.com/in/ "${query}"`,
        `"${query}" linkedin profile`,
        `"${query}" site:linkedin.com/in/`,
    ];

    for (const dork of ddgDorks) {
        try {
            await delay(1500 + Math.random() * 1500);
            const ddgResults = await scrapeDDG(dork);
            processSearchResults(ddgResults, results, seenUrls, seenNames, query, queryType, 'DuckDuckGo');
        } catch (err) { /* continue */ }
    }

    const bingDorks = isCompanySearch ? [
        `site:linkedin.com/in/ "${query}" employee`,
        `site:linkedin.com/in/ "${query}" CEO OR CTO OR VP OR Director`,
        `site:linkedin.com/in/ "${query}" engineer OR developer OR security`,
        `site:linkedin.com/in/ "previously" "${query}" OR "formerly" "${query}"`,
        `site:linkedin.com/company/ "${query}"`,
    ] : [
        `site:linkedin.com/in/ "${query}"`,
        `"${query}" linkedin.com/in/`,
    ];

    for (const dork of bingDorks) {
        try {
            await delay(1500 + Math.random() * 1500);
            const bingResults = await scrapeBing(dork);
            processSearchResults(bingResults, results, seenUrls, seenNames, query, queryType, 'Bing');
        } catch (err) { /* continue */ }
    }

    if (isCompanySearch) {
        buildCompanyIntelligence(results, query, queryType);
    }

    return results;
}

// SEARCH ENGINE SCRAPERS

async function scrapeGoogle(searchQuery, start = 0) {
    const url = `https://www.google.com/search?q=${encodeURIComponent(searchQuery)}&num=15&start=${start}`;
    const response = await axios.get(url, {
        headers: { 'User-Agent': ua(), 'Accept': 'text/html,application/xhtml+xml', 'Accept-Language': 'en-US,en;q=0.9' },
        timeout: 15000,
    });
    const $ = cheerio.load(response.data);
    const items = [];

    $('div.g, div[data-sokoban-container]').each((i, el) => {
        if (i >= 10) return;
        const title = $(el).find('h3').first().text().trim();
        const link = $(el).find('a').first().attr('href');
        const snippet = $(el).find('.VwiC3b, .IsZvec, .s3v9rd').first().text().trim();

        if (title && link && !link.startsWith('/search')) {
            const cleanLink = link.startsWith('/url?q=')
                ? decodeURIComponent(link.split('/url?q=')[1].split('&')[0])
                : link;
            items.push({ title, link: cleanLink, snippet });
        }
    });
    return items;
}

async function scrapeDDG(searchQuery) {
    const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(searchQuery)}`;
    const response = await axios.get(url, {
        headers: { 'User-Agent': ua() }, timeout: 15000,
    });
    const $ = cheerio.load(response.data);
    const items = [];

    $('.result, .links_main').each((i, el) => {
        if (i >= 8) return;
        const title = $(el).find('.result__title a, .result__a').text().trim();
        const href = $(el).find('.result__title a, .result__a').attr('href');
        const snippet = $(el).find('.result__snippet').text().trim();

        if (title && href) {
            let cleanUrl = href;
            if (href.includes('uddg=')) {
                try { cleanUrl = decodeURIComponent(href.split('uddg=')[1].split('&')[0]); } catch (e) { }
            }
            items.push({ title, link: cleanUrl, snippet });
        }
    });
    return items;
}

async function scrapeBing(searchQuery) {
    const url = `https://www.bing.com/search?q=${encodeURIComponent(searchQuery)}&count=15`;
    const response = await axios.get(url, {
        headers: {
            'User-Agent': ua(),
            'Accept': 'text/html,application/xhtml+xml',
            'Accept-Language': 'en-US,en;q=0.9',
        },
        timeout: 15000,
    });
    const $ = cheerio.load(response.data);
    const items = [];

    $('li.b_algo').each((i, el) => {
        if (i >= 10) return;
        const title = $(el).find('h2 a').text().trim();
        const link = $(el).find('h2 a').attr('href');
        const snippet = $(el).find('.b_caption p, .b_algoSlug').text().trim();

        if (title && link) {
            items.push({ title, link, snippet });
        }
    });
    return items;
}

// RESULT PROCESSING

function processSearchResults(items, results, seenUrls, seenNames, query, queryType, searchEngine) {
    for (const item of items) {
        if (!item.link || seenUrls.has(item.link)) continue;
        seenUrls.add(item.link);

        const isProfile = item.link.includes('linkedin.com/in/');
        const isCompany = item.link.includes('linkedin.com/company/');
        const isCompanySearch = queryType === 'company' || queryType === 'domain';

        if (isProfile) {
            const profile = parseLinkedInProfile(item.title, item.snippet, item.link, query, queryType, searchEngine);
            // Deduplicate by name
            const nameKey = (profile.data.personName || '').toLowerCase().trim();
            if (nameKey && seenNames.has(nameKey)) continue;
            if (nameKey) seenNames.add(nameKey);

            // Detect former vs current employee
            const snippetLower = (item.snippet + ' ' + item.title).toLowerCase();
            const isFormer = /\b(previously|formerly|former|ex-|past:|left|departed)\b/.test(snippetLower)
                && isCompanySearch;

            if (isFormer) {
                profile.type = 'former_employee_profile';
                profile.data.employmentStatus = 'Former';
                profile.data.formerIndicator = snippetLower.match(/(previously|formerly|former|ex-|past:)/)?.[0] || 'former';
            } else if (isCompanySearch) {
                profile.data.employmentStatus = 'Current';
            }

            results.push(profile);
        } else if (isCompany) {
            results.push({
                source: 'LinkedIn',
                type: 'company_page',
                confidence: 0.85,
                data: {
                    query,
                    companyName: extractCompanyName(item.title),
                    title: item.title,
                    url: item.link,
                    link: item.link,
                    snippet: (item.snippet || '').substring(0, 500),
                    platform: 'LinkedIn',
                    searchEngine,
                    ...extractCompanyMetadata(item.snippet),
                },
            });
        } else if (item.link.includes('linkedin.com')) {
            results.push({
                source: 'LinkedIn',
                type: 'linkedin_mention',
                confidence: 0.4,
                data: {
                    query,
                    title: item.title,
                    url: item.link,
                    link: item.link,
                    snippet: (item.snippet || '').substring(0, 400),
                    platform: 'LinkedIn',
                    searchEngine,
                },
            });
        }
    }
}

// PROFILE PARSER

function parseLinkedInProfile(title, snippet, url, query, queryType, searchEngine) {
    const cleanTitle = title.replace(/\s*[\|–-]\s*LinkedIn\s*$/i, '').trim();
    const parts = cleanTitle.split(/\s*[\|–-]\s*/);

    const personName = parts[0] ? parts[0].trim() : cleanTitle;
    const jobTitle = parts[1] ? parts[1].trim() : '';
    const company = parts[2] ? parts[2].trim() : '';

    const usernameMatch = url.match(/linkedin\.com\/in\/([^\/\?]+)/);
    const username = usernameMatch ? usernameMatch[1] : '';

    const fullText = (jobTitle + ' ' + snippet + ' ' + company).toLowerCase();
    const department = classifyDepartment(fullText);
    const seniority = classifySeniority(fullText);

    const isEmployeeSearch = queryType === 'company' || queryType === 'domain';
    const type = isEmployeeSearch ? 'employee_profile' : 'linkedin_profile';

    const location = extractLocationFromSnippet(snippet);
    const emailMatch = (snippet || '').match(/[\w.+-]+@[\w-]+\.[\w.]+/);
    const email = emailMatch ? emailMatch[0] : null;

    // Extract years of experience from snippet
    const yearsMatch = (snippet || '').match(/(\d+)\+?\s*(?:years?|yrs?)\s*(?:of\s*)?(?:experience|exp)/i);
    const yearsExperience = yearsMatch ? parseInt(yearsMatch[1]) : null;

    // Extract skills/certifications mentioned
    const skills = extractSkills(fullText);

    return {
        source: 'LinkedIn',
        type,
        confidence: personName && jobTitle ? 0.88 : 0.6,
        data: {
            query,
            personName,
            jobTitle: jobTitle || 'N/A',
            company: company || (isEmployeeSearch ? query : 'N/A'),
            department,
            seniority,
            location: location || 'N/A',
            linkedinUrl: url,
            linkedinUsername: username,
            link: url,
            url,
            snippet: (snippet || '').substring(0, 500),
            platform: 'LinkedIn',
            searchEngine,
            employmentStatus: 'Current',
            ...(email ? { email } : {}),
            ...(yearsExperience ? { yearsExperience } : {}),
            ...(skills.length > 0 ? { skills } : {}),
        },
    };
}

// COMPANY INTELLIGENCE BUILDER

function buildCompanyIntelligence(results, query, queryType) {
    const currentEmployees = results.filter(r => r.type === 'employee_profile');
    const formerEmployees = results.filter(r => r.type === 'former_employee_profile');
    const allEmployees = [...currentEmployees, ...formerEmployees];

    if (allEmployees.length === 0) return;

    const deptCounts = {};
    const deptPeople = {};
    currentEmployees.forEach(e => {
        const dept = e.data.department || 'Other';
        if (!deptCounts[dept]) deptCounts[dept] = 0;
        if (!deptPeople[dept]) deptPeople[dept] = [];
        deptCounts[dept]++;
        deptPeople[dept].push({ name: e.data.personName, title: e.data.jobTitle, url: e.data.link });
    });

    const seniorityCounts = {};
    currentEmployees.forEach(e => {
        const s = e.data.seniority || 'Unknown';
        if (!seniorityCounts[s]) seniorityCounts[s] = 0;
        seniorityCounts[s]++;
    });

    const seniorLeaders = currentEmployees.filter(e =>
        e.data.seniority === 'Executive' || e.data.seniority === 'Leadership'
    );

    const formerDeptCounts = {};
    formerEmployees.forEach(e => {
        const dept = e.data.department || 'Other';
        if (!formerDeptCounts[dept]) formerDeptCounts[dept] = 0;
        formerDeptCounts[dept]++;
    });

    const locationCounts = {};
    allEmployees.forEach(e => {
        const loc = e.data.location;
        if (loc && loc !== 'N/A') {
            if (!locationCounts[loc]) locationCounts[loc] = 0;
            locationCounts[loc]++;
        }
    });

    const inferredPatterns = inferEmailPatterns(currentEmployees, query, queryType);

    results.push({
        source: 'LinkedIn',
        type: 'employee_summary',
        confidence: 0.92,
        data: {
            query,
            totalEmployeesFound: currentEmployees.length,
            totalFormerEmployees: formerEmployees.length,
            departments: deptCounts,
            departmentDetails: deptPeople,
            seniorityDistribution: seniorityCounts,
            seniorLeaders: seniorLeaders.map(e => ({
                name: e.data.personName,
                title: e.data.jobTitle,
                department: e.data.department,
                url: e.data.link,
            })),
            locations: locationCounts,
            link: `https://www.linkedin.com/company/${encodeURIComponent(query)}/people/`,
            note: `Found ${currentEmployees.length} current + ${formerEmployees.length} former employees across ${Object.keys(deptCounts).length} departments`,
        },
    });

    if (formerEmployees.length > 0) {
        results.push({
            source: 'LinkedIn',
            type: 'former_employee_summary',
            confidence: 0.85,
            data: {
                query,
                totalFormerEmployees: formerEmployees.length,
                departments: formerDeptCounts,
                people: formerEmployees.map(e => ({
                    name: e.data.personName,
                    title: e.data.jobTitle,
                    department: e.data.department,
                    indicator: e.data.formerIndicator,
                    url: e.data.link,
                })),
                severity: 'MEDIUM',
                note: `${formerEmployees.length} former employee(s) discovered — potential social engineering vectors`,
                link: `https://www.google.com/search?q=site:linkedin.com/in/+"previously"+"${encodeURIComponent(query)}"`,
            },
        });
    }

    const orgChart = {};
    const seniorityOrder = ['Executive', 'Leadership', 'Management', 'Senior', 'Mid-Level', 'Junior'];
    seniorityOrder.forEach(s => {
        const people = currentEmployees.filter(e => e.data.seniority === s);
        if (people.length > 0) {
            orgChart[s] = people.map(e => ({
                name: e.data.personName,
                title: e.data.jobTitle,
                department: e.data.department,
                url: e.data.link,
            }));
        }
    });

    results.push({
        source: 'LinkedIn',
        type: 'org_chart',
        confidence: 0.8,
        data: {
            query,
            orgChart,
            totalLevels: Object.keys(orgChart).length,
            note: `Organizational hierarchy mapped across ${Object.keys(orgChart).length} seniority levels`,
        },
    });

    if (inferredPatterns.length > 0) {
        results.push({
            source: 'LinkedIn',
            type: 'email_pattern_inference',
            confidence: 0.7,
            data: {
                query,
                domain: queryType === 'domain' ? query : null,
                patterns: inferredPatterns,
                sampleEmails: inferredPatterns[0]?.samples || [],
                note: `Inferred ${inferredPatterns.length} possible email pattern(s) from ${currentEmployees.length} employee names`,
            },
        });
    }

    const hiringIndicators = results.filter(r =>
        r.type === 'linkedin_mention' &&
        /hiring|jobs|open positions|join us|we.re (looking|hiring|growing)/i.test(r.data.snippet || '')
    );

    if (hiringIndicators.length > 0) {
        results.push({
            source: 'LinkedIn',
            type: 'hiring_intelligence',
            confidence: 0.75,
            data: {
                query,
                isHiring: true,
                hiringMentions: hiringIndicators.length,
                snippets: hiringIndicators.map(r => r.data.snippet.substring(0, 200)),
                note: `${hiringIndicators.length} hiring indicator(s) detected — company appears to be actively recruiting`,
            },
        });
    }
}

// CLASSIFICATION HELPERS

function classifyDepartment(text) {
    for (const [dept, keywords] of Object.entries(TITLE_KEYWORDS)) {
        if (keywords.some(kw => text.includes(kw))) {
            return dept.charAt(0).toUpperCase() + dept.slice(1).replace(/_/g, ' ');
        }
    }
    return 'Other';
}

function classifySeniority(text) {
    if (TITLE_KEYWORDS.executive.some(kw => text.includes(kw))) return 'Executive';
    if (TITLE_KEYWORDS.leadership.some(kw => text.includes(kw))) return 'Leadership';
    if (TITLE_KEYWORDS.management.some(kw => text.includes(kw))) return 'Management';
    if (text.includes('senior') || text.includes('sr.') || text.includes('sr ') || text.includes('staff') || text.includes('principal')) return 'Senior';
    if (text.includes('junior') || text.includes('jr.') || text.includes('jr ') || text.includes('intern') || text.includes('entry') || text.includes('associate')) return 'Junior';
    return 'Mid-Level';
}

function extractCompanyName(title) {
    return title.replace(/\s*[\|–-]\s*LinkedIn\s*$/i, '')
        .replace(/^.*?:\s*/, '')
        .trim();
}

function extractLocationFromSnippet(snippet) {
    if (!snippet) return '';
    const patterns = [
        /(?:📍|Location:?\s*|Based in\s*|,\s*)([A-Z][a-zA-Z\s]+(?:,\s*[A-Z][a-zA-Z\s]+)?)/i,
        /([A-Z][a-zA-Z]+(?:,\s*[A-Z]{2})?)(?:\s+area)/i,
        /(?:·\s*)([A-Z][a-zA-Z]+(?:,\s*[A-Z][a-zA-Z]+)?)\s*(?:·|$)/,
        /([A-Z][a-zA-Z]+,\s*[A-Z]{2})\b/,
    ];
    for (const p of patterns) {
        const m = snippet.match(p);
        if (m) return m[1].trim();
    }
    return '';
}

function extractCompanyMetadata(snippet) {
    if (!snippet) return {};
    const meta = {};

    // Employee count
    const sizeMatch = snippet.match(/(\d[\d,]+)\s*(?:employees?|people|team members|staff)/i);
    if (sizeMatch) meta.estimatedSize = sizeMatch[1].replace(/,/g, '');

    // Industry
    const industryMatch = snippet.match(/(?:industry|sector|specializ)(?:ing|es)?\s*(?:in|:)\s*([^.]+)/i);
    if (industryMatch) meta.industry = industryMatch[1].trim().substring(0, 100);

    // Founded
    const foundedMatch = snippet.match(/(?:founded|established|since)\s*(?:in\s*)?(\d{4})/i);
    if (foundedMatch) meta.founded = foundedMatch[1];

    // HQ
    const hqMatch = snippet.match(/(?:headquartered|based|HQ)\s*(?:in\s*)?([A-Z][a-zA-Z\s,]+)/i);
    if (hqMatch) meta.headquarters = hqMatch[1].trim().substring(0, 100);

    return meta;
}

function extractSkills(text) {
    const skillKeywords = ['aws', 'azure', 'gcp', 'kubernetes', 'docker', 'python', 'java', 'javascript',
        'react', 'angular', 'vue', 'node.js', 'golang', 'rust', 'c++', 'c#', '.net',
        'cissp', 'cisa', 'ceh', 'oscp', 'pmp', 'aws certified', 'ccna', 'ccnp',
        'terraform', 'ansible', 'jenkins', 'ci/cd', 'devsecops', 'scrum', 'agile',
        'machine learning', 'deep learning', 'nlp', 'computer vision', 'pytorch', 'tensorflow'];
    return skillKeywords.filter(s => text.includes(s));
}

function inferEmailPatterns(employees, query, queryType) {
    const domain = queryType === 'domain' ? query : query.toLowerCase().replace(/[^a-z0-9]/g, '') + '.com';
    const patterns = [];

    if (employees.length < 2) return patterns;

    // For each common pattern, generate sample emails
    const sampleEmployees = employees.slice(0, 5).filter(e => {
        const name = e.data.personName || '';
        return name.includes(' ') && name.length > 3;
    });

    if (sampleEmployees.length === 0) return patterns;

    EMAIL_PATTERNS.forEach(pattern => {
        const samples = sampleEmployees.map(e => {
            const parts = (e.data.personName || '').toLowerCase().split(/\s+/);
            if (parts.length < 2) return null;
            const first = parts[0].replace(/[^a-z]/g, '');
            const last = parts[parts.length - 1].replace(/[^a-z]/g, '');
            const f = first[0] || '';
            if (!first || !last) return null;

            return pattern
                .replace('{first}', first)
                .replace('{last}', last)
                .replace('{f}', f) + '@' + domain;
        }).filter(Boolean);

        if (samples.length > 0) {
            patterns.push({ pattern: `${pattern}@${domain}`, samples });
        }
    });

    return patterns;
}

module.exports = { linkedinSearch };
