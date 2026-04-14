'use strict';

const axios = require('axios');
const dns = require('dns').promises;
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// CONFIGURATION

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

let _config = {
    enabled: true,
    concurrency: 20,
    timeout: 8000,
    followRedirects: false,
    recursiveDepth: 2,
    maxProbesPerMode: 10000,
    batchSize: 500,
    circuitBreakerThreshold: 50,
    adaptiveThrottle: true,
    wordlists: {},
    enabledModes: ['subdomain', 'directory', 'api', 'backup', 'hidden_route'],
};

let _progress = null;
let _abort = false;

function setConfig(c) { _config = { ..._config, ...c }; }
function getConfig() { return { ..._config }; }
function setProgressCallback(fn) { _progress = fn; }
function abortScan() { _abort = true; }
function resetAbort() { _abort = false; }

function log(level, msg) { if (_progress) _progress(level, msg); }

// WORDLISTS

const WL_SUBDOMAINS = [
    'www','mail','ftp','smtp','pop','imap','webmail','admin','portal','vpn','remote',
    'dev','staging','test','api','app','mobile','cdn','static','assets','media','docs',
    'wiki','blog','forum','shop','store','secure','login','auth','sso','dashboard',
    'panel','cpanel','plesk','ns1','ns2','ns3','dns','mx','relay','db','database',
    'mysql','postgres','mongo','redis','elastic','git','gitlab','github','jenkins',
    'ci','cd','deploy','monitor','grafana','prometheus','kibana','nagios','zabbix',
    'backup','bak','old','legacy','archive','cloud','aws','azure','gcp','s3','proxy',
    'gateway','lb','internal','intranet','extranet','corp','office','qa','uat',
    'mx1','mx2','smtp2','mail2','autodiscover','exchange','owa','jira','confluence',
    'sentry','status','health','graphql','grpc','kafka','rabbitmq','worker','cron',
    'analytics','tracking','logs','elk','splunk','vault','secrets','config','cms',
    'crm','erp','hr','payroll','billing','payment','checkout','files','upload',
    'download','images','img','video','stream','preview','sandbox','demo','beta',
    'alpha','canary','edge','origin','node1','node2','web1','web2','app1','app2',
    'cache','memcached','api2','api3','v2','v3','staging2','prod','production',
    'preprod','minio','storage','dr','failover','sip','voip','pbx','ldap','ad',
    'sftp','ssh','rdp','vnc','bastion','jump','jumphost','harbor','nexus','sonar',
    'airflow','superset','metabase','pgadmin','adminer','traefik','consul','nomad',
    'kubernetes','k8s','rancher','portainer','argocd','tekton','spinnaker',
];

const WL_DIRECTORIES = [
    'admin','administrator','login','dashboard','panel','manage','management','console',
    'control','config','configuration','settings','setup','api','rest','graphql',
    'v1','v2','v3','docs','documentation','swagger','api-docs','redoc','openapi',
    'health','healthcheck','status','info','debug','test','testing','dev','development',
    'staging','preview','demo','beta','internal','private','backup','backups','bak',
    'old','temp','tmp','cache','upload','uploads','files','media','images','img',
    'assets','static','public','downloads','export','exports','data',
    'wp-admin','wp-content','wp-includes','wp-login.php','wordpress',
    'phpmyadmin','pma','phpinfo','phpinfo.php','server-status','server-info',
    '.git','.env','.htaccess','.htpasswd','.svn','.hg',
    'robots.txt','sitemap.xml','crossdomain.xml','security.txt','.well-known',
    'cgi-bin','scripts','bin','includes','lib','vendor','node_modules','dist','build',
    'src','source','app','application','system','core','database','db','sql','log',
    'logs','error_log','access_log','metrics','monitoring','trace','profiler',
    'user','users','account','accounts','profile','auth','authentication','oauth',
    'token','tokens','session','register','signup','search','feed','rss',
    'category','tag','post','posts','page','pages','article','blog','news',
    'shop','store','cart','checkout','payment','order','orders','product','products',
    'help','support','faq','contact','about','terms','privacy','legal',
    'xmlrpc.php','wp-json','wp-cron.php','readme.html',
    'elmah.axd','trace.axd','web.config','Global.asax',
    '.DS_Store','Thumbs.db','package.json','composer.json','Gemfile',
];

const WL_API = [
    'users','user','auth','login','register','signup','token','refresh','logout',
    'session','sessions','profile','profiles','account','accounts','admin','config',
    'settings','status','health','ping','version','info','debug','metrics','stats',
    'search','query','find','list','get','create','update','delete',
    'upload','download','export','import','sync','webhook','webhooks',
    'callback','notify','notification','notifications','event','events',
    'message','messages','chat','conversations','comment','comments',
    'post','posts','article','articles','feed','timeline',
    'product','products','item','items','order','orders','cart',
    'payment','payments','invoice','invoices','subscription','subscriptions',
    'file','files','document','documents','image','images','media',
    'report','reports','analytics','dashboard','graphql',
    'password','reset','forgot','verify','confirm','activate',
    'role','roles','permission','permissions','group','groups',
    'organization','org','team','teams','member','members',
    'key','keys','apikey','secret','credential','credentials',
    'log','logs','audit','error','errors',
    'batch','bulk','stream','socket','ws','sse',
    'oauth','oauth2','openid','saml','sso','ldap',
    'internal','private','test','staging','beta','v1','v2','v3',
];

const WL_HIDDEN_ROUTES = [
    'admin','administrator','_admin','__admin','admin.php','admin.html',
    'cpanel','webadmin','sysadmin','manager','manage','control-panel',
    'debug','_debug','__debug__','dbg','debugger','debug-console',
    'trace','profiler','_profiler','apm','monitoring',
    'actuator','actuator/health','actuator/info','actuator/env','actuator/beans',
    'actuator/mappings','actuator/configprops','actuator/metrics','actuator/loggers',
    'metrics','prometheus','grafana','kibana','elk',
    'console','terminal','shell','cmd','command','exec',
    'phpinfo','phpinfo.php','info.php','test.php','debug.php',
    'server-status','server-info','nginx_status','stub_status',
    'elmah','elmah.axd','trace.axd','glimpse',
    'swagger','swagger-ui','swagger-ui.html','api-docs','swagger.json','openapi.json',
    'redoc','rapidoc','graphiql','graphql-playground','altair',
    '_next','_nuxt','__nextjs','__nuxt',
    'wp-login.php','wp-admin','xmlrpc.php','wp-json',
    '.git/HEAD','.git/config','.env','.env.local','.env.production',
    '.env.development','.env.staging','.env.backup',
    'config.json','config.yml','config.yaml','config.xml',
    'package.json','composer.json','Gemfile','requirements.txt',
    'Dockerfile','docker-compose.yml','.dockerenv',
    'web.config','application.yml','application.properties',
    'dump','heapdump','threaddump','gc','memory',
    'install','installer','setup','upgrade','migrate','migration',
    'reset','restart','reload','refresh','flush','clear',
    'backdoor','secret','hidden','internal','private',
    '.well-known/security.txt','.well-known/openid-configuration',
    'health','healthz','readyz','livez','ready',
    'sitemap.xml.gz','error_log','access.log','debug.log',
];

const WL_BACKUP_EXTENSIONS = [
    '.bak','.backup','.old','.orig','.save','.swp','.swo','.tmp',
    '.temp','.copy','.bkp','~','.dist','.default','.sample','.example',
];

const WL_FILE_EXTENSIONS = [
    'php','asp','aspx','jsp','do','action','html','htm','js','json','xml',
    'yaml','yml','toml','ini','cfg','conf','txt','log','md','csv',
    'sql','db','sqlite','zip','tar','gz','rar','7z','pdf','env',
    'htaccess','htpasswd','key','pem','crt','cer','p12','pfx',
];

// Technology-specific paths (augmented when tech is detected)
const TECH_PATHS = {
    wordpress: [
        'wp-admin/','wp-content/','wp-includes/','wp-login.php','xmlrpc.php',
        'wp-json/wp/v2/users','wp-json/wp/v2/posts','wp-config.php.bak',
        'wp-content/debug.log','wp-content/uploads/','wp-cron.php',
        'wp-content/plugins/','wp-content/themes/','readme.html',
    ],
    laravel: [
        '.env','storage/logs/laravel.log','storage/framework/sessions/',
        'artisan','public/storage/','vendor/autoload.php','telescope',
        'horizon','nova','nova-api/',
    ],
    django: [
        'admin/','admin/login/','__debug__/','static/admin/',
        'api/schema/','api/docs/','silk/','django-rq/',
    ],
    spring: [
        'actuator/','actuator/health','actuator/info','actuator/env',
        'actuator/beans','actuator/mappings','actuator/configprops',
        'actuator/metrics','actuator/loggers','actuator/httptrace',
        'h2-console/','swagger-ui.html','v2/api-docs','v3/api-docs',
    ],
    nodejs: [
        'package.json','node_modules/','npm-debug.log','.npmrc',
        'yarn.lock','pnpm-lock.yaml','.env','.env.local',
    ],
    rails: [
        'rails/info/routes','rails/info/properties','rails/mailers',
        'sidekiq/','letter_opener/',
    ],
    nextjs: [
        '_next/data/','_next/static/','api/','_next/image',
    ],
    dotnet: [
        'elmah.axd','trace.axd','web.config','Global.asax',
        'appsettings.json','appsettings.Development.json',
    ],
};

// WORDLIST LOADER

function loadWordlist(mode, defaults) {
    const customPaths = _config.wordlists[mode] || [];
    const words = new Set(defaults);
    for (const wlPath of customPaths) {
        try {
            const resolved = path.resolve(wlPath);
            if (fs.existsSync(resolved)) {
                const lines = fs.readFileSync(resolved, 'utf8')
                    .split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
                lines.forEach(l => words.add(l));
                log('info', `   Loaded ${lines.length} words from ${path.basename(resolved)} for ${mode}`);
            }
        } catch {}
    }
    return [...words];
}

// BATCHED CONCURRENCY WITH CIRCUIT BREAKER

async function runBatched(items, worker, concurrency, label) {
    const results = [];
    const batchSz = _config.batchSize || 500;
    const cbThreshold = _config.circuitBreakerThreshold || 50;
    let consecutiveFails = 0;
    let broken = false;
    let throttleMs = 0;

    for (let i = 0; i < items.length; i += batchSz) {
        if (_abort || broken) break;
        const batch = items.slice(i, i + batchSz);
        const executing = new Set();

        for (const item of batch) {
            if (_abort || broken) break;

            const p = (async () => {
                if (throttleMs > 0) await sleep(throttleMs);
                try {
                    const r = await worker(item);
                    if (r) { consecutiveFails = 0; return r; }
                    consecutiveFails = 0;
                    return null;
                } catch {
                    consecutiveFails++;
                    if (consecutiveFails >= cbThreshold) {
                        broken = true;
                        log('warning', `   [${label}] Circuit breaker tripped after ${cbThreshold} consecutive failures`);
                    }
                    return null;
                }
            })();

            const tracked = p.then(r => { executing.delete(tracked); return r; });
            executing.add(tracked);

            if (executing.size >= concurrency) {
                const settled = await Promise.allSettled([...executing]);
                const hits = settled.filter(s => s.status === 'fulfilled' && s.value).map(s => s.value);
                results.push(...hits);
            }
        }

        if (executing.size > 0) {
            const settled = await Promise.allSettled([...executing]);
            const hits = settled.filter(s => s.status === 'fulfilled' && s.value).map(s => s.value);
            results.push(...hits);
        }
    }

    return results;
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// HTTP PROBE (centralized)

function detectWAF(headers) {
    if (!headers) return null;
    const h = JSON.stringify(headers).toLowerCase();
    if (h.includes('cloudflare') || h.includes('cf-ray')) return 'Cloudflare';
    if (h.includes('akamai')) return 'Akamai';
    if (h.includes('aws-waf') || h.includes('x-amzn-')) return 'AWS WAF';
    if (h.includes('incapsula') || h.includes('x-iinfo')) return 'Imperva';
    if (h.includes('sucuri')) return 'Sucuri';
    if (h.includes('f5') || h.includes('big-ip')) return 'F5 BIG-IP';
    if (h.includes('wordfence')) return 'Wordfence';
    if (h.includes('ddos-guard')) return 'DDoS-Guard';
    if (h.includes('stackpath')) return 'StackPath';
    return null;
}

function detectPatterns(body) {
    if (!body || typeof body !== 'string') return [];
    const patterns = [];
    const s = body.substring(0, 50000).toLowerCase();
    if (s.includes('sql syntax') || s.includes('mysql_fetch') || s.includes('ora-') || s.includes('pg_query')) patterns.push('SQL Error Details');
    if (s.includes('stack trace:') || s.includes('exception:') || s.includes('at org.springframework') || s.includes('traceback (most recent call last)')) patterns.push('Stack Trace Leak');
    if (s.includes('aws_access_key_id') || s.includes('akia') || s.includes('-----begin rsa private key-----') || s.includes('-----begin private key-----')) patterns.push('Hardcoded Secrets');
    if (s.includes('password =') || s.includes('db_password') || s.includes('secret_key') || s.includes('api_key =')) patterns.push('Config Leak');
    if (s.includes('index of /') || s.includes('directory listing') || s.includes('<title>index of')) patterns.push('Directory Listing');
    if (s.includes('phpmyadmin') && s.includes('server_type')) patterns.push('phpMyAdmin Exposed');
    if (s.includes('{"swagger"') || s.includes('"openapi"')) patterns.push('API Schema Exposed');
    if (s.includes('django') && s.includes('debug') && s.includes('traceback')) patterns.push('Django Debug Mode');
    if (s.includes('x-powered-by') || s.includes('server:')) patterns.push('Server Version Leak');
    return patterns;
}

function detectTechnology(headers, body) {
    const techs = [];
    const h = JSON.stringify(headers || {}).toLowerCase();
    const s = (body || '').substring(0, 30000).toLowerCase();
    if (s.includes('wp-content') || s.includes('wp-includes') || h.includes('x-powered-by: php')) techs.push('wordpress');
    if (s.includes('laravel') || h.includes('laravel_session')) techs.push('laravel');
    if (s.includes('csrfmiddlewaretoken') || s.includes('django')) techs.push('django');
    if (h.includes('x-powered-by: express') || s.includes('__next')) techs.push('nodejs');
    if (s.includes('_next/static') || s.includes('__next_data__')) techs.push('nextjs');
    if (h.includes('x-aspnet-version') || h.includes('x-powered-by: asp.net')) techs.push('dotnet');
    if (s.includes('spring') || h.includes('x-application-context')) techs.push('spring');
    if (s.includes('rails') || h.includes('x-powered-by: phusion passenger')) techs.push('rails');
    return techs;
}

async function httpProbe(url, opts = {}) {
    try {
        const res = await axios({
            method: opts.method || 'GET',
            url,
            headers: { 'User-Agent': UA, ...(opts.headers || {}) },
            timeout: opts.timeout || _config.timeout,
            validateStatus: () => true,
            maxRedirects: _config.followRedirects ? 3 : 0,
            maxContentLength: 1024 * 1024,
        });
        const body = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || '');
        return {
            status: res.status,
            size: body.length,
            headers: res.headers,
            contentType: res.headers['content-type'] || '',
            redirect: res.headers['location'] || null,
            title: extractTitle(body),
            waf: detectWAF(res.headers),
            patterns: detectPatterns(body),
            techs: detectTechnology(res.headers, body),
            bodyHash: crypto.createHash('md5').update(body.substring(0, 5000)).digest('hex'),
        };
    } catch { return null; }
}

function extractTitle(body) {
    if (!body || typeof body !== 'string') return null;
    const m = body.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
    return m ? m[1].trim() : null;
}

// PROTOCOL & WILDCARD DETECTION

async function detectBaseUrl(domain) {
    for (const proto of ['https', 'http']) {
        try {
            await axios.head(`${proto}://${domain}`, {
                headers: { 'User-Agent': UA }, timeout: 6000,
                validateStatus: () => true, maxRedirects: 3,
            });
            log('info', `   Protocol: ${proto.toUpperCase()} for ${domain}`);
            return `${proto}://${domain}`;
        } catch {}
    }
    return `https://${domain}`;
}

async function detectWildcard(targetUrl) {
    // Multi-probe wildcard detection — checks two random paths and compares
    const probes = [];
    for (let i = 0; i < 2; i++) {
        const rand = crypto.randomBytes(8).toString('hex');
        const url = `${targetUrl.replace(/\/$/, '')}/${rand}`;
        const res = await httpProbe(url);
        if (res) probes.push(res);
    }
    if (probes.length < 2) return null;
    // If both probes return same status + similar size + same hash → wildcard
    if (probes[0].status === probes[1].status &&
        Math.abs(probes[0].size - probes[1].size) < 200 &&
        probes[0].bodyHash === probes[1].bodyHash) {
        if (probes[0].status !== 404) {
            log('detail', `   Wildcard detected on ${targetUrl} (status ${probes[0].status}, hash ${probes[0].bodyHash.slice(0, 8)})`);
        }
        // Also capture the redirect Location for WAF catch-all detection
        const redirect = probes[0].redirect || null;
        const hasMatchingRedirect = redirect && probes[1].redirect === redirect;
        if (hasMatchingRedirect) {
            log('detail', `   Wildcard redirect target: ${redirect}`);
        }
        return {
            status: probes[0].status, size: probes[0].size, hash: probes[0].bodyHash,
            redirect: hasMatchingRedirect ? redirect : null,
        };
    }
    return null;
}

function isWildcard(wc, status, size, hash, redirect) {
    if (!wc) return false;
    if (hash && wc.hash && hash === wc.hash) return true;
    // Check redirect target match (WAF catch-all redirects go to the same Location)
    if (wc.redirect && redirect && wc.redirect === redirect) return true;
    return status === wc.status && Math.abs(size - wc.size) < 200;
}

/**
 * WAF Catch-All Redirect Detection
 * ----------------------------------
 * When a WAF is present, it often intercepts ALL requests to non-existent paths
 * and redirects them to the same location (e.g., 301/302 to /). This produces
 * hundreds of false positives that all look like real directories.
 *
 * Detection: If >60% of results share the SAME status code AND the same redirect
 * target (Location header), they are WAF catch-all redirects.
 *
 * Returns { isWafCatchAll, filteredResults, wafSummary }
 */
function filterWafCatchAllRedirects(results, label) {
    if (results.length < 3) return { isWafCatchAll: false, filteredResults: results, wafSummary: null };

    // Count status codes among results
    const statusCounts = {};
    for (const r of results) {
        const code = r.statusCode;
        if (!statusCounts[code]) statusCounts[code] = { count: 0, redirectTargets: {}, items: [] };
        statusCounts[code].count++;
        statusCounts[code].items.push(r);
        if (r.redirect) {
            const target = r.redirect;
            statusCounts[code].redirectTargets[target] = (statusCounts[code].redirectTargets[target] || 0) + 1;
        }
    }

    const totalResults = results.length;
    const threshold = 0.80; // 80% of results must share the same pattern
    let wafStatusCode = null;
    let wafRedirectTarget = null;
    let wafCount = 0;

    for (const [code, info] of Object.entries(statusCounts)) {
        const codeNum = parseInt(code);
        const ratio = info.count / totalResults;

        // Check 1: Redirect status codes (301/302/307/308) — if >60% share same status
        // AND most redirect to the same Location, it's a WAF catch-all
        if ([301, 302, 307, 308].includes(codeNum) && ratio >= threshold) {
            const redirectEntries = Object.entries(info.redirectTargets);
            if (redirectEntries.length > 0) {
                // Find the most common redirect target
                const [topTarget, topCount] = redirectEntries.sort((a, b) => b[1] - a[1])[0];
                // If >50% of this status code's results go to the same place, it's a catch-all
                if (topCount / info.count >= 0.5) {
                    wafStatusCode = codeNum;
                    wafRedirectTarget = topTarget;
                    wafCount = info.count;
                    break;
                }
            }
            // Even without Location header, if >60% share the same redirect status, flag it
            // (some WAFs strip Location headers or use meta-refresh)
            if (!wafStatusCode && ratio >= 0.75) {
                wafStatusCode = codeNum;
                wafRedirectTarget = null;
                wafCount = info.count;
            }
        }

        // Check 2: Even non-redirect codes — if WAF is present on any result AND
        // >85% share the same status, treat as WAF catch-all (e.g., all 200 with WAF)
        if (!wafStatusCode && ratio >= 0.85) {
            const wafItems = info.items.filter(r => r.waf);
            if (wafItems.length / info.count >= 0.7) {
                wafStatusCode = codeNum;
                wafCount = info.count;
            }
        }
    }

    if (!wafStatusCode) return { isWafCatchAll: false, filteredResults: results, wafSummary: null };

    // Filter out the WAF catch-all results
    const filtered = [];
    const wafFiltered = [];

    for (const r of results) {
        let isCatchAll = false;

        if (r.statusCode === wafStatusCode) {
            if (wafRedirectTarget) {
                // Match by redirect target
                isCatchAll = r.redirect === wafRedirectTarget;
            } else {
                // Without a redirect target, only filter results that are both the WAF status code AND flagged as WAF
                isCatchAll = r.waf === true;
            }
        }

        if (isCatchAll) {
            wafFiltered.push(r);
        } else {
            filtered.push(r);
        }
    }

    const wafName = wafFiltered[0]?.waf || 'Unknown';
    const summary = `WAF (${wafName}) detected: ${wafFiltered.length} paths returned catch-all ${wafStatusCode} redirects` +
        (wafRedirectTarget ? ` to ${wafRedirectTarget}` : '') + ` — filtered as false positives`;

    log('warning', `   [${label}] ${summary}`);

    return {
        isWafCatchAll: true,
        filteredResults: filtered,
        wafSummary: {
            wafName,
            statusCode: wafStatusCode,
            redirectTarget: wafRedirectTarget,
            filteredCount: wafFiltered.length,
            totalBeforeFilter: totalResults,
            remainingCount: filtered.length,
            summary,
        },
    };
}

async function resolveIP(domain) {
    try { return (await dns.resolve4(domain))[0] || null; } catch { return null; }
}

// MODE 1: SUBDOMAIN DNS BRUTE-FORCE

async function bruteSubdomains(domain) {
    const words = loadWordlist('subdomain', WL_SUBDOMAINS);
    const capped = words.slice(0, _config.maxProbesPerMode);

    // Detect DNS wildcard
    let dnsWildcard = null;
    try {
        const rand = crypto.randomBytes(8).toString('hex');
        const addrs = await dns.resolve4(`${rand}.${domain}`);
        if (addrs.length > 0) {
            dnsWildcard = addrs.sort().join(',');
            log('warning', `   DNS wildcard detected (${dnsWildcard}) — will filter matches`);
        }
    } catch {}

    log('info', `   [Subdomain] DNS brute-force: ${capped.length} words`);
    let found = 0;

    const worker = async (word) => {
        const fqdn = `${word}.${domain}`;
        try {
            const addrs = await dns.resolve4(fqdn);
            if (dnsWildcard && addrs.sort().join(',') === dnsWildcard) return null;
            found++;
            log('success', `   [Subdomain] ${fqdn} -> ${addrs.join(', ')}`);
            return { subdomain: fqdn, ips: addrs, ip: addrs[0], word, status: 'resolved' };
        } catch { return null; }
    };

    const results = await runBatched(capped, worker, _config.concurrency, 'Subdomain');
    log('info', `   [Subdomain] Complete: ${results.length} resolved / ${capped.length} probed`);
    return results;
}

// MODE 2: DIRECTORY RECURSIVE SCANNER

async function bruteDirectories(baseUrl, depth = 0, prefix = '', visited = new Set()) {
    const maxDepth = _config.recursiveDepth || 2;
    const words = loadWordlist('directory', WL_DIRECTORIES);
    const capped = words.slice(0, _config.maxProbesPerMode);
    const target = `${baseUrl}${prefix}`;
    const wc = await detectWildcard(target);

    const depthTag = depth > 0 ? ` [depth ${depth}: ${prefix}]` : '';
    log('info', `   [Directory] Scanning ${capped.length} paths on ${target}${depthTag}`);
    let found = 0;

    const worker = async (word) => {
        const fullPath = `${prefix}/${word}`;
        const url = `${baseUrl}${fullPath}`;
        const res = await httpProbe(url);
        if (!res) return null;

        const interesting = [200, 201, 301, 302, 307, 308, 401, 403, 405, 500].includes(res.status);
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if (interesting) {
            found++;
            const icon = res.status === 200 ? '  +' : res.status === 403 ? '  ~' : '  >';
            log('success', `${icon} [Directory] ${fullPath} — ${res.status} (${res.size}b)${res.waf ? ' [WAF]' : ''}`);
            if (res.patterns.length) log('warning', `     Anomalies: ${res.patterns.join(', ')}`);
            return {
                path: fullPath, url, statusCode: res.status, size: res.size,
                contentType: res.contentType, redirect: res.redirect, title: res.title,
                word, depth, waf: res.waf, patterns: res.patterns,
            };
        }
        return null;
    };

    let results = await runBatched(capped, worker, _config.concurrency, 'Directory');
    log('info', `   [Directory]${depthTag} ${results.length} found / ${capped.length} probed`);

    // WAF catch-all redirect detection and filtering
    let wafSummary = null;
    if (results.length > 0) {
        const wafCheck = filterWafCatchAllRedirects(results, `Directory${depthTag}`);
        if (wafCheck.isWafCatchAll) {
            wafSummary = wafCheck.wafSummary;
            results = wafCheck.filteredResults;
            log('info', `   [Directory]${depthTag} After WAF filter: ${results.length} genuine results remain`);
        }
    }

    // Recursive scan of discovered directories
    // GUARD: If depth 0 found mostly WAF redirects, do NOT recurse (they'll all produce more false positives)
    const shouldRecurse = depth < maxDepth && results.length > 0 && !_abort && !wafSummary;
    if (shouldRecurse) {
        const dirs = results.filter(r =>
            [200, 301, 302, 403].includes(r.statusCode) &&
            !r.path.includes('.') && !visited.has(r.path) &&
            !r.waf // Skip directories behind WAF for recursion
        ).slice(0, 15);

        if (dirs.length > 0) {
            log('info', `   [Directory] Recursing into ${dirs.length} directories at depth ${depth + 1}`);
            for (const dir of dirs) {
                if (_abort) break;
                visited.add(dir.path);
                const sub = await bruteDirectories(baseUrl, depth + 1, dir.path, visited);
                results = results.concat(sub);
            }
        }
    } else if (wafSummary && depth === 0) {
        log('info', `   [Directory] Skipping recursion — WAF catch-all detected at depth 0`);
    }

    // Attach WAF summary to results for the caller to use
    if (wafSummary) {
        results._wafSummary = wafSummary;
    }

    return results;
}

// MODE 3: FILE DISCOVERY

async function bruteFiles(baseUrl) {
    const names = loadWordlist('file', WL_DIRECTORIES.slice(0, 80));
    const exts = loadWordlist('extension', WL_FILE_EXTENSIONS).slice(0, 15);
    const wc = await detectWildcard(baseUrl);
    const items = [];
    for (const name of names) {
        for (const ext of exts) {
            if (items.length >= _config.maxProbesPerMode) break;
            items.push({ name, ext });
        }
        if (items.length >= _config.maxProbesPerMode) break;
    }

    log('info', `   [File] Scanning ${items.length} file combinations`);
    let found = 0;

    const worker = async ({ name, ext }) => {
        const filename = `${name}.${ext}`;
        const url = `${baseUrl}/${filename}`;
        const res = await httpProbe(url);
        if (!res) return null;
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if ([200, 201, 403].includes(res.status)) {
            found++;
            log('success', `   [File] /${filename} — ${res.status} (${res.size}b)`);
            return {
                path: `/${filename}`, url, statusCode: res.status, size: res.size,
                contentType: res.contentType, extension: ext, word: name,
                waf: res.waf, patterns: res.patterns,
            };
        }
        return null;
    };

    const results = await runBatched(items, worker, _config.concurrency, 'File');
    log('info', `   [File] Complete: ${results.length} found / ${items.length} probed`);
    return results;
}

// MODE 4: VHOST DISCOVERY

async function bruteVhosts(domain) {
    const words = loadWordlist('vhost', WL_SUBDOMAINS.slice(0, 100));
    const ip = await resolveIP(domain);
    if (!ip) { log('warning', `   [VHost] Cannot resolve IP for ${domain}`); return []; }

    log('info', `   [VHost] Fuzzing ${words.length} host headers against ${ip}`);

    // Get baseline response for the real domain
    const baseline = await httpProbe(`http://${ip}`, { headers: { Host: domain } });
    const baseHash = baseline?.bodyHash;

    const worker = async (word) => {
        const vhost = `${word}.${domain}`;
        const res = await httpProbe(`http://${ip}`, { headers: { Host: vhost } });
        if (!res) return null;
        // Filter out responses identical to baseline (default vhost)
        if (baseHash && res.bodyHash === baseHash) return null;
        if ([200, 301, 302, 307, 401, 403].includes(res.status)) {
            log('success', `   [VHost] ${vhost} -> ${res.status} (${res.size}b)`);
            return {
                hostname: vhost, vhost, statusCode: res.status, size: res.size,
                contentType: res.contentType, redirect: res.redirect, ip,
            };
        }
        return null;
    };

    const results = await runBatched(words, worker, _config.concurrency, 'VHost');
    log('info', `   [VHost] Complete: ${results.length} vhosts found`);
    return results;
}

// MODE 5: API ENDPOINT MAPPER

async function bruteAPI(baseUrl) {
    const words = loadWordlist('api', WL_API);
    const prefixes = ['/api/', '/api/v1/', '/api/v2/', '/api/v3/', '/v1/', '/v2/', '/rest/', '/graphql/'];
    const wc = await detectWildcard(baseUrl + '/api');
    const items = [];
    outer: for (const pfx of prefixes) {
        for (const w of words) {
            if (items.length >= _config.maxProbesPerMode) break outer;
            items.push({ prefix: pfx, word: w });
        }
    }

    log('info', `   [API] Scanning ${items.length} endpoint combinations`);
    let found = 0;

    const worker = async ({ prefix, word }) => {
        const url = `${baseUrl}${prefix}${word}`;
        const res = await httpProbe(url, { headers: { Accept: 'application/json, */*' } });
        if (!res) return null;
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if ([200, 201, 401, 403, 405, 500].includes(res.status)) {
            const isJson = res.contentType.includes('json');
            found++;
            log('success', `   [API] ${prefix}${word} — ${res.status}${isJson ? ' (JSON)' : ''}`);
            return {
                path: `${prefix}${word}`, url, statusCode: res.status, size: res.size,
                contentType: res.contentType, redirect: res.redirect, isJson,
                requiresAuth: res.status === 401 || res.status === 403, word,
                waf: res.waf, patterns: res.patterns,
            };
        }
        return null;
    };

    let results = await runBatched(items, worker, _config.concurrency, 'API');

    // WAF catch-all redirect filtering
    if (results.length > 0) {
        const wafCheck = filterWafCatchAllRedirects(results, 'API');
        if (wafCheck.isWafCatchAll) {
            results = wafCheck.filteredResults;
            results._wafSummary = wafCheck.wafSummary;
            log('info', `   [API] After WAF filter: ${results.length} genuine results remain`);
        }
    }

    log('info', `   [API] Complete: ${results.length} endpoints found`);
    return results;
}

// MODE 6: BACKUP & ARCHIVE HUNTER

async function bruteBackups(baseUrl, domain) {
    const baseFiles = loadWordlist('backup', [
        'index','main','app','config','database','db','web','site','admin','login',
        'settings','default','backup','data','export','dump','archive','old_site',
        'www','public','private','htaccess','htpasswd','wp-config',
    ]);
    const exts = WL_BACKUP_EXTENSIONS;
    const wc = await detectWildcard(baseUrl);

    // Build probe list: file backups + domain-specific archives
    const items = [];
    for (const file of baseFiles) {
        for (const ext of exts) {
            if (items.length >= _config.maxProbesPerMode - 20) break;
            items.push({ type: 'file', path: `/${file}${ext}` });
        }
        if (items.length >= _config.maxProbesPerMode - 20) break;
    }

    // Domain-specific archive names
    const domainBase = domain.replace(/^www\./, '');
    const short = domainBase.split('.')[0];
    for (const name of [short, domainBase, 'backup', 'site', 'www', 'db', 'dump', 'data']) {
        for (const ext of ['.zip', '.tar.gz', '.tar', '.gz', '.sql', '.sql.gz', '.rar', '.7z']) {
            items.push({ type: 'archive', path: `/${name}${ext}` });
        }
    }

    log('info', `   [Backup] Scanning ${items.length} backup/archive paths`);
    let found = 0;

    const worker = async (item) => {
        const url = `${baseUrl}${item.path}`;
        const method = item.type === 'archive' ? 'HEAD' : 'GET';
        const res = await httpProbe(url, { method });
        if (!res) return null;
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if ([200, 403].includes(res.status)) {
            found++;
            const sz = res.status === 200 ? (parseInt(res.headers?.['content-length'] || '0') || res.size) : res.size;
            log('success', `   [Backup] ${item.path} — ${res.status} (${sz}b) ${item.type === 'archive' ? 'ARCHIVE' : ''}`);
            return {
                path: item.path, url, statusCode: res.status, size: sz,
                contentType: res.contentType, backupType: item.type,
                waf: res.waf, patterns: res.patterns,
            };
        }
        return null;
    };

    const results = await runBatched(items, worker, _config.concurrency, 'Backup');
    log('info', `   [Backup] Complete: ${results.length} backup/archive files found`);
    return results;
}

// MODE 7: NUMERIC ID ENUMERATOR

async function bruteNumericIDs(baseUrl) {
    const endpoints = [
        '/user/','/users/','/api/user/','/api/users/','/api/v1/users/',
        '/profile/','/account/','/order/','/invoice/','/document/',
        '/page/','/post/','/article/','/product/','/item/','/id/',
    ];
    const maxId = 50;
    const items = [];
    outer: for (const ep of endpoints) {
        for (let id = 1; id <= maxId; id++) {
            if (items.length >= _config.maxProbesPerMode) break outer;
            items.push({ endpoint: ep, id });
        }
    }

    log('info', `   [NumericID] Scanning ${items.length} endpoint/ID combinations`);
    let found = 0;

    const worker = async ({ endpoint, id }) => {
        const url = `${baseUrl}${endpoint}${id}`;
        const res = await httpProbe(url, { headers: { Accept: 'application/json, text/html, */*' } });
        if (!res) return null;
        if ([200, 301, 302].includes(res.status)) {
            found++;
            log('success', `   [NumericID] ${endpoint}${id} — ${res.status} (${res.size}b)`);
            return { path: `${endpoint}${id}`, url, statusCode: res.status, size: res.size, id, endpoint };
        }
        return null;
    };

    const results = await runBatched(items, worker, _config.concurrency, 'NumericID');
    log('info', `   [NumericID] Complete: ${results.length} enumerable endpoints`);
    return results;
}

// MODE 8: HIDDEN ROUTE FINDER

async function bruteHiddenRoutes(baseUrl) {
    const words = loadWordlist('hidden_route', WL_HIDDEN_ROUTES);
    const capped = words.slice(0, _config.maxProbesPerMode);
    const wc = await detectWildcard(baseUrl);

    log('info', `   [HiddenRoute] Scanning ${capped.length} paths`);
    let found = 0;

    const worker = async (word) => {
        const url = `${baseUrl}/${word}`;
        const res = await httpProbe(url);
        if (!res) return null;
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if ([200, 301, 302, 307, 401, 403, 405, 500].includes(res.status)) {
            let category = 'hidden_route';
            if (/admin|panel|console|manage|control/i.test(word)) category = 'admin_panel';
            if (/debug|profiler|trace|actuator/i.test(word)) category = 'debug_endpoint';
            if (/swagger|api-docs|openapi|graphiql|redoc/i.test(word)) category = 'api_docs';
            if (/\.git|\.env|\.svn|config\.|\.htaccess|\.well-known/i.test(word)) category = 'sensitive_file';
            if (/install|setup|upgrade|migrate/i.test(word)) category = 'setup_page';

            const severity = (res.status === 200 && ['sensitive_file', 'debug_endpoint', 'setup_page'].includes(category)) ? 'CRITICAL'
                : (res.status === 200 && category === 'admin_panel') ? 'HIGH'
                : (res.status === 403) ? 'MEDIUM' : 'INFO';

            found++;
            log('success', `   [HiddenRoute] /${word} — ${res.status} [${category}] ${severity}${res.waf ? ' [WAF]' : ''}`);
            return {
                path: `/${word}`, url, statusCode: res.status, size: res.size,
                contentType: res.contentType, redirect: res.redirect, category, severity, word,
                title: res.title, waf: res.waf,
            };
        }
        return null;
    };

    let results = await runBatched(capped, worker, _config.concurrency, 'HiddenRoute');

    // WAF catch-all redirect filtering
    if (results.length > 0) {
        const wafCheck = filterWafCatchAllRedirects(results, 'HiddenRoute');
        if (wafCheck.isWafCatchAll) {
            results = wafCheck.filteredResults;
            results._wafSummary = wafCheck.wafSummary;
            log('info', `   [HiddenRoute] After WAF filter: ${results.length} genuine results remain`);
        }
    }

    const critCount = results.filter(r => r.severity === 'CRITICAL').length;
    log('info', `   [HiddenRoute] Complete: ${results.length} found (${critCount} critical)`);
    return results;
}

// MODE 9: TECHNOLOGY FINGERPRINT SCANNER

async function bruteTechPaths(baseUrl, detectedTechs) {
    if (!detectedTechs || detectedTechs.length === 0) return [];

    const items = [];
    for (const tech of detectedTechs) {
        const paths = TECH_PATHS[tech];
        if (!paths) continue;
        for (const p of paths) {
            items.push({ tech, path: p.startsWith('/') ? p : `/${p}` });
        }
    }

    if (items.length === 0) return [];
    const wc = await detectWildcard(baseUrl);

    log('info', `   [TechScan] Scanning ${items.length} technology-specific paths for: ${detectedTechs.join(', ')}`);
    let found = 0;

    const worker = async ({ tech, path: p }) => {
        const url = `${baseUrl}${p}`;
        const res = await httpProbe(url);
        if (!res) return null;
        if (isWildcard(wc, res.status, res.size, res.bodyHash, res.redirect)) return null;

        if ([200, 201, 301, 302, 401, 403].includes(res.status)) {
            found++;
            log('success', `   [TechScan] ${p} — ${res.status} [${tech}]`);
            return {
                path: p, url, statusCode: res.status, size: res.size,
                contentType: res.contentType, redirect: res.redirect, technology: tech,
                title: res.title, waf: res.waf, patterns: res.patterns,
            };
        }
        return null;
    };

    let results = await runBatched(items, worker, _config.concurrency, 'TechScan');

    // WAF catch-all redirect filtering
    if (results.length > 0) {
        const wafCheck = filterWafCatchAllRedirects(results, 'TechScan');
        if (wafCheck.isWafCatchAll) {
            results = wafCheck.filteredResults;
            results._wafSummary = wafCheck.wafSummary;
            log('info', `   [TechScan] After WAF filter: ${results.length} genuine results remain`);
        }
    }

    log('info', `   [TechScan] Complete: ${results.length} technology-specific paths found`);
    return results;
}

// STATUS CODE GROUPER

function groupByStatusCode(findings) {
    const groups = {};
    const labels = {
        200: '200 OK — Accessible', 201: '201 Created',
        301: '301 Moved Permanently', 302: '302 Found (Redirect)',
        307: '307 Temporary Redirect', 308: '308 Permanent Redirect',
        401: '401 Unauthorized', 403: '403 Forbidden',
        405: '405 Method Not Allowed', 500: '500 Internal Server Error',
    };
    for (const f of findings) {
        const code = f.statusCode || 0;
        if (!groups[code]) groups[code] = { statusCode: code, label: labels[code] || `${code}`, findings: [] };
        groups[code].findings.push(f);
    }
    return groups;
}

// MAIN ENGINE FUNCTION

async function bruteForceSearch(query, queryType) {
    const results = [];
    if (queryType !== 'domain') return results;

    resetAbort();
    const domain = query.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    const startTime = Date.now();
    const enabledModes = _config.enabledModes || ['subdomain', 'directory', 'api', 'backup', 'hidden_route'];
    const allRawFindings = [];

    log('info', `\n${'='.repeat(50)}`);
    log('info', `BRUTE-FORCE ENGINE v3.0`);
    log('info', `${'='.repeat(50)}`);
    log('info', `   Target: ${domain}`);
    log('info', `   Modes: ${enabledModes.join(', ')}`);
    log('info', `   Concurrency: ${_config.concurrency} | Timeout: ${_config.timeout}ms`);
    log('info', `   Recursive Depth: ${_config.recursiveDepth} | Max Probes/Mode: ${_config.maxProbesPerMode}`);
    log('info', ``);

    // Detect protocol
    const baseUrl = await detectBaseUrl(domain);

    // Initial fingerprint probe to detect technologies
    log('info', `   Fingerprinting target...`);
    const fingerprint = await httpProbe(baseUrl);
    let detectedTechs = fingerprint?.techs || [];
    if (detectedTechs.length > 0) {
        log('info', `   Technologies detected: ${detectedTechs.join(', ')}`);
    }

    // Mode handlers
    const handlers = {
        subdomain: async () => {
            log('info', `\n--- MODE: Subdomain DNS Brute-Force ---`);
            const found = await bruteSubdomains(domain);
            if (found.length > 0) {
                results.push({
                    source: 'BruteForce', type: 'subdomain_bruteforce', confidence: 1.0,
                    data: {
                        domain, mode: 'Subdomain Brute-Force', totalFound: found.length,
                        subdomains: found, severity: found.length > 10 ? 'HIGH' : 'MEDIUM',
                        link: `https://${domain}`,
                    },
                });
            }
            return found;
        },
        directory: async () => {
            log('info', `\n--- MODE: Directory Recursive Scanner ---`);
            const found = await bruteDirectories(baseUrl);
            const wafSummary = found._wafSummary || null;
            allRawFindings.push(...found);
            if (found.length > 0 || wafSummary) {
                const critical = found.filter(f => f.statusCode === 200 && /admin|config|\.env|\.git|debug/i.test(f.path));
                const resultData = {
                    domain, mode: 'Directory Recursive Scanner', totalFound: found.length,
                    criticalPaths: critical.length, paths: found,
                    byStatusCode: groupByStatusCode(found),
                    maxDepthReached: Math.max(...found.map(f => f.depth || 0), 0),
                    severity: critical.length > 0 ? 'CRITICAL' : 'MEDIUM', link: baseUrl,
                };
                if (wafSummary) {
                    resultData.wafFiltered = wafSummary;
                    resultData.note = wafSummary.summary;
                }
                results.push({
                    source: 'BruteForce', type: 'directory_bruteforce', confidence: 0.95,
                    data: resultData,
                });
            }
            return found;
        },
        api: async () => {
            log('info', `\n--- MODE: API Endpoint Mapper ---`);
            const found = await bruteAPI(baseUrl);
            const wafSummary = found._wafSummary || null;
            allRawFindings.push(...found);
            if (found.length > 0 || wafSummary) {
                const open = found.filter(f => f.statusCode === 200);
                const resultData = {
                    domain, mode: 'API Endpoint Mapper', totalFound: found.length,
                    openEndpoints: open.length,
                    authRequired: found.filter(f => f.requiresAuth).length,
                    endpoints: found, byStatusCode: groupByStatusCode(found),
                    severity: open.length > 0 ? 'HIGH' : 'MEDIUM', link: `${baseUrl}/api`,
                };
                if (wafSummary) {
                    resultData.wafFiltered = wafSummary;
                    resultData.note = wafSummary.summary;
                }
                results.push({
                    source: 'BruteForce', type: 'api_bruteforce', confidence: 0.9,
                    data: resultData,
                });
            }
            return found;
        },
        backup: async () => {
            log('info', `\n--- MODE: Backup & Archive Hunter ---`);
            const found = await bruteBackups(baseUrl, domain);
            allRawFindings.push(...found);
            if (found.length > 0) {
                results.push({
                    source: 'BruteForce', type: 'backup_bruteforce', confidence: 0.95,
                    data: {
                        domain, mode: 'Backup & Archive Hunter', totalFound: found.length,
                        files: found, byStatusCode: groupByStatusCode(found),
                        severity: 'CRITICAL',
                        note: `${found.length} backup/archive file(s) accessible`,
                        link: baseUrl,
                    },
                });
            }
            return found;
        },
        hidden_route: async () => {
            log('info', `\n--- MODE: Hidden Route Finder ---`);
            const found = await bruteHiddenRoutes(baseUrl);
            const wafSummary = found._wafSummary || null;
            allRawFindings.push(...found);
            if (found.length > 0 || wafSummary) {
                const byCategory = {};
                found.forEach(f => {
                    if (!byCategory[f.category]) byCategory[f.category] = [];
                    byCategory[f.category].push(f);
                });
                const resultData = {
                    domain, mode: 'Hidden Route Finder', totalFound: found.length,
                    criticalFindings: found.filter(f => f.severity === 'CRITICAL').length,
                    byCategory, routes: found, byStatusCode: groupByStatusCode(found),
                    severity: found.some(f => f.severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH',
                    link: baseUrl,
                };
                if (wafSummary) {
                    resultData.wafFiltered = wafSummary;
                    resultData.note = wafSummary.summary;
                }
                results.push({
                    source: 'BruteForce', type: 'hidden_route_bruteforce', confidence: 0.9,
                    data: resultData,
                });
            }
            return found;
        },
        vhost: async () => {
            log('info', `\n--- MODE: VHost Discovery ---`);
            const found = await bruteVhosts(domain);
            if (found.length > 0) {
                results.push({
                    source: 'BruteForce', type: 'vhost_bruteforce', confidence: 0.85,
                    data: {
                        domain, mode: 'VHost Discovery', totalFound: found.length,
                        vhosts: found, severity: 'MEDIUM', link: baseUrl,
                    },
                });
            }
            return found;
        },
        file: async () => {
            log('info', `\n--- MODE: File Discovery ---`);
            const found = await bruteFiles(baseUrl);
            allRawFindings.push(...found);
            if (found.length > 0) {
                results.push({
                    source: 'BruteForce', type: 'file_bruteforce', confidence: 0.9,
                    data: {
                        domain, mode: 'File Discovery', totalFound: found.length,
                        files: found, byStatusCode: groupByStatusCode(found),
                        severity: found.some(f => /\.env|\.key|\.pem|\.sql|config/i.test(f.path)) ? 'CRITICAL' : 'MEDIUM',
                        link: baseUrl,
                    },
                });
            }
            return found;
        },
        numeric_id: async () => {
            log('info', `\n--- MODE: Numeric ID Enumerator ---`);
            const found = await bruteNumericIDs(baseUrl);
            allRawFindings.push(...found);
            if (found.length > 0) {
                results.push({
                    source: 'BruteForce', type: 'numeric_id_bruteforce', confidence: 0.8,
                    data: {
                        domain, mode: 'Numeric ID Enumerator', totalFound: found.length,
                        entries: found, byStatusCode: groupByStatusCode(found),
                        severity: 'HIGH', note: `${found.length} enumerable ID endpoint(s) — IDOR risk`,
                        link: baseUrl,
                    },
                });
            }
            return found;
        },
    };

    // Run modes sequentially
    for (const mode of enabledModes) {
        if (_abort) { log('warning', `Aborted — skipping remaining modes`); break; }
        const handler = handlers[mode];
        if (handler) {
            try { await handler(); } catch (e) { log('error', `   [${mode}] Error: ${e.message}`); }
        }
    }

    // Technology-specific scan (always runs if technologies detected)
    if (detectedTechs.length > 0 && !_abort) {
        log('info', `\n--- MODE: Technology Fingerprint Scanner ---`);
        const techFindings = await bruteTechPaths(baseUrl, detectedTechs);
        const techWafSummary = techFindings._wafSummary || null;
        allRawFindings.push(...techFindings);
        if (techFindings.length > 0 || techWafSummary) {
            const resultData = {
                domain, mode: 'Technology Fingerprint Scanner', totalFound: techFindings.length,
                technologies: detectedTechs, paths: techFindings,
                byStatusCode: groupByStatusCode(techFindings),
                severity: techFindings.some(f => f.patterns?.length > 0) ? 'CRITICAL' : 'HIGH',
                link: baseUrl,
            };
            if (techWafSummary) {
                resultData.wafFiltered = techWafSummary;
                resultData.note = techWafSummary.summary;
            }
            results.push({
                source: 'BruteForce', type: 'tech_specific_bruteforce', confidence: 0.9,
                data: resultData,
            });
        }
    }

    // Build summary
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    if (results.length > 0) {
        const totalFindings = results.reduce((sum, r) => sum + (r.data.totalFound || 0), 0);
        const criticalModes = results.filter(r => r.data.severity === 'CRITICAL').length;
        const modes = results.map(r => r.data.mode);

        log('info', `\n${'='.repeat(50)}`);
        log('info', `BRUTE-FORCE COMPLETE in ${elapsed}s`);
        log('info', `   Findings: ${totalFindings} across ${modes.length} modes`);
        log('info', `   Critical: ${criticalModes} mode(s)`);
        if (criticalModes > 0) log('warning', `   ${criticalModes} CRITICAL finding(s) require attention`);
        log('info', `${'='.repeat(50)}`);

        results.unshift({
            source: 'BruteForce', type: 'bruteforce_summary', confidence: 0.95,
            data: {
                domain, totalFindings, modesRun: modes.length,
                modesWithFindings: modes, criticalModes,
                globalByStatusCode: allRawFindings.length > 0 ? groupByStatusCode(allRawFindings) : {},
                detectedTechnologies: detectedTechs,
                severity: criticalModes > 0 ? 'CRITICAL' : totalFindings > 10 ? 'HIGH' : 'MEDIUM',
                note: `${totalFindings} finding(s) across ${modes.length} mode(s) in ${elapsed}s`,
                link: `https://${domain}`,
            },
        });
    } else {
        log('info', `\n   No findings after ${elapsed}s — target may be well-hardened or rate-limiting`);
    }

    return results;
}

module.exports = { bruteForceSearch, setConfig, getConfig, setProgressCallback, abortScan, resetAbort };
