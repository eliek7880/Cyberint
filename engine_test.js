process.chdir('/Users/eliekahouche/Desktop/scraper');

const engines = [
  // domain engines
  ['WHOIS',            'domain', () => require('./lib/engines/whois').whoisLookup('example.com','domain')],
  ['DNS',              'domain', () => require('./lib/engines/dns').dnsLookup('example.com','domain')],
  ['TechDetect',       'domain', () => require('./lib/engines/techDetect').techDetect('example.com','domain')],
  ['SSLAnalyzer',      'domain', () => require('./lib/engines/sslAnalyzer').sslAnalyzerSearch('example.com','domain')],
  ['SubdomainEnum',    'domain', () => require('./lib/engines/subdomainEnum').subdomainEnumSearch('example.com','domain')],
  ['CertTransparency', 'domain', () => require('./lib/engines/certTransparency').certTransparencySearch('example.com','domain')],
  ['DomainSimilarity', 'domain', () => require('./lib/engines/domainSimilarity').domainSimilaritySearch('example.com','domain')],
  ['DNSSecurity',      'domain', () => require('./lib/engines/dnsSecurity').dnsSecuritySearch('example.com','domain')],
  ['WHOISHistory',     'domain', () => require('./lib/engines/whoisHistory').whoisHistorySearch('example.com','domain')],
  ['ShodanFree',       'domain', () => require('./lib/engines/shodanFree').shodanFreeSearch('example.com','domain')],
  ['Shodan',           'domain', () => require('./lib/engines/shodan').shodanSearch('example.com','domain')],
  ['Censys',           'domain', () => require('./lib/engines/censys').censysSearch('example.com','domain')],
  ['URLScan',          'domain', () => require('./lib/engines/urlScan').urlScanSearch('example.com','domain')],
  ['SecurityTrails',   'domain', () => require('./lib/engines/securityTrails').securityTrailsSearch('example.com','domain')],
  ['FullHunt',         'domain', () => require('./lib/engines/fullHunt').fullHuntSearch('example.com','domain')],
  ['Netlas',           'domain', () => require('./lib/engines/netlas').netlasSearch('example.com','domain')],
  ['GreyNoise',        'domain', () => require('./lib/engines/greynoise').greynoiseSearch('example.com','domain')],
  ['ThreatFeed',       'domain', () => require('./lib/engines/threatFeed').threatFeedSearch('example.com','domain')],
  ['VTDeep',           'domain', () => require('./lib/engines/vtDeep').vtDeepSearch('example.com','domain')],
  ['AbuseCH',          'domain', () => require('./lib/engines/abusech').abusechSearch('example.com','domain')],
  ['AbuseIPDB',        'domain', () => require('./lib/engines/abuseipdb').abuseipdbSearch('example.com','domain')],
  ['BGPView',          'domain', () => require('./lib/engines/bgpView').bgpViewSearch('example.com','domain')],
  ['ASNMapper',        'domain', () => require('./lib/engines/asnMapper').asnMapperSearch('example.com','domain')],
  ['WAFDetect',        'domain', () => require('./lib/engines/wafDetect').wafDetect('example.com','domain')],
  ['NmapScan',         'domain', () => require('./lib/engines/nmapScan').nmapScan('example.com','domain')],
  ['CVEMap',           'domain', () => require('./lib/engines/cveMap').cveMapSearch('example.com','domain')],
  ['DuckDuckGo',       'domain', () => require('./lib/engines/duckduckgo').duckduckgoSearch('example.com','domain')],
  ['DeepDork',         'domain', () => require('./lib/engines/deepDork').deepDorkSearch('example.com','domain')],
  ['Google',           'domain', () => require('./lib/engines/google').googleSearch('example.com','domain')],
  ['WebScraper',       'domain', () => require('./lib/engines/webScraper').webScraperSearch('example.com','domain')],
  ['Wayback',          'domain', () => require('./lib/engines/wayback').waybackSearch('example.com','domain')],
  ['Spyse',            'domain', () => require('./lib/engines/spyse').spyseSearch('example.com','domain')],
  ['Telegram',         'domain', () => require('./lib/engines/telegram').telegramSearch('example.com','domain')],
  ['DarkWeb',          'domain', () => require('./lib/engines/darkWeb').darkWebSearch('example.com','domain')],
  ['PasteMonitor',     'domain', () => require('./lib/engines/pasteMonitor').pasteMonitorSearch('example.com','domain')],
  ['GithubDeep',       'domain', () => require('./lib/engines/githubDeep').githubDeepSearch('example.com','domain')],
  ['Nikto',            'domain', () => require('./lib/engines/nikto').runNikto('example.com','domain')],
  ['SQLMap',           'domain', () => require('./lib/engines/sqlmap').runSqlmap('example.com','domain')],
  ['ZAPScan',          'domain', () => require('./lib/engines/zapScan').runZapScan('example.com','domain')],
  // email engines
  ['EmailHunter',      'email',  () => require('./lib/engines/emailHunter').emailHunterSearch('test@example.com','email')],
  ['EmailProbe',       'email',  () => require('./lib/engines/emailProbe').emailProbeSearch('test@example.com','email')],
  ['HIBP',             'email',  () => require('./lib/engines/hibp').hibpSearch('test@example.com','email')],
  ['BreachDetector',   'email',  () => require('./lib/engines/breachDetector').breachDetectorSearch('test@example.com','email')],
  ['Dehashed',         'email',  () => require('./lib/engines/dehashed').dehashedSearch('test@example.com','email')],
  ['LeakCheck',        'email',  () => require('./lib/engines/leakCheck').leakCheckSearch('test@example.com','email')],
  ['WhatsMyName',      'email',  () => require('./lib/engines/whatsMyName').whatsMyNameSearch('test@example.com','email')],
  ['Blackbird',        'email',  () => require('./lib/engines/blackbird').blackbirdSearch('test@example.com','email')],
  ['ReverseImage',     'email',  () => require('./lib/engines/reverseImage').reverseImageSearch('test@example.com','email')],
  // name engines
  ['SocialMedia',      'name',   () => require('./lib/engines/socialMedia').socialMediaSearch('John Doe','name')],
  ['LinkedIn',         'name',   () => require('./lib/engines/linkedin').linkedinSearch('John Doe','name')],
  ['PhoneLookup',      'phone',  () => require('./lib/engines/phoneLookup').phoneLookupSearch('+12025551234','phone')],
  ['IPGeo',            'ip',     () => require('./lib/engines/ipGeo').ipGeoSearch('8.8.8.8','ip')],
  ['Hunter',           'domain', () => require('./lib/engines/hunter').hunterSearch('example.com','domain')],
];

async function run() {
  console.log(`Testing ${engines.length} engines...\n`);
  // Run in batches of 6 to avoid overwhelming the network
  const BATCH = 6;
  for (let i = 0; i < engines.length; i += BATCH) {
    const batch = engines.slice(i, i + BATCH);
    await Promise.all(batch.map(async ([name, type, fn]) => {
      const t0 = Date.now();
      try {
        const res = await fn();
        const ms = Date.now() - t0;
        const count = Array.isArray(res) ? res.length : 0;
        const flag = (ms < 80 && count === 0) ? '  ⚠️ INSTANT/EMPTY' : '';
        const types = res && res[0] ? res.map(r=>r.type).slice(0,3).join(',') : '';
        console.log(`[${ms}ms] ${name} (${type}): ${count} results${flag}${types?' ['+types+']':''}`);
      } catch(e) {
        console.log(`[${Date.now()-t0}ms] ${name} (${type}): ❌ THREW - ${e.message}`);
      }
    }));
  }
  console.log('\nDone.');
}

run().catch(console.error);
