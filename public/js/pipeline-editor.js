/**
 * Pipeline Editor — n8n-like visual pipeline builder
 * Drag-and-drop node canvas with SVG bezier connections
 */

// NODE DEFINITIONS
const NODE_DEFS = {
  START:            { label: 'Start / Input',      icon: '▶',  color: '#10b981', cat: 'Control',       desc: 'Query entry point. Outputs the raw target.' },
  REPORT:           { label: 'Report / Output',    icon: '📊', color: '#6366f1', cat: 'Control',       desc: 'Aggregates results and generates final report.' },
  CORRELATE:        { label: 'Correlate',          icon: '🔀', color: '#8b5cf6', cat: 'Control',       desc: 'Cross-references data from multiple inputs.' },
  FILTER:           { label: 'Filter / Dedupe',    icon: '🔽', color: '#7c3aed', cat: 'Control',       desc: 'Removes duplicates and filters by confidence.' },

  WHOIS:            { label: 'WHOIS',              icon: '📋', color: '#3b82f6', cat: 'Recon',         desc: 'Domain registration info, registrar, dates.' },
  DNS:              { label: 'DNS Lookup',         icon: '🌐', color: '#3b82f6', cat: 'Recon',         desc: 'A, AAAA, MX, NS, TXT, SOA, CNAME records.' },
  CERT_TRANSPARENCY:{ label: 'Cert Transparency',  icon: '🔏', color: '#3b82f6', cat: 'Recon',         desc: 'crt.sh — discover subdomains from TLS certs.' },
  WHOIS_HISTORY:    { label: 'WHOIS History',      icon: '📅', color: '#3b82f6', cat: 'Recon',         desc: 'Historical registrant and ownership changes.' },
  DNS_SECURITY:     { label: 'DNS Security',       icon: '🛡', color: '#3b82f6', cat: 'Recon',         desc: 'DNSSEC, SPF, DMARC, DKIM validation checks.' },
  BGP_VIEW:         { label: 'BGP View',           icon: '🗺', color: '#3b82f6', cat: 'Recon',         desc: 'BGP prefix, ASN neighbors and routing info.' },
  ASN_MAPPER:       { label: 'ASN Mapper',         icon: '🌍', color: '#3b82f6', cat: 'Recon',         desc: 'Maps ASN to CIDR blocks and org info.' },

  SUBDOMAIN_ENUM:   { label: 'Subdomain Enum',     icon: '🔍', color: '#0ea5e9', cat: 'Enumeration',   desc: 'CT logs + DNS brute-force subdomain discovery.' },
  SUBFINDER:        { label: 'Subfinder',          icon: '🔎', color: '#0ea5e9', cat: 'Enumeration',   desc: 'Passive subdomain discovery (ProjectDiscovery).' },
  DOMAIN_SIMILARITY:{ label: 'Domain Similarity',  icon: '🔮', color: '#0ea5e9', cat: 'Enumeration',   desc: 'Lookalike/typosquat domain generation.' },
  WAYBACK:          { label: 'Wayback Machine',    icon: '⏮', color: '#0ea5e9', cat: 'Enumeration',   desc: 'Historical snapshots and archived URLs.' },
  URL_SCAN:         { label: 'URLScan.io',         icon: '🔬', color: '#0ea5e9', cat: 'Enumeration',   desc: 'Website scan history and screenshot data.' },

  HTTPX_PROBE:      { label: 'HTTPX Probe',        icon: '🌊', color: '#06b6d4', cat: 'Web',           desc: 'Probes live hosts — status, tech stack, headers.' },
  KATANA_CRAWL:     { label: 'Katana Crawler',     icon: '🕷', color: '#06b6d4', cat: 'Web',           desc: 'JS-aware deep web crawl for endpoints/forms.' },
  TECH_DETECT:      { label: 'Tech Detection',     icon: '⚙️', color: '#06b6d4', cat: 'Web',           desc: 'Detect CMS, frameworks, libraries, CDN.' },
  WAF_DETECT:       { label: 'WAF Detection',      icon: '🧱', color: '#06b6d4', cat: 'Web',           desc: 'Fingerprint WAF — Cloudflare, Akamai, AWS etc.' },
  SSL_ANALYZER:     { label: 'SSL Analyzer',       icon: '🔒', color: '#06b6d4', cat: 'Web',           desc: 'TLS grade, cert chain, cipher analysis.' },
  WEB_SCRAPER:      { label: 'Web Scraper',        icon: '📄', color: '#06b6d4', cat: 'Web',           desc: 'Extract metadata and text from web pages.' },

  NMAP_SCAN:        { label: 'Nmap Scan',          icon: '🔌', color: '#f59e0b', cat: 'Infrastructure', desc: 'TCP port scan with service/version detection.' },
  SHODAN:           { label: 'Shodan',             icon: '👁', color: '#f59e0b', cat: 'Infrastructure', desc: 'Shodan host scan (requires API key).' },
  SHODAN_FREE:      { label: 'Shodan Free',        icon: '👁', color: '#f59e0b', cat: 'Infrastructure', desc: 'Shodan InternetDB — free port/vuln lookup.' },
  CENSYS:           { label: 'Censys',             icon: '📡', color: '#f59e0b', cat: 'Infrastructure', desc: 'Certificate and host data (requires API key).' },
  FULLHUNT:         { label: 'FullHunt',           icon: '🏹', color: '#f59e0b', cat: 'Infrastructure', desc: 'Attack surface discovery (requires API key).' },
  NETLAS:           { label: 'Netlas',             icon: '🔭', color: '#f59e0b', cat: 'Infrastructure', desc: 'Internet scanner data (requires API key).' },
  SECURITY_TRAILS:  { label: 'SecurityTrails',     icon: '🛤', color: '#f59e0b', cat: 'Infrastructure', desc: 'Historical DNS/IP intel (requires API key).' },
  IP_GEO:           { label: 'IP Geolocation',     icon: '📍', color: '#f59e0b', cat: 'Infrastructure', desc: 'Geolocate IPs — country, city, ASN, ISP.' },

  BREACH_DETECTOR:  { label: 'Breach Detector',   icon: '💥', color: '#ef4444', cat: 'Breach',        desc: 'Multi-source breach check — HIBP, COMB, etc.' },
  DEHASHED:         { label: 'DeHashed',           icon: '🗝', color: '#ef4444', cat: 'Breach',        desc: 'Credential database search (requires API key).' },
  LEAK_CHECK:       { label: 'LeakCheck',          icon: '💧', color: '#ef4444', cat: 'Breach',        desc: 'Email breach records (requires API key).' },
  PASTE_MONITOR:    { label: 'Paste Monitor',      icon: '📌', color: '#ef4444', cat: 'Breach',        desc: 'Pastebin, Ghostbin, and paste site scanning.' },
  DARK_WEB:         { label: 'Dark Web',           icon: '🌑', color: '#ef4444', cat: 'Breach',        desc: 'Dark web mentions, ransomware groups, forums.' },
  TELEGRAM:         { label: 'Telegram Intel',     icon: '✈️', color: '#ef4444', cat: 'Breach',        desc: 'Telegram channel mentions via DDG.' },

  SOCIAL_MEDIA:     { label: 'Social Media',       icon: '👥', color: '#a855f7', cat: 'OSINT',         desc: 'Cross-platform social profile discovery.' },
  WHATS_MY_NAME:    { label: 'WhatsMyName',        icon: '🪪', color: '#a855f7', cat: 'OSINT',         desc: '300+ platform username enumeration.' },
  BLACKBIRD:        { label: 'Blackbird',          icon: '🐦', color: '#a855f7', cat: 'OSINT',         desc: 'Deep social media username search.' },
  EMAIL_HUNTER:     { label: 'Email Hunter',       icon: '📧', color: '#a855f7', cat: 'OSINT',         desc: 'Corporate email discovery and pattern inference.' },
  EMAIL_PROBE:      { label: 'Email Probe',        icon: '📨', color: '#a855f7', cat: 'OSINT',         desc: 'Gravatar, verification, account linking.' },
  PHONE_LOOKUP:     { label: 'Phone Lookup',       icon: '📞', color: '#a855f7', cat: 'OSINT',         desc: 'Phone number carrier, location, spam score.' },
  REVERSE_IMAGE:    { label: 'Reverse Image',      icon: '🖼', color: '#a855f7', cat: 'OSINT',         desc: 'Reverse image search (Gravatar-based).' },
  HUNTER:           { label: 'Hunter.io',          icon: '🎯', color: '#a855f7', cat: 'OSINT',         desc: 'Email address discovery (requires API key).' },
  GITHUB_DEEP:      { label: 'GitHub Deep',        icon: '🐙', color: '#a855f7', cat: 'OSINT',         desc: 'GitHub secrets, code exposure, commit leaks.' },

  VIRUS_TOTAL:      { label: 'VirusTotal',         icon: '🦠', color: '#ec4899', cat: 'Threat Intel',  desc: 'Multi-engine malware/URL scan (requires API key).' },
  ABUSE_IPDB:       { label: 'AbuseIPDB',          icon: '🚨', color: '#ec4899', cat: 'Threat Intel',  desc: 'IP abuse score and report history.' },
  THREAT_FEED:      { label: 'Threat Feed',        icon: '📡', color: '#ec4899', cat: 'Threat Intel',  desc: 'Abuse.ch, URLhaus, ThreatFox IOC feeds.' },
  CVE_MAP:          { label: 'CVE Map',            icon: '🗃', color: '#ec4899', cat: 'Threat Intel',  desc: 'CVE database mapping for detected tech.' },

  NUCLEI_SCAN:      { label: 'Nuclei Scan',        icon: '☢️', color: '#f97316', cat: 'Vulnerability', desc: 'Template-based vulnerability scanning (ProjectDiscovery).' },
  NIKTO:            { label: 'Nikto',              icon: '🔴', color: '#f97316', cat: 'Vulnerability', desc: 'Web server misconfiguration scanner.' },
  SQLMAP:           { label: 'SQLMap',             icon: '💉', color: '#f97316', cat: 'Vulnerability', desc: 'SQL injection detection (detection-only, no exploit).' },
  ZAP_SCAN:         { label: 'OWASP ZAP',          icon: '⚡', color: '#f97316', cat: 'Vulnerability', desc: 'OWASP ZAP passive + active web scanner.' },

  GOOGLE:           { label: 'Google Dork',        icon: '🔍', color: '#64748b', cat: 'Search',        desc: 'Google dorking for exposed files/paths.' },
  DUCKDUCKGO:       { label: 'DuckDuckGo',         icon: '🦆', color: '#64748b', cat: 'Search',        desc: 'DDG search for public mentions.' },
  DEEP_DORK:        { label: 'Deep Dorking',       icon: '🕵', color: '#64748b', cat: 'Search',        desc: 'Extended Google dorking with 50+ queries.' },
};

// PRE-BUILT PIPELINE TEMPLATES
// Best-practice correlation order per target type
const TEMPLATES = {

  domain_full_recon: {
    name: '🌐 Full Domain Recon (Maximum — 41 tools)',
    desc: 'Every available tool: passive intel → subdomain discovery → live probing → active vuln scanning → correlation',
    queryType: 'domain',
    nodes: [
      { id: 's0',  key: 'START',            x: 40,   y: 820 },

      { id: 'a1',  key: 'WHOIS',            x: 310,  y: 40   },
      { id: 'a2',  key: 'DNS',              x: 310,  y: 200  },
      { id: 'a3',  key: 'CERT_TRANSPARENCY',x: 310,  y: 360  },
      { id: 'a4',  key: 'WHOIS_HISTORY',    x: 310,  y: 520  },
      { id: 'a5',  key: 'DOMAIN_SIMILARITY',x: 310,  y: 680  },
      { id: 'a6',  key: 'DNS_SECURITY',     x: 310,  y: 840  },
      { id: 'a7',  key: 'SSL_ANALYZER',     x: 310,  y: 1000 },
      { id: 'a8',  key: 'BGP_VIEW',         x: 310,  y: 1160 },
      { id: 'a9',  key: 'ASN_MAPPER',       x: 310,  y: 1320 },
      { id: 'a10', key: 'IP_GEO',           x: 310,  y: 1480 },

      { id: 'b1',  key: 'SUBDOMAIN_ENUM',   x: 580,  y: 40   },
      { id: 'b2',  key: 'SUBFINDER',        x: 580,  y: 200  },
      { id: 'b3',  key: 'SECURITY_TRAILS',  x: 580,  y: 360  },
      { id: 'b4',  key: 'FULLHUNT',         x: 580,  y: 520  },
      { id: 'b5',  key: 'NETLAS',           x: 580,  y: 680  },
      { id: 'b6',  key: 'SHODAN_FREE',      x: 580,  y: 840  },
      { id: 'b7',  key: 'TECH_DETECT',      x: 580,  y: 1000 },
      { id: 'b8',  key: 'WEB_SCRAPER',      x: 580,  y: 1160 },
      { id: 'b9',  key: 'WAYBACK',          x: 580,  y: 1320 },
      { id: 'b10', key: 'URL_SCAN',         x: 580,  y: 1480 },

      { id: 'c1',  key: 'THREAT_FEED',      x: 850,  y: 40   },
      { id: 'c2',  key: 'VIRUS_TOTAL',      x: 850,  y: 200  },
      { id: 'c3',  key: 'ABUSE_IPDB',       x: 850,  y: 360  },
      { id: 'c4',  key: 'DEEP_DORK',        x: 850,  y: 520  },
      { id: 'c5',  key: 'GITHUB_DEEP',      x: 850,  y: 680  },
      { id: 'c6',  key: 'PASTE_MONITOR',    x: 850,  y: 840  },
      { id: 'c7',  key: 'DARK_WEB',         x: 850,  y: 1000 },
      { id: 'c8',  key: 'TELEGRAM',         x: 850,  y: 1160 },

      { id: 'd1',  key: 'HTTPX_PROBE',      x: 1120, y: 280  },
      { id: 'd2',  key: 'WAF_DETECT',       x: 1120, y: 440  },
      { id: 'd3',  key: 'NMAP_SCAN',        x: 1120, y: 600  },
      { id: 'd4',  key: 'SHODAN',           x: 1120, y: 760  },
      { id: 'd5',  key: 'CENSYS',           x: 1120, y: 920  },

      { id: 'e1',  key: 'KATANA_CRAWL',     x: 1390, y: 120  },
      { id: 'e2',  key: 'NUCLEI_SCAN',      x: 1390, y: 280  },
      { id: 'e3',  key: 'CVE_MAP',          x: 1390, y: 440  },

      { id: 'f1',  key: 'NIKTO',            x: 1660, y: 120  },
      { id: 'f2',  key: 'SQLMAP',           x: 1660, y: 280  },
      { id: 'f3',  key: 'ZAP_SCAN',         x: 1660, y: 440  },

      { id: 'g1',  key: 'CORRELATE',        x: 1930, y: 380  },
      { id: 'g2',  key: 'REPORT',           x: 2200, y: 380  },
    ],
    connections: [
      // START → Phase 1A
      ['s0','a1'],['s0','a2'],['s0','a3'],['s0','a4'],['s0','a5'],
      ['s0','a6'],['s0','a7'],['s0','a8'],['s0','a9'],['s0','a10'],
      // START → Phase 1B
      ['s0','b1'],['s0','b2'],['s0','b3'],['s0','b4'],['s0','b5'],
      ['s0','b6'],['s0','b7'],['s0','b8'],['s0','b9'],['s0','b10'],
      // START → Phase 1C
      ['s0','c1'],['s0','c2'],['s0','c3'],['s0','c4'],['s0','c5'],
      ['s0','c6'],['s0','c7'],['s0','c8'],
      // CertTransparency + SubdomainEnum + Subfinder → HTTPX
      ['a3','d1'],['b1','d1'],['b2','d1'],
      // HTTPX → Phase 2 (active probing on live hosts)
      ['d1','d2'],['d1','d3'],['d1','d4'],['d1','d5'],
      // ShodanFree enriches Shodan
      ['b6','d4'],
      // HTTPX → Phase 3
      ['d1','e1'],['d1','e2'],
      // TechDetect feeds Nuclei (tech-specific templates)
      ['b7','e2'],
      // Katana → Vuln testing
      ['e1','f1'],['e1','f2'],['e1','f3'],
      // Nuclei → CVEMap
      ['e2','e3'],
      // Phase 1A terminals → Correlate
      ['a1','g1'],['a2','g1'],['a4','g1'],['a5','g1'],['a6','g1'],
      ['a7','g1'],['a8','g1'],['a9','g1'],['a10','g1'],
      // Phase 1B terminals → Correlate
      ['b3','g1'],['b4','g1'],['b5','g1'],['b8','g1'],['b9','g1'],['b10','g1'],
      // Phase 1C terminals → Correlate
      ['c1','g1'],['c2','g1'],['c3','g1'],['c4','g1'],['c5','g1'],
      ['c6','g1'],['c7','g1'],['c8','g1'],
      // Phase 2 terminals → Correlate
      ['d2','g1'],['d3','g1'],['d4','g1'],['d5','g1'],
      // Phase 3/4 terminals → Correlate
      ['e3','g1'],['f1','g1'],['f2','g1'],['f3','g1'],
      // Correlate → Report
      ['g1','g2'],
    ],
  },

  email_investigation: {
    name: '📧 Email Investigation',
    desc: 'Breach lookup → identity mapping → social → dark web correlation',
    queryType: 'email',
    nodes: [
      { id: 'n0', key: 'START',          x: 50,   y: 310 },
      { id: 'n1', key: 'BREACH_DETECTOR',x: 300,  y: 80  },
      { id: 'n2', key: 'DEHASHED',       x: 300,  y: 240 },
      { id: 'n3', key: 'LEAK_CHECK',     x: 300,  y: 400 },
      { id: 'n4', key: 'HUNTER',         x: 580,  y: 80  },
      { id: 'n5', key: 'EMAIL_PROBE',    x: 580,  y: 240 },
      { id: 'n6', key: 'PASTE_MONITOR',  x: 580,  y: 400 },
      { id: 'n7', key: 'WHATS_MY_NAME',  x: 860,  y: 80  },
      { id: 'n8', key: 'SOCIAL_MEDIA',   x: 860,  y: 240 },
      { id: 'n9', key: 'BLACKBIRD',      x: 860,  y: 400 },
      { id: 'n10',key: 'DARK_WEB',       x: 1140, y: 160 },
      { id: 'n11',key: 'TELEGRAM',       x: 1140, y: 320 },
      { id: 'n12',key: 'GITHUB_DEEP',    x: 1140, y: 480 },
      { id: 'n13',key: 'CORRELATE',      x: 1420, y: 240 },
      { id: 'n14',key: 'REPORT',         x: 1680, y: 310 },
    ],
    connections: [
      ['n0','n1'],['n0','n2'],['n0','n3'],
      ['n1','n4'],['n2','n4'],['n1','n5'],['n2','n5'],['n3','n6'],
      ['n4','n7'],['n5','n7'],['n5','n8'],['n5','n9'],
      ['n6','n10'],['n8','n10'],['n6','n11'],['n4','n12'],
      ['n7','n13'],['n8','n13'],['n9','n13'],['n10','n13'],['n11','n13'],['n12','n13'],
      ['n13','n14'],
    ],
  },

  ip_threat_analysis: {
    name: '🚨 IP Threat Analysis',
    desc: 'Geo → Shodan → abuse scores → threat feed → BGP routing correlation',
    queryType: 'ip',
    nodes: [
      { id: 'n0', key: 'START',      x: 50,   y: 230 },
      { id: 'n1', key: 'IP_GEO',     x: 300,  y: 80  },
      { id: 'n2', key: 'ABUSE_IPDB', x: 300,  y: 240 },
      { id: 'n3', key: 'SHODAN',     x: 580,  y: 80  },
      { id: 'n4', key: 'SHODAN_FREE',x: 580,  y: 240 },
      { id: 'n5', key: 'CENSYS',     x: 580,  y: 400 },
      { id: 'n6', key: 'VIRUS_TOTAL',x: 860,  y: 80  },
      { id: 'n7', key: 'THREAT_FEED',x: 860,  y: 240 },
      { id: 'n8', key: 'URL_SCAN',   x: 860,  y: 400 },
      { id: 'n9', key: 'BGP_VIEW',   x: 1140, y: 80  },
      { id: 'n10',key: 'ASN_MAPPER', x: 1140, y: 240 },
      { id: 'n11',key: 'CVE_MAP',    x: 1140, y: 400 },
      { id: 'n12',key: 'CORRELATE',  x: 1420, y: 230 },
      { id: 'n13',key: 'REPORT',     x: 1680, y: 230 },
    ],
    connections: [
      ['n0','n1'],['n0','n2'],
      ['n1','n3'],['n2','n3'],['n1','n4'],['n2','n4'],['n2','n5'],
      ['n3','n6'],['n4','n7'],['n5','n7'],['n4','n8'],
      ['n3','n9'],['n3','n10'],['n3','n11'],['n4','n11'],
      ['n6','n12'],['n7','n12'],['n8','n12'],['n9','n12'],['n10','n12'],['n11','n12'],
      ['n12','n13'],
    ],
  },

  person_osint: {
    name: '🕵️ Person OSINT',
    desc: 'Name/alias → social profiles → username hunt → email discovery',
    queryType: 'name',
    nodes: [
      { id: 'n0', key: 'START',        x: 50,   y: 230 },
      { id: 'n1', key: 'GOOGLE',       x: 300,  y: 80  },
      { id: 'n2', key: 'DUCKDUCKGO',   x: 300,  y: 240 },
      { id: 'n3', key: 'DEEP_DORK',    x: 300,  y: 400 },
      { id: 'n4', key: 'SOCIAL_MEDIA', x: 580,  y: 80  },
      { id: 'n5', key: 'WHATS_MY_NAME',x: 580,  y: 240 },
      { id: 'n6', key: 'BLACKBIRD',    x: 580,  y: 400 },
      { id: 'n7', key: 'EMAIL_HUNTER', x: 860,  y: 80  },
      { id: 'n8', key: 'EMAIL_PROBE',  x: 860,  y: 240 },
      { id: 'n9', key: 'REVERSE_IMAGE',x: 860,  y: 400 },
      { id: 'n10',key: 'GITHUB_DEEP',  x: 1140, y: 160 },
      { id: 'n11',key: 'PASTE_MONITOR',x: 1140, y: 320 },
      { id: 'n12',key: 'CORRELATE',    x: 1420, y: 230 },
      { id: 'n13',key: 'REPORT',       x: 1680, y: 230 },
    ],
    connections: [
      ['n0','n1'],['n0','n2'],['n0','n3'],
      ['n1','n4'],['n2','n4'],['n1','n5'],['n2','n5'],['n3','n6'],['n2','n6'],
      ['n4','n7'],['n5','n7'],['n6','n7'],['n5','n8'],['n4','n9'],
      ['n7','n10'],['n8','n10'],['n5','n11'],
      ['n4','n12'],['n5','n12'],['n6','n12'],['n7','n12'],['n8','n12'],['n9','n12'],['n10','n12'],['n11','n12'],
      ['n12','n13'],
    ],
  },

  vulnerability_assessment: {
    name: '🔴 Vulnerability Assessment',
    desc: 'Subdomain discovery → live probing → WAF → vuln scanning → injection tests',
    queryType: 'domain',
    nodes: [
      { id: 'n0', key: 'START',          x: 50,   y: 310 },
      { id: 'n1', key: 'SUBDOMAIN_ENUM', x: 300,  y: 80  },
      { id: 'n2', key: 'SUBFINDER',      x: 300,  y: 240 },
      { id: 'n3', key: 'CERT_TRANSPARENCY',x:300, y: 400 },
      { id: 'n4', key: 'HTTPX_PROBE',    x: 580,  y: 240 },
      { id: 'n5', key: 'WAF_DETECT',     x: 860,  y: 80  },
      { id: 'n6', key: 'SSL_ANALYZER',   x: 860,  y: 240 },
      { id: 'n7', key: 'TECH_DETECT',    x: 860,  y: 400 },
      { id: 'n8', key: 'NMAP_SCAN',      x: 860,  y: 560 },
      { id: 'n9', key: 'KATANA_CRAWL',   x: 1140, y: 160 },
      { id: 'n10',key: 'NUCLEI_SCAN',    x: 1140, y: 320 },
      { id: 'n11',key: 'NIKTO',          x: 1420, y: 80  },
      { id: 'n12',key: 'SQLMAP',         x: 1420, y: 240 },
      { id: 'n13',key: 'ZAP_SCAN',       x: 1420, y: 400 },
      { id: 'n14',key: 'CVE_MAP',        x: 1420, y: 560 },
      { id: 'n15',key: 'CORRELATE',      x: 1700, y: 310 },
      { id: 'n16',key: 'REPORT',         x: 1960, y: 310 },
    ],
    connections: [
      ['n0','n1'],['n0','n2'],['n0','n3'],
      ['n1','n4'],['n2','n4'],['n3','n4'],
      ['n4','n5'],['n4','n6'],['n4','n7'],['n4','n8'],
      ['n4','n9'],['n9','n10'],['n7','n10'],
      ['n9','n11'],['n10','n12'],['n9','n12'],['n10','n13'],['n7','n14'],
      ['n5','n15'],['n6','n15'],['n8','n15'],['n11','n15'],['n12','n15'],['n13','n15'],['n14','n15'],
      ['n15','n16'],
    ],
  },

  threat_intelligence: {
    name: '🎯 Threat Intelligence',
    desc: 'Multi-source IOC enrichment → dark web → threat feed → CVE correlation',
    queryType: 'domain',
    nodes: [
      { id: 'n0', key: 'START',       x: 50,   y: 310 },
      { id: 'n1', key: 'VIRUS_TOTAL', x: 300,  y: 80  },
      { id: 'n2', key: 'SHODAN',      x: 300,  y: 240 },
      { id: 'n3', key: 'CENSYS',      x: 300,  y: 400 },
      { id: 'n4', key: 'ABUSE_IPDB',  x: 580,  y: 80  },
      { id: 'n5', key: 'THREAT_FEED', x: 580,  y: 240 },
      { id: 'n6', key: 'URL_SCAN',    x: 580,  y: 400 },
      { id: 'n7', key: 'DARK_WEB',    x: 860,  y: 80  },
      { id: 'n8', key: 'TELEGRAM',    x: 860,  y: 240 },
      { id: 'n9', key: 'CVE_MAP',     x: 860,  y: 400 },
      { id: 'n10',key: 'DEEP_DORK',   x: 1140, y: 160 },
      { id: 'n11',key: 'GITHUB_DEEP', x: 1140, y: 320 },
      { id: 'n12',key: 'PASTE_MONITOR',x:1140, y: 480 },
      { id: 'n13',key: 'CORRELATE',   x: 1420, y: 230 },
      { id: 'n14',key: 'REPORT',      x: 1680, y: 230 },
    ],
    connections: [
      ['n0','n1'],['n0','n2'],['n0','n3'],
      ['n1','n4'],['n2','n4'],['n2','n5'],['n3','n5'],['n3','n6'],
      ['n4','n7'],['n5','n7'],['n5','n8'],['n5','n9'],['n2','n9'],
      ['n7','n10'],['n8','n10'],['n7','n11'],['n5','n12'],
      ['n4','n13'],['n5','n13'],['n7','n13'],['n8','n13'],['n9','n13'],['n10','n13'],['n11','n13'],['n12','n13'],
      ['n13','n14'],
    ],
  },

};

// PIPELINE EDITOR CLASS
class PipelineEditor {
  constructor(container) {
    this.container = container;
    this.nodes = new Map();   // id → { id, key, x, y, el }
    this.connections = [];    // { id, from, to, path }
    this.selectedNode = null;
    this.dragging = null;     // { nodeId, startX, startY, origX, origY }
    this.connecting = null;   // { fromId } — pending connection
    this.scale = 1;
    this.panX = 0;
    this.panY = 0;
    this.panning = null;      // { startX, startY, origPanX, origPanY }
    this._idCounter = 0;
    this._pendingLine = null; // SVG line for pending connection
    this._currentTemplate = null;
    this.init();
  }

  init() {
    this.container.innerHTML = this._buildHTML();
    this.svg       = this.container.querySelector('.pe-svg');
    this.canvas    = this.container.querySelector('.pe-canvas');
    this.inner     = this.container.querySelector('.pe-inner');
    this._bindEvents();
    this._renderPalette();
    this._buildGrid();
    this._loadIntegrations(); // async — adds installed tools to palette
  }

  async _loadIntegrations() {
    try {
      const res  = await fetch('/api/integrations');
      if (!res.ok) return;
      const data = await res.json();
      let added  = 0;
      (data.tools || []).forEach(tool => {
        if (!tool.installed) return;
        // Build a normalised key so we don't duplicate built-in nodes
        const key = 'INT_' + tool.name.toUpperCase().replace(/[^A-Z0-9]/g, '_');
        if (NODE_DEFS[key]) return; // already registered
        // Skip if there is already a built-in node for this binary name
        const builtInMatch = Object.entries(NODE_DEFS).find(([, d]) =>
          d.label.toLowerCase().replace(/[^a-z0-9]/g, '') ===
          tool.name.toLowerCase().replace(/[^a-z0-9]/g, '')
        );
        if (builtInMatch) return;
        NODE_DEFS[key] = {
          label: tool.name,
          icon:  '⚙️',
          color: '#22d3ee',
          cat:   'Integrations',
          desc:  tool.description || `Installed custom tool: ${tool.name}`,
        };
        added++;
      });
      if (added > 0) this._renderPalette(); // refresh palette with new nodes
    } catch { /* integrations API unavailable — ignore */ }
  }

  _buildHTML() {
    const templateOpts = Object.entries(TEMPLATES).map(([k, t]) =>
      `<option value="${k}">${t.name}</option>`
    ).join('');
    return `
<div class="pe-root">
  <!-- Toolbar -->
  <div class="pe-toolbar">
    <div class="pe-toolbar-left">
      <span class="pe-logo">⬡ Pipeline Editor</span>
      <select class="pe-select" id="pe-template-select">
        <option value="">— Load Template —</option>
        ${templateOpts}
      </select>
      <button class="pe-btn pe-btn-primary" id="pe-load-btn">Load</button>
      <div class="pe-divider"></div>
      <button class="pe-btn" id="pe-clear-btn">🗑 Clear</button>
      <button class="pe-btn" id="pe-auto-layout-btn">⚡ Auto Layout</button>
    </div>
    <div class="pe-toolbar-center" id="pe-pipeline-name-wrap">
      <input class="pe-name-input" id="pe-pipeline-name" placeholder="Pipeline name…" value="Custom Pipeline">
    </div>
    <div class="pe-toolbar-right">
      <button class="pe-btn" id="pe-zoom-out-btn">－</button>
      <span class="pe-zoom-label" id="pe-zoom-label">100%</span>
      <button class="pe-btn" id="pe-zoom-in-btn">＋</button>
      <button class="pe-btn" id="pe-zoom-fit-btn">⊡ Fit</button>
      <div class="pe-divider"></div>
      <button class="pe-btn pe-btn-save" id="pe-save-btn">💾 Save Pipeline</button>
    </div>
  </div>

  <!-- Main area -->
  <div class="pe-main">
    <!-- Sidebar palette -->
    <div class="pe-sidebar">
      <div class="pe-sidebar-search">
        <input class="pe-search-input" id="pe-search" placeholder="🔍 Search nodes…">
      </div>
      <div class="pe-palette" id="pe-palette"></div>
    </div>

    <!-- Canvas -->
    <div class="pe-canvas" id="pe-canvas">
      <div class="pe-inner" id="pe-inner">
        <svg class="pe-svg" id="pe-svg" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <marker id="pe-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
              <path d="M0,0 L0,6 L8,3 Z" fill="#00d4ff" opacity="0.8"/>
            </marker>
          </defs>
          <g id="pe-connections"></g>
          <line id="pe-pending-line" stroke="#00d4ff" stroke-width="2" stroke-dasharray="6,4" opacity="0.6" display="none"/>
        </svg>
      </div>
    </div>

    <!-- Inspector -->
    <div class="pe-inspector" id="pe-inspector">
      <div class="pe-inspector-title">Node Inspector</div>
      <div class="pe-inspector-body" id="pe-inspector-body">
        <div class="pe-inspector-empty">Click a node to inspect</div>
      </div>
    </div>
  </div>

  <!-- Status bar -->
  <div class="pe-statusbar">
    <span id="pe-status-nodes">0 nodes</span>
    <span class="pe-status-sep">·</span>
    <span id="pe-status-conns">0 connections</span>
    <span class="pe-status-sep">·</span>
    <span id="pe-status-hint">Drag nodes from palette · Click output port then input port to connect · Middle-drag or Space+drag to pan</span>
  </div>
</div>`;
  }

  _buildGrid() {
    // CSS dot-grid is applied via style.css
  }

  _renderPalette(filter = '') {
    const pal = document.getElementById('pe-palette');
    if (!pal) return;
    const cats = {};
    for (const [key, def] of Object.entries(NODE_DEFS)) {
      if (filter && !def.label.toLowerCase().includes(filter) && !def.cat.toLowerCase().includes(filter)) continue;
      if (!cats[def.cat]) cats[def.cat] = [];
      cats[def.cat].push({ key, def });
    }
    let html = '';
    for (const [cat, nodes] of Object.entries(cats)) {
      html += `<div class="pe-cat">
        <div class="pe-cat-header">${cat}</div>
        <div class="pe-cat-body">`;
      nodes.forEach(({ key, def }) => {
        html += `<div class="pe-palette-node" draggable="true" data-key="${key}" title="${def.desc}"
          style="--node-color:${def.color}">
          <span class="pe-pn-icon">${def.icon}</span>
          <span class="pe-pn-label">${def.label}</span>
        </div>`;
      });
      html += `</div></div>`;
    }
    pal.innerHTML = html || '<div class="pe-inspector-empty">No matches</div>';

    // Drag-from-palette
    pal.querySelectorAll('.pe-palette-node').forEach(el => {
      el.addEventListener('dragstart', e => {
        e.dataTransfer.setData('text/plain', el.dataset.key);
        e.dataTransfer.effectAllowed = 'copy';
      });
    });
  }

  _newId() { return 'n' + (++this._idCounter); }

  addNode(key, x, y, customId) {
    const def = NODE_DEFS[key];
    if (!def) return null;
    const id = customId || this._newId();
    const el = document.createElement('div');
    el.className = 'pe-node';
    el.dataset.id = id;
    el.style.cssText = `left:${x}px;top:${y}px;--node-color:${def.color}`;
    el.innerHTML = `
      <div class="pe-node-header">
        <span class="pe-node-icon">${def.icon}</span>
        <span class="pe-node-title">${def.label}</span>
        <button class="pe-node-del" data-id="${id}" title="Remove node">×</button>
      </div>
      <div class="pe-node-body">
        <div class="pe-node-desc">${def.desc}</div>
        <div class="pe-node-cat">${def.cat}</div>
      </div>
      ${key !== 'START' ? `<div class="pe-port pe-port-in" data-id="${id}" data-port="in" title="Input port — connect from another node's output"></div>` : ''}
      ${key !== 'REPORT' ? `<div class="pe-port pe-port-out" data-id="${id}" data-port="out" title="Output port — drag to connect to next node"></div>` : ''}`;

    this.inner.appendChild(el);
    this.nodes.set(id, { id, key, x, y, el });
    this._bindNodeEvents(el, id, key);
    this._updateStatus();
    return id;
  }

  removeNode(id) {
    const node = this.nodes.get(id);
    if (!node) return;
    node.el.remove();
    this.nodes.delete(id);
    this.connections = this.connections.filter(c => {
      if (c.from === id || c.to === id) { c.path && c.path.remove(); return false; }
      return true;
    });
    if (this.selectedNode === id) { this.selectedNode = null; this._showInspector(null); }
    this._updateStatus();
  }

  addConnection(fromId, toId) {
    if (fromId === toId) return;
    const exists = this.connections.some(c => c.from === fromId && c.to === toId);
    if (exists) return;
    const cid = fromId + '_' + toId;
    const g = document.getElementById('pe-connections');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('class', 'pe-conn-path');
    path.dataset.cid = cid;
    path.setAttribute('marker-end', 'url(#pe-arrow)');
    path.addEventListener('click', () => {
      if (confirm('Remove this connection?')) this._removeConnectionById(cid);
    });
    g.appendChild(path);
    this.connections.push({ id: cid, from: fromId, to: toId, path });
    this._drawConnections();
    this._updateStatus();
  }

  _removeConnectionById(cid) {
    const idx = this.connections.findIndex(c => c.id === cid);
    if (idx === -1) return;
    this.connections[idx].path.remove();
    this.connections.splice(idx, 1);
    this._updateStatus();
  }

  _portPos(nodeId, port) {
    const node = this.nodes.get(nodeId);
    if (!node) return { x: 0, y: 0 };
    const el = node.el;
    const h = el.offsetHeight;
    const w = el.offsetWidth;
    const cx = port === 'out' ? node.x + w : node.x;
    const cy = node.y + 44; // header height center ≈ 44px
    return { x: cx, y: cy };
  }

  _drawConnections() {
    // Ensure SVG is large enough
    const bounds = this._getCanvasBounds();
    this.svg.setAttribute('width', bounds.w);
    this.svg.setAttribute('height', bounds.h);

    this.connections.forEach(c => {
      const from = this._portPos(c.from, 'out');
      const to   = this._portPos(c.to,   'in');
      const dx = Math.abs(to.x - from.x) * 0.5;
      const d = `M${from.x},${from.y} C${from.x + dx},${from.y} ${to.x - dx},${to.y} ${to.x},${to.y}`;
      c.path.setAttribute('d', d);
    });
  }

  _getCanvasBounds() {
    let maxX = 1200, maxY = 800;
    this.nodes.forEach(n => {
      maxX = Math.max(maxX, n.x + 260);
      maxY = Math.max(maxY, n.y + 140);
    });
    return { w: maxX, h: maxY };
  }

  _bindEvents() {
    const canvas = document.getElementById('pe-canvas');
    const inner  = document.getElementById('pe-inner');

    canvas.addEventListener('dragover', e => { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
    canvas.addEventListener('drop', e => {
      e.preventDefault();
      const key = e.dataTransfer.getData('text/plain');
      if (!NODE_DEFS[key]) return;
      const rect = canvas.getBoundingClientRect();
      const x = Math.round((e.clientX - rect.left - this.panX) / this.scale);
      const y = Math.round((e.clientY - rect.top  - this.panY) / this.scale);
      this.addNode(key, Math.max(0, x), Math.max(0, y));
    });

    document.addEventListener('keydown', e => {
      if (document.activeElement.tagName === 'INPUT' || document.activeElement.tagName === 'TEXTAREA') return;
      if (e.code === 'Delete' || e.code === 'Backspace') {
        if (this.selectedNode) this.removeNode(this.selectedNode);
      }
      if ((e.ctrlKey || e.metaKey) && e.code === 'Equal') { e.preventDefault(); this._zoomToCenter(0.12); }
      if ((e.ctrlKey || e.metaKey) && e.code === 'Minus') { e.preventDefault(); this._zoomToCenter(-0.12); }
      if ((e.ctrlKey || e.metaKey) && e.code === 'Digit0') { e.preventDefault(); this.fitView(); }
    });

    canvas.addEventListener('mousedown', e => {
      const onNode = !!e.target.closest('.pe-node');
      const onPort = !!e.target.closest('.pe-port');

      if (e.button === 1) {
        // Middle-click always pans
        e.preventDefault();
        this.panning = { startX: e.clientX, startY: e.clientY, origX: this.panX, origY: this.panY };
        canvas.style.cursor = 'grabbing';
        return;
      }

      if (e.button === 0 && !onNode && !onPort) {
        // Left-click on empty canvas = pan
        e.preventDefault();
        if (this.connecting) {
          this.connecting = null;
          document.getElementById('pe-pending-line').setAttribute('display', 'none');
          this._setStatus('');
        }
        this._selectNode(null);
        this.panning = { startX: e.clientX, startY: e.clientY, origX: this.panX, origY: this.panY };
        canvas.style.cursor = 'grabbing';
      }
    });

    window.addEventListener('mousemove', e => {
      if (this.panning) {
        this.panX = this.panning.origX + (e.clientX - this.panning.startX);
        this.panY = this.panning.origY + (e.clientY - this.panning.startY);
        this._applyTransform();
      }
      if (this.dragging) {
        const { nodeId, startX, startY, origX, origY } = this.dragging;
        const dx = (e.clientX - startX) / this.scale;
        const dy = (e.clientY - startY) / this.scale;
        const node = this.nodes.get(nodeId);
        if (node) {
          node.x = Math.max(0, Math.round(origX + dx));
          node.y = Math.max(0, Math.round(origY + dy));
          node.el.style.left = node.x + 'px';
          node.el.style.top  = node.y + 'px';
          this._drawConnections();
        }
      }
      if (this.connecting) {
        const rect = canvas.getBoundingClientRect();
        const mx = (e.clientX - rect.left - this.panX) / this.scale;
        const my = (e.clientY - rect.top  - this.panY) / this.scale;
        const from = this._portPos(this.connecting.fromId, 'out');
        const pl = document.getElementById('pe-pending-line');
        pl.setAttribute('x1', from.x); pl.setAttribute('y1', from.y);
        pl.setAttribute('x2', mx);     pl.setAttribute('y2', my);
        pl.setAttribute('display', '');
      }
    });

    window.addEventListener('mouseup', () => {
      if (this.panning) { this.panning = null; canvas.style.cursor = ''; }
      if (this.dragging) { this.dragging = null; }
    });

    canvas.addEventListener('wheel', e => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.08 : 0.93;
      const newScale = Math.min(3, Math.max(0.1, this.scale * factor));
      const rect = canvas.getBoundingClientRect();
      // Keep world point under cursor stationary
      const mouseX = e.clientX - rect.left;
      const mouseY = e.clientY - rect.top;
      const worldX = (mouseX - this.panX) / this.scale;
      const worldY = (mouseY - this.panY) / this.scale;
      this.scale = newScale;
      this.panX  = mouseX - worldX * this.scale;
      this.panY  = mouseY - worldY * this.scale;
      this._applyTransform();
      document.getElementById('pe-zoom-label').textContent = Math.round(this.scale * 100) + '%';
    }, { passive: false });

    let lastTouch = null;
    canvas.addEventListener('touchstart', e => {
      if (e.touches.length === 1) lastTouch = { x: e.touches[0].clientX, y: e.touches[0].clientY };
    }, { passive: true });
    canvas.addEventListener('touchmove', e => {
      if (e.touches.length === 1 && lastTouch) {
        e.preventDefault();
        const dx = e.touches[0].clientX - lastTouch.x;
        const dy = e.touches[0].clientY - lastTouch.y;
        this.panX += dx; this.panY += dy;
        lastTouch = { x: e.touches[0].clientX, y: e.touches[0].clientY };
        this._applyTransform();
      }
    }, { passive: false });
    canvas.addEventListener('touchend', () => { lastTouch = null; }, { passive: true });

    document.getElementById('pe-load-btn').addEventListener('click', () => {
      const sel = document.getElementById('pe-template-select').value;
      if (!sel) return;
      if (this.nodes.size > 0 && !confirm('Load template? This will clear the current canvas.')) return;
      this.loadTemplate(sel);
    });
    document.getElementById('pe-clear-btn').addEventListener('click', () => {
      if (this.nodes.size === 0 || confirm('Clear canvas?')) this.clear();
    });
    document.getElementById('pe-zoom-in-btn').addEventListener('click',  () => this._zoomToCenter(0.15));
    document.getElementById('pe-zoom-out-btn').addEventListener('click', () => this._zoomToCenter(-0.15));
    document.getElementById('pe-zoom-fit-btn').addEventListener('click', () => this.fitView());
    document.getElementById('pe-save-btn').addEventListener('click',     () => this.savePipeline());
    document.getElementById('pe-auto-layout-btn').addEventListener('click', () => this._autoLayout());
    document.getElementById('pe-search').addEventListener('input', e => this._renderPalette(e.target.value.toLowerCase()));
  }

  _bindNodeEvents(el, id, key) {
    // Drag to move
    const header = el.querySelector('.pe-node-header');
    header.addEventListener('mousedown', e => {
      if (e.button !== 0) return;
      e.stopPropagation();
      // If connecting mode — treat as click on node
      if (this.connecting) return;
      this._selectNode(id);
      const node = this.nodes.get(id);
      this.dragging = { nodeId: id, startX: e.clientX, startY: e.clientY, origX: node.x, origY: node.y };
    });
    header.addEventListener('click', e => { e.stopPropagation(); this._selectNode(id); });

    // Delete button
    const del = el.querySelector('.pe-node-del');
    if (del) del.addEventListener('click', e => { e.stopPropagation(); this.removeNode(id); });

    // Output port click — start connecting
    const outPort = el.querySelector('.pe-port-out');
    if (outPort) {
      outPort.addEventListener('mousedown', e => {
        e.stopPropagation();
        if (this.connecting) { this.connecting = null; document.getElementById('pe-pending-line').setAttribute('display','none'); }
        this.connecting = { fromId: id };
        this._setStatus(`Connecting from "${NODE_DEFS[key].label}" — click an input port (●) to complete`);
        outPort.classList.add('pe-port-active');
      });
    }

    // Input port click — complete connection
    const inPort = el.querySelector('.pe-port-in');
    if (inPort) {
      inPort.addEventListener('mousedown', e => {
        e.stopPropagation();
        if (this.connecting) {
          const fromId = this.connecting.fromId;
          this.connecting = null;
          document.getElementById('pe-pending-line').setAttribute('display','none');
          this.container.querySelectorAll('.pe-port-active').forEach(p => p.classList.remove('pe-port-active'));
          if (fromId !== id) {
            this.addConnection(fromId, id);
            this._setStatus('Connection created.');
          }
        }
      });
    }
  }

  _selectNode(id) {
    this.container.querySelectorAll('.pe-node.selected').forEach(el => el.classList.remove('selected'));
    this.selectedNode = id;
    if (id) {
      const node = this.nodes.get(id);
      node && node.el.classList.add('selected');
      this._showInspector(node);
    } else {
      this._showInspector(null);
    }
  }

  _showInspector(node) {
    const body = document.getElementById('pe-inspector-body');
    if (!node) { body.innerHTML = '<div class="pe-inspector-empty">Click a node to inspect</div>'; return; }
    const def = NODE_DEFS[node.key];
    const connsIn  = this.connections.filter(c => c.to   === node.id).map(c => NODE_DEFS[this.nodes.get(c.from)?.key]?.label || c.from);
    const connsOut = this.connections.filter(c => c.from === node.id).map(c => NODE_DEFS[this.nodes.get(c.to)?.key]?.label   || c.to);
    body.innerHTML = `
      <div class="pe-insp-node-header" style="--node-color:${def.color}">
        <span style="font-size:22px">${def.icon}</span>
        <div>
          <div class="pe-insp-title">${def.label}</div>
          <div class="pe-insp-cat">${def.cat}</div>
        </div>
      </div>
      <div class="pe-insp-section">
        <div class="pe-insp-label">Description</div>
        <div class="pe-insp-value">${def.desc}</div>
      </div>
      <div class="pe-insp-section">
        <div class="pe-insp-label">Inputs from</div>
        <div class="pe-insp-value">${connsIn.length ? connsIn.map(l=>`<span class="pe-insp-chip">${l}</span>`).join('') : '<em>None</em>'}</div>
      </div>
      <div class="pe-insp-section">
        <div class="pe-insp-label">Outputs to</div>
        <div class="pe-insp-value">${connsOut.length ? connsOut.map(l=>`<span class="pe-insp-chip">${l}</span>`).join('') : '<em>None</em>'}</div>
      </div>
      <div class="pe-insp-section">
        <div class="pe-insp-label">Position</div>
        <div class="pe-insp-value">x: ${node.x}, y: ${node.y}</div>
      </div>
      <div class="pe-insp-section">
        <button class="pe-btn pe-btn-danger" onclick="window._pipelineEditor && window._pipelineEditor.removeNode('${node.id}')">🗑 Remove Node</button>
      </div>`;
  }

  loadTemplate(name) {
    const tpl = TEMPLATES[name];
    if (!tpl) return;
    this.clear();
    this._currentTemplate = name;
    document.getElementById('pe-pipeline-name').value = tpl.name.replace(/^[^\w]*/, '');

    // Find highest numeric suffix in template IDs to avoid future conflicts
    tpl.nodes.forEach(n => {
      const num = parseInt(n.id.replace(/[^0-9]/g, '')) || 0;
      if (num > this._idCounter) this._idCounter = num;
    });

    // Add nodes with explicit IDs
    tpl.nodes.forEach(n => {
      this.addNode(n.key, n.x, n.y, n.id);
    });

    // Add connections after all nodes exist (so offsetHeight is available)
    requestAnimationFrame(() => {
      tpl.connections.forEach(([from, to]) => this.addConnection(from, to));
      this._drawConnections();
      setTimeout(() => this.fitView(), 100);
    });
  }

  clear() {
    this.nodes.forEach(n => n.el.remove());
    this.nodes.clear();
    this.connections.forEach(c => c.path.remove());
    this.connections = [];
    this.selectedNode = null;
    this.connecting = null;
    document.getElementById('pe-pending-line').setAttribute('display', 'none');
    this._showInspector(null);
    this._updateStatus();
  }

  _autoLayout() {
    // Topological sort + column assignment
    const nodeIds = [...this.nodes.keys()];
    const inEdges = {};
    nodeIds.forEach(id => { inEdges[id] = 0; });
    this.connections.forEach(c => { if (inEdges[c.to] !== undefined) inEdges[c.to]++; });

    const queue = nodeIds.filter(id => inEdges[id] === 0);
    const col = {};
    nodeIds.forEach(id => { col[id] = 0; });
    const visited = new Set();
    while (queue.length) {
      const id = queue.shift();
      if (visited.has(id)) continue;
      visited.add(id);
      this.connections.filter(c => c.from === id).forEach(c => {
        col[c.to] = Math.max(col[c.to], col[id] + 1);
        queue.push(c.to);
      });
    }

    // Group by column
    const cols = {};
    nodeIds.forEach(id => {
      const c = col[id] || 0;
      if (!cols[c]) cols[c] = [];
      cols[c].push(id);
    });

    const COL_W = 280, ROW_H = 160, PAD_X = 60, PAD_Y = 60;
    Object.entries(cols).forEach(([c, ids]) => {
      ids.forEach((id, row) => {
        const node = this.nodes.get(id);
        if (!node) return;
        node.x = PAD_X + parseInt(c) * COL_W;
        node.y = PAD_Y + row * ROW_H;
        node.el.style.left = node.x + 'px';
        node.el.style.top  = node.y + 'px';
      });
    });
    this._drawConnections();
    setTimeout(() => this.fitView(), 50);
  }

  _zoomToCenter(delta) {
    const canvas = document.getElementById('pe-canvas');
    const cx = canvas ? canvas.clientWidth  / 2 : 400;
    const cy = canvas ? canvas.clientHeight / 2 : 300;
    const newScale = Math.min(3, Math.max(0.1, this.scale + delta));
    const worldX = (cx - this.panX) / this.scale;
    const worldY = (cy - this.panY) / this.scale;
    this.scale = newScale;
    this.panX  = cx - worldX * this.scale;
    this.panY  = cy - worldY * this.scale;
    this._applyTransform();
    document.getElementById('pe-zoom-label').textContent = Math.round(this.scale * 100) + '%';
  }

  // kept for backward compat
  _zoom(delta) { this._zoomToCenter(delta); }

  _applyTransform() {
    this.inner.style.transform = `translate(${this.panX}px,${this.panY}px) scale(${this.scale})`;
    this.inner.style.transformOrigin = '0 0';
  }

  fitView() {
    if (this.nodes.size === 0) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    this.nodes.forEach(n => {
      minX = Math.min(minX, n.x); minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + 220); maxY = Math.max(maxY, n.y + 120);
    });
    const canvas = document.getElementById('pe-canvas');
    const cw = canvas.clientWidth - 60, ch = canvas.clientHeight - 60;
    const sw = cw / (maxX - minX || 1), sh = ch / (maxY - minY || 1);
    this.scale = Math.min(1, Math.min(sw, sh));
    this.panX = 30 - minX * this.scale;
    this.panY = 30 - minY * this.scale;
    this._applyTransform();
    document.getElementById('pe-zoom-label').textContent = Math.round(this.scale * 100) + '%';
  }

  async savePipeline() {
    const name = document.getElementById('pe-pipeline-name').value || 'Custom Pipeline';
    const steps = [];
    // Topological sort for phases
    const nodeIds = [...this.nodes.keys()];
    const col = {};
    nodeIds.forEach(id => { col[id] = 0; });
    const visited = new Set();
    const queue = nodeIds.filter(id => !this.connections.some(c => c.to === id));
    while (queue.length) {
      const id = queue.shift();
      if (visited.has(id)) continue;
      visited.add(id);
      this.connections.filter(c => c.from === id).forEach(c => {
        col[c.to] = Math.max(col[c.to], col[id] + 1);
        queue.push(c.to);
      });
    }
    this.nodes.forEach((node, id) => {
      const def = NODE_DEFS[node.key];
      steps.push({ phase: (col[id] || 0) + 1, name: def.label, tool: node.key, description: def.desc });
    });
    steps.sort((a, b) => a.phase - b.phase);

    const pipeline = {
      name,
      description: `Visual pipeline with ${this.nodes.size} nodes and ${this.connections.length} connections.`,
      enabled: true,
      steps,
      visual: {
        nodes: [...this.nodes.values()].map(n => ({ id: n.id, key: n.key, x: n.x, y: n.y })),
        connections: this.connections.map(c => [c.from, c.to]),
      }
    };

    try {
      const r = await fetch('/api/pipelines', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pipeline })
      });
      if (r.ok) {
        this._setStatus('✅ Pipeline saved!');
        setTimeout(() => this._setStatus(''), 3000);
        // Refresh the scan-page pipeline selector if present
        const sel = document.getElementById('pipelineSelector');
        if (sel) {
          fetch('/api/pipelines').then(r => r.json()).then(data => {
            // Rebuild options preserving current selection
            const current = sel.value;
            sel.innerHTML = '<option value="">⚡ Default order (no pipeline)</option>';
            (data.pipelines || []).forEach(p => {
              const opt = document.createElement('option');
              opt.value = p.id;
              opt.textContent = (p.builtIn ? '🔒 ' : '📝 ') + p.name;
              if (p.id === current) opt.selected = true;
              sel.appendChild(opt);
            });
          }).catch(() => {});
        }
      }
      else { this._setStatus('❌ Save failed'); }
    } catch { this._setStatus('❌ Network error'); }
  }

  _updateStatus() {
    const ns = document.getElementById('pe-status-nodes');
    const cs = document.getElementById('pe-status-conns');
    if (ns) ns.textContent = this.nodes.size + ' node' + (this.nodes.size !== 1 ? 's' : '');
    if (cs) cs.textContent = this.connections.length + ' connection' + (this.connections.length !== 1 ? 's' : '');
    if (this.selectedNode) this._showInspector(this.nodes.get(this.selectedNode));
  }

  _setStatus(msg) {
    const el = document.getElementById('pe-status-hint');
    if (el) el.textContent = msg || 'Drag canvas to pan · Scroll to zoom (towards cursor) · Drag nodes from palette · Click ● output → ● input to connect · Del to remove selected';
  }
}

// INIT
function initPipelineEditor(container) {
  const editor = new PipelineEditor(container);
  window._pipelineEditor = editor;
  return editor;
}

window.initPipelineEditor = initPipelineEditor;
window.PipelineEditor     = PipelineEditor;
