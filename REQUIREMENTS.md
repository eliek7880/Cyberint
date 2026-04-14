# CyberInt — Requirements & Installation Guide

## Required

### Runtime
| Requirement | Version | Notes |
|-------------|---------|-------|
| **Node.js** | 18+ | [Download](https://nodejs.org/) — includes npm |
| **npm** | 9+ | Included with Node.js |

### npm Dependencies (auto-installed via `npm install`)
| Package | Purpose |
|---------|---------|
| `express` | Web server and API routing |
| `axios` | HTTP client for API calls and web scraping |
| `cheerio` | HTML parsing and scraping (jQuery-like) |
| `cors` | Cross-origin resource sharing middleware |
| `docx` | DOCX report generation (31-section threat intel reports) |
| `json2csv` | CSV export of scan results |
| `libphonenumber-js` | Phone number parsing, validation, and carrier lookup |
| `multer` | File upload handling (wordlists, configs) |
| `uuid` | Unique session ID generation |
| `whois-json` | WHOIS domain lookup and parsing |

---

## Optional — External CLI Tools

These tools enhance scanning capabilities. The platform works fully without them — engines that require missing tools will gracefully skip.

### ProjectDiscovery Suite (Recommended)

Requires [Go](https://go.dev/dl/) 1.21+.

```bash
# Subfinder — passive subdomain enumeration
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

# Httpx — HTTP probing and technology detection
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Katana — web crawler and spider
go install -v github.com/projectdiscovery/katana/cmd/katana@latest

# Nuclei — template-based vulnerability scanner
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

### Security Scanners

```bash
# Nmap — TCP/UDP port scanner
brew install nmap              # macOS
# sudo apt install nmap        # Debian/Ubuntu

# Nikto — web server vulnerability scanner
brew install nikto             # macOS
# sudo apt install nikto       # Debian/Ubuntu

# SQLMap — SQL injection detection
pip install sqlmap
# or: brew install sqlmap

# OWASP ZAP — web application scanner (requires Java 11+)
# Download: https://www.zaproxy.org/download/
# Or via Docker:
docker run -u zap -p 8080:8080 owasp/zap2docker-stable \
  zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.disablekey=true
```

### Tool → Engine Mapping

| Tool | CyberInt Engine | What It Does |
|------|----------------|--------------|
| `subfinder` | SubfinderScan | Passive subdomain discovery from 40+ sources |
| `httpx` | HttpxProbe | HTTP probing, status codes, tech detection |
| `katana` | KatanaCrawl | JavaScript-aware web crawling |
| `nuclei` | NucleiScan | Template-based vuln scanning (9000+ templates) |
| `nmap` | NmapScan | TCP port scanning and service detection |
| `nikto` | NiktoScan | Web server misconfiguration and vuln detection |
| `sqlmap` | SQLMapScan | SQL injection detection (safe detection only) |
| `zap` | ZAPScan | OWASP ZAP passive/active web app scanning |



## Optional — API Keys

Add in **Settings > API Keys**. Keys are stored locally in `config/api-keys.json` and never sent to third parties.

| Service | Free Tier | What It Unlocks |
|---------|-----------|-----------------|
| [Shodan](https://account.shodan.io/) | Limited | Host scanning, service banners, CVE mapping |
| [Censys](https://search.censys.io/register) | 250 queries/mo | Certificate + host enumeration |
| [VirusTotal](https://www.virustotal.com/gui/join-us) | 500 req/day | 70+ AV engine scan, URL/IP/domain reputation |
| [Have I Been Pwned](https://haveibeenpwned.com/API/Key) | Paid only | Official breach database |
| [SecurityTrails](https://securitytrails.com/app/signup) | 50 queries/mo | Historical DNS and IP intelligence |
| [Hunter.io](https://hunter.io/users/sign_up) | 25 searches/mo | Corporate email discovery |
| [Intelligence X](https://intelx.io/) | Limited | Dark web and public data index |
| [DeHashed](https://www.dehashed.com/) | Paid only | Credential database — passwords, hashes |
| [LeakCheck](https://leakcheck.io/) | Limited | Email-specific breach records |
| [AbuseIPDB](https://www.abuseipdb.com/register) | 1000 checks/day | IP reputation and abuse reports |
| [Etherscan](https://etherscan.io/register) | Free | Ethereum wallet/transaction analysis |
| [WiGLE](https://wigle.net/) | Free | WiFi network OSINT |
| [RapidAPI](https://rapidapi.com/) | Varies | Various API marketplace services |

---

## Quick Install Checklist

```
[ ] Node.js 18+ installed
[ ] npm install (installs all npm dependencies)
[ ] mkdir -p config (first run only)
[ ] npm start (server runs on http://localhost:3000)

Optional:
[ ] Go 1.21+ installed (for ProjectDiscovery tools)
[ ] subfinder, httpx, katana, nuclei installed
[ ] nmap installed
[ ] nikto installed
[ ] sqlmap installed
[ ] OWASP ZAP installed or running in Docker

[ ] API keys added in Settings > API Keys
```
