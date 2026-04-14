# CyberInt

Self-hosted OSINT and threat intel platform. Runs 73 engines in parallel, streams results in real-time via SSE, and uses advanced heuristics to correlate findings.

Built with Node.js/Express, vanilla JS frontend.

## Setup

```bash
git clone https://github.com/YOUR_USERNAME/cyberint.git
cd cyberint
npm install
npm start
# open http://localhost:3000
```

Requires Node.js 18+. Works on macOS, Linux, and Windows (WSL recommended). No database needed -- everything is stored as JSON files.

Most engines work out of the box with free public APIs. Add API keys in Settings > API Keys to enable more sources.

## What it does

Enter a target (domain, email, IP, username, phone, crypto wallet, URL, file hash, or MAC address) and it fans out across all relevant engines simultaneously. Results stream back live and get organized into tabs: Overview, Breaches, Emails, Social, Infrastructure, Enumeration, Vulnerabilities, Threat Intel, Graph, Timeline, Attack Path.

Engines are grouped by speed:
- **FAST** (30s) -- API lookups: WHOIS, DNS, Shodan, Censys, VirusTotal, geo
- **MEDIUM** (60s) -- Multi-request stuff: subdomain enum, username checks, email probes
- **SLOW** (180s) -- Crawling/dorking: Google Dorks, dark web searches, web scraping
- **CLI** (300s) -- External tools: Nmap, Nuclei, Nikto, SQLMap, ZAP

Post-scan, it runs deduplication, cross-engine correlation, threat scoring (0-100), MITRE ATT&CK mapping, IOC extraction, and timeline reconstruction. You can also diff scans over time, set up alerts (webhook/Slack/Discord/email), and schedule recurring scans.

There's a drag-and-drop pipeline editor if you want to build custom engine workflows, and a brute-force mode for subdomain/directory enumeration.

Export to DOCX, JSON, CSV, or STIX.

## API Keys

All optional. Configure in Settings > API Keys. Stored locally in `config/api-keys.json`.

| Service | Free Tier | What you get |
|---------|-----------|-------------|
| Shodan | Limited | Host scanning, service banners, CVE mapping |
| Censys | 250/mo | Certificate + host enumeration |
| VirusTotal | 500/day | Multi-AV scanning, reputation checks |
| Have I Been Pwned | Paid | Breach database lookups |
| SecurityTrails | 50/mo | Historical DNS/IP intel |
| Hunter.io | 25/mo | Corporate email discovery |
| Intelligence X | Limited | Dark web + public data index |
| DeHashed | Paid | Credential database (passwords, hashes) |
| LeakCheck | Limited | Email breach records |
| AbuseIPDB | 1000/day | IP reputation + abuse reports |
| Etherscan | Free | Ethereum wallet/tx analysis |
| WiGLE | Free | WiFi network OSINT |

## Optional CLI tools

Not required, but they add scanning capabilities:

```bash
# ProjectDiscovery tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates

# Port scanning
brew install nmap

# Web vuln scanning
brew install nikto
pip install sqlmap
```

ZAP needs Java -- grab it from [zaproxy.org](https://www.zaproxy.org/download/) or run via Docker.

## Project layout

```
server.js              -- Main server, SSE streaming, API routes
public/                -- Frontend (vanilla JS)
  index.html, js/app.js, css/style.css
lib/
  engines/             -- 73 engine files (one per source)

  threatScore.js       -- Risk scoring (0-100)
  entityGraph.js       -- Knowledge graph builder
  pipeline.js          -- Pipeline runner
  reportGenerator.js   -- DOCX export
  alertManager.js      -- Alert rules
  configManager.js     -- API key management
  ...
config/                -- Runtime config (gitignored, auto-created)
  api-keys.json, ai-config.json, alerts.json, etc.
scan_history/          -- Saved results (gitignored)
```

## Deploying elsewhere

Either push to GitHub and clone on the target machine, or tar it up (exclude `node_modules`, `config`, and `scan_history`) and scp it over. Then `npm install && npm start`.

After deploying, add your API keys in Settings.

## Security notice

This is for authorized security testing and education only. Don't scan things you don't have permission to scan.

## License

MIT
