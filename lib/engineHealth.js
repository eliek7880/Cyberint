const fs = require('fs');
const path = require('path');
const configManager = require('./configManager');

const HEALTH_FILE = path.join(__dirname, '..', 'data', 'engine-health.json');
const DATA_DIR = path.join(__dirname, '..', 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// In-memory health state
let healthData = {};

function loadHealth() {
    try {
        if (fs.existsSync(HEALTH_FILE)) healthData = JSON.parse(fs.readFileSync(HEALTH_FILE, 'utf8'));
    } catch { healthData = {}; }
    return healthData;
}

function saveHealth() {
    try { fs.writeFileSync(HEALTH_FILE, JSON.stringify(healthData, null, 2)); } catch {}
}

// Engine registry with API key requirements
const ENGINE_REGISTRY = {
    WHOIS:           { category: 'recon', requiresKey: false },
    DNS:             { category: 'recon', requiresKey: false },
    Google:          { category: 'recon', requiresKey: false },
    DuckDuckGo:      { category: 'recon', requiresKey: false },
    SocialMedia:     { category: 'social', requiresKey: false },
    EmailHunter:     { category: 'email', requiresKey: false },
    Hunter:          { category: 'email', requiresKey: true, keyName: 'hunter' },
    PhoneLookup:     { category: 'recon', requiresKey: false },
    WebScraper:      { category: 'recon', requiresKey: false },
    BreachDetector:  { category: 'breach', requiresKey: false },
    SubdomainEnum:   { category: 'infra', requiresKey: false },
    TechDetect:      { category: 'recon', requiresKey: false },
    IPGeo:           { category: 'recon', requiresKey: false },
    DeepDork:        { category: 'recon', requiresKey: false },
    Censys:          { category: 'infra', requiresKey: true, keyName: 'censys' },
    Shodan:          { category: 'infra', requiresKey: true, keyName: 'shodan' },
    ShodanFree:      { category: 'infra', requiresKey: false },
    HIBP:            { category: 'breach', requiresKey: true, keyName: 'hibp' },
    Telegram:        { category: 'darkweb', requiresKey: false },
    DarkWeb:         { category: 'darkweb', requiresKey: false },
    WhatsMyName:     { category: 'social', requiresKey: false },
    EmailProbe:      { category: 'email', requiresKey: false },
    CertTransparency:{ category: 'infra', requiresKey: false },
    PasteMonitor:    { category: 'breach', requiresKey: false },
    CVEMap:          { category: 'vuln', requiresKey: false },
    Blackbird:       { category: 'social', requiresKey: false },
    ThreatFeed:      { category: 'threat', requiresKey: false },
    GithubDeep:      { category: 'recon', requiresKey: false },
    WhoisHistory:    { category: 'recon', requiresKey: false },
    DomainSimilarity:{ category: 'recon', requiresKey: false },
    ASNMapper:       { category: 'infra', requiresKey: false },
    ReverseImage:    { category: 'social', requiresKey: false },
    Wayback:         { category: 'recon', requiresKey: false },
    DNSSecurity:     { category: 'infra', requiresKey: false },
    SSLAnalyzer:     { category: 'infra', requiresKey: false },
    AbuseCH:         { category: 'threat', requiresKey: false },
    GreyNoise:       { category: 'threat', requiresKey: false },
    BGPView:         { category: 'infra', requiresKey: false },
    URLScan:         { category: 'recon', requiresKey: false },
    SecurityTrails:  { category: 'infra', requiresKey: true, keyName: 'securitytrails' },
    FullHunt:        { category: 'infra', requiresKey: true, keyName: 'fullhunt' },
    Dehashed:        { category: 'breach', requiresKey: true, keyName: 'dehashed' },
    LeakCheck:       { category: 'breach', requiresKey: true, keyName: 'leakcheck' },
    CloudEnum:       { category: 'infra', requiresKey: false },
    IntelX:          { category: 'breach', requiresKey: true, keyName: 'intelx' },
    VirusTotal:      { category: 'threat', requiresKey: true, keyName: 'virustotal' },
    WebScreenshot:   { category: 'recon', requiresKey: false },
    SecretScanner:   { category: 'recon', requiresKey: false },
    Netlas:          { category: 'infra', requiresKey: true, keyName: 'netlas' },
    VTDeep:          { category: 'threat', requiresKey: true, keyName: 'virustotal' },
    NmapScan:        { category: 'vuln', requiresKey: false, isCLI: true },
    WAFDetect:       { category: 'infra', requiresKey: false },
    AbuseIPDB:       { category: 'threat', requiresKey: false },
    Nikto:           { category: 'vuln', requiresKey: false, isCLI: true },
    SQLMap:          { category: 'vuln', requiresKey: false, isCLI: true },
    ZAP:             { category: 'vuln', requiresKey: false, isCLI: true },
    Subfinder:       { category: 'infra', requiresKey: false, isCLI: true },
    Httpx:           { category: 'infra', requiresKey: false, isCLI: true },
    Nuclei:          { category: 'vuln', requiresKey: false, isCLI: true },
    Katana:          { category: 'recon', requiresKey: false, isCLI: true },
    BruteForce:      { category: 'infra', requiresKey: false },
    ClaudeLeakSearch:{ category: 'breach', requiresKey: false },
};

// Record engine result from a scan
function recordEngineResult(engineName, status, responseTimeMs, errorMsg = null) {
    if (!healthData[engineName]) {
        healthData[engineName] = {
            name: engineName,
            totalRuns: 0, successes: 0, failures: 0, timeouts: 0,
            avgResponseMs: 0, lastResponseMs: 0,
            lastRun: null, lastStatus: null, lastError: null,
            history: [],
        };
    }
    const h = healthData[engineName];
    h.totalRuns++;
    h.lastRun = new Date().toISOString();
    h.lastStatus = status;
    h.lastResponseMs = responseTimeMs;
    h.lastError = errorMsg;

    if (status === 'success') h.successes++;
    else if (status === 'timeout') h.timeouts++;
    else h.failures++;

    // Rolling average
    h.avgResponseMs = Math.round(((h.avgResponseMs * (h.totalRuns - 1)) + responseTimeMs) / h.totalRuns);

    // Keep last 20 runs
    h.history.push({ status, ms: responseTimeMs, at: h.lastRun });
    if (h.history.length > 20) h.history.shift();

    saveHealth();
}

// Get health summary for all engines
function getHealthSummary() {
    loadHealth();
    const config = configManager.getFullConfig();
    const summary = [];

    for (const [name, info] of Object.entries(ENGINE_REGISTRY)) {
        const h = healthData[name] || { totalRuns: 0, successes: 0, failures: 0, timeouts: 0, avgResponseMs: 0, lastRun: null, lastStatus: null, lastError: null, history: [] };
        let keyStatus = 'not_required';
        if (info.requiresKey) {
            const svc = config[info.keyName];
            keyStatus = (svc && svc.key) ? 'configured' : 'missing';
        }

        let status = 'unknown';
        if (h.totalRuns === 0) status = 'untested';
        else if (h.lastStatus === 'success') status = 'healthy';
        else if (h.lastStatus === 'timeout') status = 'degraded';
        else status = 'error';

        // Override: missing key = unavailable
        if (keyStatus === 'missing') status = 'no_key';

        const successRate = h.totalRuns > 0 ? Math.round((h.successes / h.totalRuns) * 100) : null;

        summary.push({
            name,
            category: info.category,
            isCLI: !!info.isCLI,
            status,
            keyStatus,
            keyName: info.keyName || null,
            successRate,
            avgResponseMs: h.avgResponseMs,
            lastResponseMs: h.lastResponseMs,
            totalRuns: h.totalRuns,
            lastRun: h.lastRun,
            lastError: h.lastError,
            history: h.history,
        });
    }

    return summary.sort((a, b) => {
        const order = { error: 0, no_key: 1, degraded: 2, untested: 3, unknown: 4, healthy: 5 };
        return (order[a.status] || 4) - (order[b.status] || 4);
    });
}

function resetEngine(name) {
    delete healthData[name];
    saveHealth();
}

module.exports = { recordEngineResult, getHealthSummary, resetEngine, loadHealth, ENGINE_REGISTRY };
