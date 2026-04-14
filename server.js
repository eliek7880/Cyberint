const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const extraPaths = ['/opt/homebrew/bin', '/usr/local/bin', `${process.env.HOME}/go/bin`, '/opt/homebrew/sbin'];
process.env.PATH = `${extraPaths.join(':')}:${process.env.PATH || '/usr/bin:/bin:/usr/sbin:/sbin'}`;

const INSIGHT_COOLDOWN = 8000; // minimum ms between progressive AI insights

const { whoisLookup } = require('./lib/engines/whois');
const { dnsLookup } = require('./lib/engines/dns');
const { googleDork } = require('./lib/engines/google');
// SocialMedia removed — duplicate of WhatsMyName/Blackbird
// EmailHunter removed — uses Google (CAPTCHA'd), duplicate of Hunter.io API
const { phoneLookup } = require('./lib/engines/phoneLookup');
const { webScraper } = require('./lib/engines/webScraper');
const { breachSearch } = require('./lib/engines/breachDetector');
const { subdomainEnum } = require('./lib/engines/subdomainEnum');
const { techDetect } = require('./lib/engines/techDetect');
const { ipGeoLookup } = require('./lib/engines/ipGeo');
const { deepDork } = require('./lib/engines/deepDork');
const { censysSearch } = require('./lib/engines/censys');
const { shodanSearch } = require('./lib/engines/shodan');
const { duckDuckGoSearch } = require('./lib/engines/duckduckgo');
const { telegramSearch } = require('./lib/engines/telegram');
const { darkWebSearch } = require('./lib/engines/darkWeb');
// LinkedIn removed — unreliable due to aggressive blocking
const { whatsMyNameSearch } = require('./lib/engines/whatsMyName');
const { emailPhoneProbe } = require('./lib/engines/emailProbe');
const { certTransparencySearch } = require('./lib/engines/certTransparency');
const { pasteMonitorSearch } = require('./lib/engines/pasteMonitor');
const { cveMapSearch } = require('./lib/engines/cveMap');
const { blackbirdSearch } = require('./lib/engines/blackbird');
const { threatFeedSearch } = require('./lib/engines/threatFeed');
const { githubDeepSearch } = require('./lib/engines/githubDeep');
const { whoisHistorySearch } = require('./lib/engines/whoisHistory');
const { domainSimilaritySearch } = require('./lib/engines/domainSimilarity');
const { asnMapperSearch } = require('./lib/engines/asnMapper');
// reverseImage removed — Gravatar-only, unreliable
const { shodanFreeSearch } = require('./lib/engines/shodanFree');
const { waybackSearch } = require('./lib/engines/wayback');
const { dnsSecuritySearch } = require('./lib/engines/dnsSecurity');
const { hibpSearch } = require('./lib/engines/hibp');
const { sslAnalyzerSearch } = require('./lib/engines/sslAnalyzer');
const { abusechSearch } = require('./lib/engines/abusech');
const { greynoiseSearch } = require('./lib/engines/greynoise');
const { bgpViewSearch } = require('./lib/engines/bgpView');
const { urlScanSearch } = require('./lib/engines/urlScan');
const { securityTrailsSearch } = require('./lib/engines/securityTrails');
// fullHunt removed — API discontinued/paid-only
const { dehashedSearch } = require('./lib/engines/dehashed');
const { leakCheckSearch } = require('./lib/engines/leakCheck');
const { cloudEnumSearch } = require('./lib/engines/cloudEnum');
const loadAIConfig = () => ({ enabled: false });
const saveAIConfig = () => ({ enabled: false });
const ollamaGetModels = async () => [];
const ollamaTest = async () => ({ ok: false });
const selectEngines = async () => [];
const quickStreamInsight = async () => null;
const generateAttackPath = async () => [];
const generateExecutiveSummary = async () => '';
const filterFalsePositives = async () => [];
const correlateAndPlan = async () => ({ insights: [], recommendEngines: [], nextTargets: [], isDone: true, riskLevel: 'LOW', summary: '' });
const chatWithResults = async () => '';
const analyzeVulnerabilities = async () => [];
const runFullCorrelation = async () => [];
const { webScreenshotSearch } = require('./lib/engines/webScreenshot');
const { secretScannerSearch } = require('./lib/engines/secretScanner');
const { hunterSearch } = require('./lib/engines/hunter');
const { netlasSearch } = require('./lib/engines/netlas');
const { vtDeepSearch } = require('./lib/engines/vtDeep');
// spyse removed — API discontinued
const { subdomainTakeoverSearch } = require('./lib/engines/subdomainTakeover');
const { shodanCvedbSearch } = require('./lib/engines/shodanCvedb');
const { emailRepSearch } = require('./lib/engines/emailRep');
const { ransomLookSearch } = require('./lib/engines/ransomLook');
const { nmapScan } = require('./lib/engines/nmapScan');
const { wafDetect } = require('./lib/engines/wafDetect');
const { abuseipdbSearch } = require('./lib/engines/abuseipdb');
const { runNikto } = require('./lib/engines/nikto');
const aiVulnScan = async () => [];
const { runSqlmap } = require('./lib/engines/sqlmap');
const { runZapScan } = require('./lib/engines/zapScan');
const claudeLeakSearch = async () => []; const claudeDeepLeakHunt = async () => [];
const { proxyNovaSearch } = require('./lib/engines/proxyNova');
const { runSubfinder }        = require('./lib/engines/subfinder');
const { httpxProbeSearch, probeHosts }       = require('./lib/engines/httpxProbe');
const { nucleiScanSearch, scanWithNuclei }   = require('./lib/engines/nucleiScan');
const { katanaCrawlSearch, crawlWithKatana } = require('./lib/engines/katanaCrawl');
const { runCorrelationPipeline } = require('./lib/pipeline');
const scheduler = require('./lib/scheduler');
const { bruteForceSearch, setConfig: setBruteForceConfig, getConfig: getBruteForceConfig, setProgressCallback: setBruteForceProgress, abortScan: abortBruteForce, resetAbort: resetBruteForceAbort } = require('./lib/engines/bruteForce');
const { calculateThreatScore } = require('./lib/threatScore');
const { deduplicateResults, generateCorrelations } = require('./lib/deduplicator');
const { validateCVEs } = require('./lib/cveValidator');
const { extractIOCs, exportIOCsAsSTIX } = require('./lib/iocExtractor');
const { buildThreatProfile } = require('./lib/threatProfiler');
const { mapToATTACK } = require('./lib/mitreMapper');
const { buildTimeline } = require('./lib/timelineBuilder');
const { generateCSV } = require('./lib/csvExport');
const rateLimiter = require('./lib/rateLimiter');
const resultCache = require('./lib/resultCache');
const proxyManager = require('./lib/proxyManager');
const aggregator = require('./lib/aggregator');
const configManager = require('./lib/configManager');
const { extractLeads } = require('./lib/crawler');
const db = require('./lib/db');
const auditLog = require('./lib/auditLog');
const auth = require('./lib/auth');
const engineHealth = require('./lib/engineHealth');
const triage = require('./lib/triage');
const batchScanner = require('./lib/batchScanner');
const { generateHTMLReport, SECTION_REGISTRY } = require('./lib/reportPreview');
const { REPORT_SECTION_REGISTRY } = require('./lib/reportGenerator');
const multerUpload = require('multer');

const { executePipeline, runEngineStages, runCorrelationStage, runAIStage, finalizePipelineSession, initDependencies: initPipelineDeps, engineHealth: pipelineHealth } = require('./lib/pipelineExecutor');
const { ScanContext } = require('./lib/scanContext');
const { SCAN_PROFILES, getPipelineSummary } = require('./lib/stageRegistry');

let cryptoTraceSearch, urlAnalyzerSearch, fileHashSearch, passiveDNSSearch, smtpProbeSearch, carrierLookupSearch;
let phishTankSearch, gitlabSecretsSearch, wigleSearch, metaExtractorSearch, macLookupSearch;
try { ({ cryptoTraceSearch } = require('./lib/engines/cryptoTrace')); } catch(e) { cryptoTraceSearch = async () => []; }
try { ({ urlAnalyzerSearch } = require('./lib/engines/urlAnalyzer')); } catch(e) { urlAnalyzerSearch = async () => []; }
try { ({ fileHashSearch } = require('./lib/engines/fileHashLookup')); } catch(e) { fileHashSearch = async () => []; }
try { ({ passiveDNSSearch } = require('./lib/engines/passiveDNS')); } catch(e) { passiveDNSSearch = async () => []; }
try { ({ smtpProbeSearch } = require('./lib/engines/smtpProbe')); } catch(e) { smtpProbeSearch = async () => []; }
try { ({ carrierLookupSearch } = require('./lib/engines/carrierLookup')); } catch(e) { carrierLookupSearch = async () => []; }
try { ({ phishTankSearch } = require('./lib/engines/phishTank')); } catch(e) { phishTankSearch = async () => []; }
try { ({ gitlabSecretsSearch } = require('./lib/engines/gitlabSecrets')); } catch(e) { gitlabSecretsSearch = async () => []; }
try { ({ wigleSearch } = require('./lib/engines/wigle')); } catch(e) { wigleSearch = async () => []; }
try { ({ metaExtractorSearch } = require('./lib/engines/metaExtractor')); } catch(e) { metaExtractorSearch = async () => []; }
try { ({ macLookupSearch } = require('./lib/engines/macLookup')); } catch(e) { macLookupSearch = async () => []; }

let buildEntityGraph, toVisualization, findAttackPaths, getPivotSuggestions, diffGraphs, getTemporalAnalysis;
try { ({ buildEntityGraph, toVisualization, findAttackPaths, getPivotSuggestions, diffGraphs, getTemporalAnalysis } = require('./lib/entityGraph')); } catch(e) { buildEntityGraph = () => ({ nodes: [], edges: [] }); toVisualization = (g) => g; findAttackPaths = () => []; getPivotSuggestions = () => []; diffGraphs = () => ({}); getTemporalAnalysis = () => ({}); }
let alertManager;
try { alertManager = require('./lib/alertManager'); } catch(e) { alertManager = { loadAlertRules: () => [], createRule: () => ({}), updateRule: () => ({}), deleteRule: () => false, toggleRule: () => ({}), evaluateAlerts: () => [], executeActions: async () => {}, getAlertHistory: () => [] }; }
let scanDiff;
try { scanDiff = require('./lib/scanDiff'); } catch(e) { scanDiff = { diffSessions: () => ({ added: [], removed: [], modified: [], summary: {} }), generateDiffReport: () => '' }; }
let continuousMonitor;
try { continuousMonitor = require('./lib/continuousMonitor'); } catch(e) { continuousMonitor = { startMonitor: () => ({}), stopMonitor: () => false, getMonitors: () => [], runDeltaScan: async () => ({}) }; }

const app = express();
const PORT = process.env.PORT || 3000;

const compression = require('compression');
app.use(compression({
    threshold: 512,
    filter: (req, res) => {
        if (res.getHeader('Content-Type') === 'text/event-stream') return false;
        return compression.filter(req, res);
    },
}));
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
    maxAge: '5m',
    etag: true,
    setHeaders(res, filePath) {
        if (filePath.endsWith('.html')) res.set('Cache-Control', 'public, max-age=60');
        if (filePath.endsWith('.js') || filePath.endsWith('.css')) res.set('Cache-Control', 'public, max-age=300');
    }
}));

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/api/settings', (req, res) => {
    const config = configManager.getFullConfig();
    const masked = {};
    for (const [k, v] of Object.entries(config)) {
        masked[k] = {
            ...v,
            key: v.key ? maskKey(v.key) : '',
            secret: v.secret ? maskKey(v.secret) : '',
            hasKey: !!v.key,
            hasSecret: !!v.secret,
        };
    }
    res.json(masked);
});

app.post('/api/settings', (req, res) => {
    const updates = req.body;
    if (!updates || typeof updates !== 'object') {
        return res.status(400).json({ error: 'Invalid config' });
    }

    const current = configManager.loadConfig();

    for (const [service, values] of Object.entries(updates)) {
        if (current[service]) {
            if (values.key !== undefined && !values.key.includes('•')) {
                current[service].key = values.key;
            }
            if (values.secret !== undefined && !values.secret.includes('•')) {
                current[service].secret = values.secret;
            }
            if (values.enabled !== undefined) {
                current[service].enabled = values.enabled;
            }
        }
    }

    configManager.saveConfig(current);
    res.json({ success: true, message: 'Settings saved successfully' });
});

function maskKey(key) {
    if (!key || key.length < 8) return '•'.repeat(key.length || 4);
    return key.substring(0, 4) + '•'.repeat(key.length - 8) + key.substring(key.length - 4);
}

app.get('/api/ai/config', (req, res) => {
    res.json(loadAIConfig());
});

app.post('/api/ai/config', (req, res) => {
    const allowed = [
        'ollamaUrl', 'model', 'orchestrationModel', 'analysisModel',
        'enabled', 'orchestration', 'preSelection', 'progressiveInsights',
        'fpFiltering', 'attackPath', 'maxAIWaves',
        'provider', 'claudeApiKey', 'claudeModel', 'deepCorrelation',
    ];
    const updates = {};
    for (const k of allowed) {
        if (req.body[k] !== undefined) updates[k] = req.body[k];
    }
    const saved = saveAIConfig(updates);
    res.json({ success: true, config: saved });
});

app.get('/api/ollama/models', async (req, res) => {
    const url = req.query.url;
    try {
        const models = await ollamaGetModels(url);
        res.json({ ok: true, models });
    } catch (e) {
        res.json({ ok: false, error: e.message, models: [] });
    }
});

app.post('/api/ollama/models', async (req, res) => {
    const url = req.body?.url;
    try {
        const models = await ollamaGetModels(url);
        res.json({ ok: true, models });
    } catch (e) {
        res.json({ ok: false, error: e.message, models: [] });
    }
});

app.post('/api/ollama/test', async (req, res) => {
    const { url } = req.body;
    const result = await ollamaTest(url);
    res.json(result);
});

app.post('/api/ai/claude/test', async (req, res) => {
    const { apiKey, model } = req.body;
    if (!apiKey) return res.json({ ok: false, error: 'No API key provided' });
    try {
        const axios = require('axios');
        const r = await axios.post('https://api.anthropic.com/v1/messages', {
            model: model || 'claude-sonnet-4-6',
            max_tokens: 32,
            messages: [{ role: 'user', content: 'Reply with OK' }],
        }, {
            headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
            timeout: 15000,
        });
        const text = r.data?.content?.[0]?.text || '';
        res.json({ ok: true, model: r.data?.model || model, response: text });
    } catch (e) {
        const msg = e.response?.data?.error?.message || e.message || 'Connection failed';
        res.json({ ok: false, error: msg });
    }
});

app.post('/api/ai/chat', async (req, res) => {
    const { sessionId, message, history = [] } = req.body;
    if (!message || !sessionId) return res.status(400).json({ error: 'sessionId and message required' });

    let session = aggregator.getSession(sessionId);
    if (!session) {
        try {
            const histDir = path.join(__dirname, 'scan_history');
            const histFile = path.join(histDir, `${sessionId}.json`);
            if (fs.existsSync(histFile)) session = JSON.parse(fs.readFileSync(histFile, 'utf8'));
        } catch (_) { }
    }
    if (!session) return res.status(404).json({ error: 'Session not found' });

    const aiConfig = loadAIConfig();
    if (!aiConfig.enabled) return res.status(400).json({ error: 'AI is not enabled. Enable it in Settings → AI.' });

    try {
        const response = await chatWithResults(
            aiConfig, session.results || [], session.query || '', session.type || '', message, history
        );
        if (!response) return res.status(500).json({ error: 'AI returned empty response' });
        res.json({ response, timestamp: new Date().toISOString() });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

const TIMEOUTS_FILE = path.join(__dirname, 'config', 'timeouts.json');
let _timeoutsCache = null, _timeoutsCacheTime = 0;
function loadTimeouts() {
    if (_timeoutsCache && Date.now() - _timeoutsCacheTime < 30000) return _timeoutsCache;
    try { _timeoutsCache = JSON.parse(fs.readFileSync(TIMEOUTS_FILE, 'utf8')); } catch { _timeoutsCache = {}; }
    _timeoutsCacheTime = Date.now();
    return _timeoutsCache;
}
function saveTimeouts(data) { fs.writeFileSync(TIMEOUTS_FILE, JSON.stringify(data, null, 2)); _timeoutsCache = data; _timeoutsCacheTime = Date.now(); }

app.get('/api/engines/timeouts', (req, res) => {
    const overrides = loadTimeouts();
    const TIERS = { FAST: 30000, MEDIUM: 60000, SLOW: 180000, CLI: 300000 };
    const engines = [
        { name: 'WHOIS', types: ['domain'], defaultTier: 'FAST' },
        { name: 'DNS', types: ['domain'], defaultTier: 'FAST' },
        { name: 'Google', types: ['name','company','domain','email','phone'], defaultTier: 'SLOW' },
        { name: 'PhoneLookup', types: ['phone'], defaultTier: 'FAST' },
        { name: 'WebScraper', types: ['domain','company','name'], defaultTier: 'SLOW' },
        { name: 'BreachDetector', types: ['email','domain','name','company','phone'], defaultTier: 'SLOW' },
        { name: 'SubdomainEnum', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'TechDetect', types: ['domain'], defaultTier: 'FAST' },
        { name: 'IPGeo', types: ['domain','ip'], defaultTier: 'FAST' },
        { name: 'DeepDork', types: ['domain','company','email','name','phone'], defaultTier: 'SLOW' },
        { name: 'Censys', types: ['domain'], defaultTier: 'FAST' },
        { name: 'Shodan', types: ['domain'], defaultTier: 'FAST' },
        { name: 'DuckDuckGo', types: ['domain','email','name','company','phone'], defaultTier: 'SLOW' },
        { name: 'Telegram', types: ['domain','email','name','company','phone'], defaultTier: 'MEDIUM' },
        { name: 'DarkWeb', types: ['domain','email','name','company','phone'], defaultTier: 'SLOW' },
        { name: 'WhatsMyName', types: ['name','email','company','domain'], defaultTier: 'MEDIUM' },
        { name: 'EmailProbe', types: ['email','phone'], defaultTier: 'MEDIUM' },
        { name: 'CertTransparency', types: ['domain','company'], defaultTier: 'FAST' },
        { name: 'PasteMonitor', types: ['email','domain','name','company'], defaultTier: 'MEDIUM' },
        { name: 'CVEMap', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'Blackbird', types: ['name','email','company'], defaultTier: 'MEDIUM' },
        { name: 'ThreatFeed', types: ['domain'], defaultTier: 'FAST' },
        { name: 'GitHubDeep', types: ['domain','email','company'], defaultTier: 'MEDIUM' },
        { name: 'WHOISHistory', types: ['domain'], defaultTier: 'FAST' },
        { name: 'DomainSimilarity', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'ASNMapper', types: ['domain'], defaultTier: 'FAST' },
        { name: 'Wayback', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'DNSSecurity', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'HIBP', types: ['email'], defaultTier: 'FAST' },
        { name: 'SSLAnalyzer', types: ['domain'], defaultTier: 'FAST' },
        { name: 'NmapScan', types: ['domain','ip'], defaultTier: 'CLI' },
        { name: 'WAFDetect', types: ['domain'], defaultTier: 'FAST' },
        { name: 'Nikto', types: ['domain','ip'], defaultTier: 'CLI' },
        { name: 'SQLMap', types: ['domain'], defaultTier: 'CLI' },
        { name: 'ZAPScan', types: ['domain'], defaultTier: 'CLI' },
        { name: 'Subfinder', types: ['domain'], defaultTier: 'MEDIUM' },
        { name: 'HTTPX', types: ['domain','ip'], defaultTier: 'MEDIUM' },
        { name: 'Nuclei', types: ['domain','ip'], defaultTier: 'CLI' },
        { name: 'Katana', types: ['domain'], defaultTier: 'CLI' },
        { name: 'CloudEnum', types: ['domain', 'company', 'name'], defaultTier: 'FAST' },
        { name: 'WebScreenshot', types: ['domain', 'url'], defaultTier: 'MEDIUM' },
        { name: 'SecretScanner', types: ['domain', 'url'], defaultTier: 'MEDIUM' },
        { name: 'CryptoTrace', types: ['crypto'], defaultTier: 'FAST' },
        { name: 'URLAnalyzer', types: ['url', 'domain'], defaultTier: 'MEDIUM' },
        { name: 'FileHash', types: ['hash'], defaultTier: 'FAST' },
        { name: 'PassiveDNS', types: ['domain', 'ip'], defaultTier: 'MEDIUM' },
        { name: 'SMTPProbe', types: ['email'], defaultTier: 'MEDIUM' },
        { name: 'CarrierLookup', types: ['phone'], defaultTier: 'FAST' },
        { name: 'PhishTank', types: ['domain', 'url'], defaultTier: 'FAST' },
        { name: 'GitLabSecrets', types: ['domain', 'email', 'company'], defaultTier: 'MEDIUM' },
        { name: 'WiGLE', types: ['ip', 'mac'], defaultTier: 'FAST' },
        { name: 'MetaExtractor', types: ['domain', 'url'], defaultTier: 'MEDIUM' },
        { name: 'MACLookup', types: ['mac'], defaultTier: 'FAST' },
    ];
    res.json({
        tiers: TIERS,
        engines: engines.map(e => ({
            ...e,
            defaultMs: TIERS[e.defaultTier],
            customMs: overrides[e.name] || null,
            effectiveMs: overrides[e.name] || TIERS[e.defaultTier],
        })),
    });
});

app.post('/api/engines/timeouts', (req, res) => {
    const { overrides } = req.body;
    if (!overrides || typeof overrides !== 'object') return res.status(400).json({ error: 'Invalid data' });
    saveTimeouts(overrides);
    res.json({ success: true, message: 'Timeout overrides saved' });
});

const INTEGRATIONS_FILE = path.join(__dirname, 'config', 'integrations.json');
let _integrationsCache = null, _integrationsCacheTime = 0;
function loadIntegrations() {
    if (_integrationsCache && Date.now() - _integrationsCacheTime < 30000) return _integrationsCache;
    try { _integrationsCache = JSON.parse(fs.readFileSync(INTEGRATIONS_FILE, 'utf8')); } catch { _integrationsCache = { tools: [] }; }
    _integrationsCacheTime = Date.now();
    return _integrationsCache;
}
function saveIntegrations(data) { fs.writeFileSync(INTEGRATIONS_FILE, JSON.stringify(data, null, 2)); _integrationsCache = data; _integrationsCacheTime = Date.now(); }

app.get('/api/integrations', (req, res) => {
    const data = loadIntegrations();
    const { execSync } = require('child_process');
    const checkInstalled = (cmd) => { try { execSync(`which ${cmd} 2>/dev/null`); return true; } catch { return false; } };
    const builtInTools = [
        { name: 'nmap', command: 'nmap', source: 'brew', installCmd: 'brew install nmap', description: 'Network scanner & port detection' },
        { name: 'nikto', command: 'nikto', source: 'brew', installCmd: 'brew install nikto', description: 'Web server vulnerability scanner' },
        { name: 'nuclei', command: 'nuclei', source: 'go', installCmd: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest', description: 'Template-based vulnerability scanner' },
        { name: 'subfinder', command: 'subfinder', source: 'go', installCmd: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest', description: 'Passive subdomain discovery' },
        { name: 'httpx', command: 'httpx', source: 'go', installCmd: 'go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest', description: 'HTTP probe & technology detection' },
        { name: 'katana', command: 'katana', source: 'go', installCmd: 'go install -v github.com/projectdiscovery/katana/cmd/katana@latest', description: 'Web crawler for endpoint discovery' },
        { name: 'sqlmap', command: 'sqlmap', source: 'pip3', installCmd: 'pip3 install sqlmap', description: 'SQL injection detection & exploitation' },
    ];
    const allTools = [
        ...builtInTools.map(t => ({ ...t, builtIn: true, installed: checkInstalled(t.command) })),
        ...data.tools.map(t => ({ ...t, builtIn: false, installed: checkInstalled(t.command) })),
    ];
    res.json({ tools: allTools });
});

app.post('/api/integrations/install', async (req, res) => {
    const { name, command, source, installCmd, description } = req.body;
    if (!installCmd) return res.status(400).json({ error: 'Install command required' });
    try {
        const { execSync } = require('child_process');
        execSync(installCmd, { timeout: 120000, stdio: 'pipe' });
        if (name && command) {
            const data = loadIntegrations();
            const existing = data.tools.findIndex(t => t.name === name);
            const tool = { name, command, source: source || 'custom', installCmd, description: description || '', addedAt: new Date().toISOString() };
            if (existing >= 0) data.tools[existing] = tool;
            else data.tools.push(tool);
            saveIntegrations(data);
        }
        res.json({ success: true, message: `${name || 'Tool'} installed successfully` });
    } catch (e) {
        res.status(500).json({ error: `Install failed: ${e.message}` });
    }
});

app.delete('/api/integrations/:name', (req, res) => {
    const data = loadIntegrations();
    data.tools = data.tools.filter(t => t.name !== req.params.name);
    saveIntegrations(data);
    res.json({ success: true });
});

app.post('/api/search/stream', async (req, res) => {
    const { query, type } = req.body;
    if (!query || !type) return res.status(400).json({ error: 'Missing query or type' });

    const validTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip', 'crypto', 'url', 'hash', 'mac'];
    if (!validTypes.includes(type)) return res.status(400).json({ error: 'Invalid type' });

    auditLog.log('scan_started', { query, queryType: type, ip: req.ip }, req.headers['x-user-id'] || 'admin');

    const skipCache = req.body.skipCache === true;
    const cached = !skipCache ? resultCache.get(query, type) : null;
    if (cached) {
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        res.flushHeaders();
        const send = (evt, data) => { res.write(`event: ${evt}\ndata: ${JSON.stringify(data)}\n\n`); };
        send('init', { sessionId: cached.session.id, query, type, engineCount: 0, engines: [], timestamp: ts(), cached: true });
        send('log', { level: 'info', message: `⚡ Serving cached results (cached ${new Date(cached.timestamp).toLocaleString()})`, timestamp: ts() });
        send('complete', cached.session);
        return res.end();
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (res.socket) { res.socket.setNoDelay(true); res.socket.setTimeout(0); }
    res.flushHeaders();

    let clientDisconnected = false;
    // Use res.on('close') not req.on('close') — for POST requests, req 'close' fires
    // immediately after the body is consumed (Node.js v25+), killing the SSE stream.
    res.on('close', () => { clientDisconnected = true; });
    res.on('error', () => { clientDisconnected = true; });

    const send = (evt, data) => {
        if (res.writableEnded || clientDisconnected) return;
        try {
            const json = JSON.stringify(data);
            res.write(`event: ${evt}\ndata: ${json}\n\n`);
        } catch (e) {
            if (e.code === 'ERR_STREAM_WRITE_AFTER_END' || e.code === 'ERR_STREAM_DESTROYED' || e.message?.includes('write after end')) {
                clientDisconnected = true;
            } else {
                console.error(`[SSE send error] event=${evt}:`, e.message);
            }
        }
    };

    const sessionId = aggregator.createSession(query, type);
    const profileId = req.body.profileId || 'full';

    send('log', { level: 'info', message: `🔍 Initializing staged pipeline scan for "${query}" (${type})`, timestamp: ts() });
    send('log', { level: 'info', message: `📋 Scan profile: ${profileId.toUpperCase()}`, timestamp: ts() });
    console.log(`\n[${sessionId}] Pipeline scan: "${query}" (${type}) — profile: ${profileId}`);

    setBruteForceProgress((level, msg) => {
        try { send('log', { level: level === 'success' ? 'success' : level === 'warning' ? 'warning' : level === 'error' ? 'error' : 'detail', message: msg, engine: 'BruteForce', timestamp: ts() }); } catch (e) { /* SSE closed */ }
    });

    let session;
    try {
        session = await executePipeline(query, type, {
            profileId,
            engineFnMap: ENGINE_FN_MAP,
            send,
            aggregator,
            sessionId,
            resultCache,
        });
        session.id = sessionId;
    } catch (pipelineErr) {
        console.error(`Pipeline execution error: ${pipelineErr.message}`);
        send('log', { level: 'error', message: `❌ Pipeline error: ${pipelineErr.message}`, timestamp: ts() });
        // Fallback: finalize whatever the aggregator has
        session = aggregator.finalize(sessionId);
        if (!session.threatScore) session.threatScore = { score: 0, riskLevel: 'LOW', factors: [], recommendations: [] };
    }

    try {
    // Pipeline already handled all post-processing (dedup, correlations, threat score,
    // IOCs, MITRE, timeline, AI analysis). Just log completion summary.

    try {
        const previousSession = db.getPreviousReport(query, type);
        if (previousSession) {
            const diff = scanDiff.diffSessions(session, previousSession);
            session._diff = diff;
            send('log', { level: 'info', message: `Scan Diff: +${diff.added?.length || 0} new, -${diff.removed?.length || 0} removed, score change: ${diff.scoreChange || 0}`, timestamp: ts() });
        }
        const triggeredAlerts = alertManager.evaluateAlerts(session, db.getPreviousReport(query, type));
        if (triggeredAlerts.length > 0) {
            send('log', { level: 'warning', message: `${triggeredAlerts.length} alert(s) triggered`, timestamp: ts() });
            alertManager.executeActions(triggeredAlerts, session).catch(() => {});
        }
    } catch (e) { /* non-critical */ }

    resultCache.set(query, type, session);

    send('log', { level: 'info', message: ``, timestamp: ts() });

    send('log', { level: 'info', message: `DEEP SCAN COMPLETE — Intelligence Summary`, timestamp: ts() });

    send('log', { level: 'info', message: `   Total Results: ${session.results.length}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Emails Found: ${session.summary?.emails?.length || 0}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Breaches: ${session.summary?.breaches?.length || 0}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Subdomains: ${session.summary?.subdomains?.length || 0}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Technologies: ${session.summary?.technologies?.length || 0}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Social Profiles: ${session.summary?.socialProfiles?.length || 0}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Threat Score: ${session.threatScore?.score || 0}/100 (${session.threatScore?.riskLevel || 'LOW'})`, timestamp: ts() });

    if ((session.threatScore?.score || 0) >= 40) {
        send('log', { level: 'warning', message: `ELEVATED THREAT LEVEL DETECTED`, timestamp: ts() });
    }

    } catch (postErr) {
        console.error(`Post-processing error (scan will still be saved): ${postErr.message}`);
        send('log', { level: 'error', message: `Post-processing error: ${postErr.message}`, timestamp: ts() });
        if (!session.threatScore) session.threatScore = { score: 0, riskLevel: 'LOW', factors: [], recommendations: [] };
    }

    db.saveReport(session); // Save to persistent disk — ALWAYS runs

    send('complete', session);
    console.log(`  Done: ${session.results.length} results, threat: ${session.threatScore?.score || 0}/100\n`);
    res.end();
});

const crawlerSessions = new Map();

app.post('/api/crawler/stop', (req, res) => {
    const { sessionId } = req.body;
    if (sessionId && crawlerSessions.has(sessionId)) {
        // Only stop the OSINT wave loop, so it can gracefully fall back to Brute-Force if applicable
        crawlerSessions.get(sessionId).stopOsint = true;
        console.log(`Crawler OSINT stop requested for session ${sessionId}`);
        res.json({ success: true, message: 'OSINT crawler stopped; proceeding to next phase.' });
    } else {
        // Stop all
        for (const [, s] of crawlerSessions) {
            s.stopOsint = true;
            s.stop = true; // Hard stop everything just to be safe if no sessionId provided
        }
        res.json({ success: true, message: 'All crawlers stopped' });
    }
});

app.post('/api/search/crawl', async (req, res) => {
    const { query, type, maxWaves = 0 } = req.body;
    if (!query || !type) return res.status(400).json({ error: 'Missing query or type' });

    const validTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip', 'crypto', 'url', 'hash', 'mac'];
    if (!validTypes.includes(type)) return res.status(400).json({ error: 'Invalid type' });

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (res.socket) { res.socket.setNoDelay(true); res.socket.setTimeout(0); }
    res.flushHeaders();

    let clientDisconnected = false;
    // Use res.on('close') not req.on('close') — for POST requests, req 'close' fires
    // immediately after the body is consumed (Node.js v25+), killing the SSE stream.
    res.on('close', () => { clientDisconnected = true; clearInterval(heartbeat); });
    res.on('error', () => { clientDisconnected = true; clearInterval(heartbeat); });

    // SSE heartbeat keeps connection alive and flushes buffered data
    const heartbeat = setInterval(() => {
        if (!res.writableEnded && !clientDisconnected) {
            try { res.write(': heartbeat\n\n'); } catch { clientDisconnected = true; }
        } else {
            clearInterval(heartbeat);
        }
    }, 5000);

    const send = (evt, data) => {
        if (res.writableEnded || clientDisconnected) return;
        try {
            const json = JSON.stringify(data);
            res.write(`event: ${evt}\ndata: ${json}\n\n`);
        } catch (e) {
            if (e.code === 'ERR_STREAM_WRITE_AFTER_END' || e.code === 'ERR_STREAM_DESTROYED' || e.message?.includes('write after end')) {
                clientDisconnected = true;
            } else {
                console.error(`[SSE send error] event=${evt}:`, e.message);
            }
        }
    };

    const sessionId = aggregator.createSession(query, type);
    const aiConfig = loadAIConfig();
    const useAI = aiConfig.enabled && aiConfig.orchestration && aiConfig.model;
    const maxAIWaves = aiConfig.maxAIWaves || 5;
    const crawlInsightHistory = [];
    let crawlLastInsightTime = 0;

    const ctx = new ScanContext(query, type);
    // progress.total set after we know stage count
    const progress = { completed: 0, total: 0 /* set below after pipeline summary */ };

    const crawlState = { stop: false, stopOsint: false, seenQueries: new Set(), wave: 0, totalLeadsProcessed: 0 };
    crawlState.seenQueries.add(query.toLowerCase().trim());
    crawlerSessions.set(sessionId, crawlState);

    // Send pipeline init event so the frontend renders the stage flow bar
    const { getPipelineSummary: getCrawlPipelineSummary } = require('./lib/stageRegistry');
    const crawlStages = getCrawlPipelineSummary(type, 'full');
    const crawlTotalEngines = crawlStages.reduce((sum, s) => sum + (s.engineCount || 0), 0);
    progress.total = crawlTotalEngines;
    send('pipeline_init', {
        query, queryType: type, profileId: 'full', crawler: true,
        stages: crawlStages,
        totalEngines: crawlTotalEngines,
        timestamp: ts(),
    });
    send('init', { sessionId, query, type, engineCount: crawlTotalEngines, engines: [], crawler: true, timestamp: ts() });
    send('log', { level: 'system', message: `\u{1F577} CRAWLER MODE ACTIVATED — Staged Pipeline`, timestamp: ts() });
    send('log', { level: 'info', message: `\u{1F50D} Target: "${query}" (${type})`, timestamp: ts() });
    send('log', { level: 'info', message: maxWaves > 0 ? `\u{1F30A} Max Waves: ${maxWaves}` : `♾ Will run continuously until stopped`, timestamp: ts() });
    send('log', { level: 'info', message: `\u{1F4CA} Data flows between stages — discoveries feed next engines`, timestamp: ts() });

    console.log(`\n\u{1F577} [${sessionId}] CRAWLER (Pipeline): "${query}" (${type})`);

    let queue = [{ query, type, reason: 'Initial target' }];

    while (!crawlState.stop && !crawlState.stopOsint && queue.length > 0) {
        if (maxWaves > 0 && crawlState.wave >= maxWaves) {
            send('log', { level: 'warning', message: `\u{1F6D1} Reached Max Waves limit (${maxWaves}). Stopping OSINT crawl.`, timestamp: ts() });
            break;
        }

        crawlState.wave++;
        const wave = crawlState.wave;
        const waveTargets = queue.splice(0, 5);

        send('wave_start', { wave, targets: waveTargets.length, totalQueued: queue.length, timestamp: ts() });
        send('log', { level: 'system', message: ``, timestamp: ts() });

        send('log', { level: 'system', message: `\u{1F30A} WAVE ${wave} — ${waveTargets.length} target(s) [STAGED PIPELINE]`, timestamp: ts() });

        console.log(`  Wave ${wave}: ${waveTargets.length} target(s) — pipeline staged`);

        const waveResultsBefore = ctx.allResults.length;

        for (const target of waveTargets) {
            if (crawlState.stop || crawlState.stopOsint) break;

            send('log', { level: 'info', message: `\u{1F3AF} Pipeline scan: "${target.query}" (${target.type}) — ${target.reason}`, timestamp: ts() });
            send('log', { level: 'info', message: `   Context: ${ctx.subdomains.size} subs, ${ctx.ips.size} IPs, ${ctx.emails.size} emails, ${ctx.liveUrls.size} URLs`, timestamp: ts() });

            // Wave 1: full profile (all stages including enumerate/BF at stage 3.5)
            // Wave 2+: quick profile (recon + enrich + correlate)
            await runEngineStages(target.query, target.type, ctx, {
                profileId: wave === 1 ? 'full' : 'quick',
                engineFnMap: ENGINE_FN_MAP,
                send,
                aggregator,
                sessionId,
                progress,
                stagePrefix: `w${wave}`,
            });

            crawlState.totalLeadsProcessed++;

            // Progressive AI insight after each target
            if (aiConfig.enabled && aiConfig.progressiveInsights && ctx.allResults.length > waveResultsBefore) {
                const now = Date.now();
                if (now - crawlLastInsightTime > INSIGHT_COOLDOWN) {
                    crawlLastInsightTime = now;
                    const recentResults = ctx.allResults.slice(-20);
                    setImmediate(async () => {
                        try {
                            const insight = await quickStreamInsight(aiConfig, 'Pipeline', recentResults, {
                                query: target.query, queryType: target.type, previousInsights: crawlInsightHistory,
                            });
                            if (insight) {
                                crawlInsightHistory.push(insight.insight);
                                send('ai_stream_insight', { engine: 'Pipeline', ...insight, timestamp: ts() });
                                send('log', { level: insight.severity === 'CRITICAL' || insight.severity === 'HIGH' ? 'warning' : 'detail', message: `💡 AI: ${insight.insight}`, timestamp: ts() });
                            }
                        } catch (e) { /* non-critical */ }
                    });
                }
            }

            if (waveTargets.length > 1) await new Promise(r => setTimeout(r, 1000));
        }

        if (crawlState.stop || crawlState.stopOsint) break;

        const waveNewResults = ctx.allResults.length - waveResultsBefore;
        const currentTotal = ctx.allResults.length;
        send('context_update', ctx.getContextStats());

        const MAX_RESULTS = 5000;
        if (ctx.allResults.length > MAX_RESULTS) {
            const removed = ctx.allResults.length - MAX_RESULTS;
            ctx.allResults = ctx.allResults.slice(-MAX_RESULTS);
            send('log', { level: 'warning', message: `Memory safety: trimmed ${removed} oldest results (keeping ${MAX_RESULTS})`, timestamp: ts() });
        }

        if (useAI && wave >= 1 && crawlState.wave < maxAIWaves) {
            send('log', { level: 'system', message: ``, timestamp: ts() });
            send('log', { level: 'system', message: `\u{1F916} Consulting AI for correlation and next steps...`, timestamp: ts() });

            let aiResult = null;
            try {
                aiResult = await correlateAndPlan(aiConfig, ctx.allResults, query, type, wave, crawlState.seenQueries);

                if (aiResult.insights.length > 0) {
                    send('log', { level: 'warning', message: `\u{1F50D} AI Insights (${aiResult.insights.length}):`, timestamp: ts() });
                    aiResult.insights.forEach(insight => {
                        send('log', { level: 'detail', message: `   💡 ${insight}`, timestamp: ts() });
                    });
                }
                if (aiResult.summary) {
                    send('log', { level: 'info', message: `📋 AI Assessment [${aiResult.riskLevel}]: ${aiResult.summary}`, timestamp: ts() });
                }

                const aiInsightResults = aiResult.insights.map(insight => ({
                    source: 'AI-Orchestrator', type: 'ai_correlation_insight', confidence: 0.9,
                    data: { insight, wave, riskLevel: aiResult.riskLevel, summary: aiResult.summary,
                        severity: aiResult.riskLevel === 'CRITICAL' ? 'CRITICAL' : aiResult.riskLevel === 'HIGH' ? 'HIGH' : 'MEDIUM' }
                }));
                if (aiInsightResults.length > 0) {
                    aggregator.addResults(sessionId, aiInsightResults);
                    ctx.allResults.push(...aiInsightResults);
                }

                send('ai_analysis', {
                    wave, insights: aiResult.insights, summary: aiResult.summary,
                    riskLevel: aiResult.riskLevel, nextTargets: aiResult.nextTargets,
                    recommendEngines: aiResult.recommendEngines, isDone: aiResult.isDone, timestamp: ts(),
                });

                if (aiResult.isDone) {
                    send('log', { level: 'success', message: `✅ AI determined investigation is complete — stopping crawler`, timestamp: ts() });
                    send('wave_complete', { wave, resultsThisWave: waveNewResults, totalResults: currentTotal, newLeadsFound: 0, queueSize: 0, timestamp: ts() });
                    break;
                }

                const aiTargets = aiResult.nextTargets.filter(t => {
                    const k = t.query.toLowerCase().trim();
                    if (crawlState.seenQueries.has(k)) return false;
                    crawlState.seenQueries.add(k);
                    return true;
                });

                if (aiTargets.length > 0) {
                    send('log', { level: 'system', message: `\u{1F916} AI queued ${aiTargets.length} new target(s):`, timestamp: ts() });
                    aiTargets.forEach(t => {
                        send('log', { level: 'detail', message: `   → [${t.priority}] "${t.query}" (${t.type}) — ${t.reason}`, timestamp: ts() });
                    });
                    const highPri = aiTargets.filter(t => t.priority === 'HIGH');
                    const rest = aiTargets.filter(t => t.priority !== 'HIGH');
                    queue.unshift(...highPri);
                    queue.push(...rest);
                }

                send('wave_complete', { wave, resultsThisWave: waveNewResults, totalResults: currentTotal, newLeadsFound: aiTargets.length, queueSize: queue.length, timestamp: ts() });

                if (aiTargets.length === 0 && queue.length === 0) {
                    send('log', { level: 'warning', message: `📭 AI found no new targets to investigate`, timestamp: ts() });
                    break;
                }
            } catch (aiErr) {
                send('log', { level: 'error', message: `⚠️ AI orchestration error: ${aiErr.message} — falling back to standard lead extraction`, timestamp: ts() });
                aiResult = null;
            }

            if (aiResult) {
                console.log(`    → Wave ${wave}: AI orchestrated, ${aiResult.nextTargets.length} new targets`);
                await new Promise(r => setTimeout(r, 1500));
                continue;
            }
        }

        const waveSlice = ctx.allResults.slice(waveResultsBefore);
        const newLeads = extractLeads(waveSlice, query, type);
        const uniqueNewLeads = newLeads.filter(l => {
            const k = l.query.toLowerCase().trim();
            if (crawlState.seenQueries.has(k)) return false;
            crawlState.seenQueries.add(k);
            return true;
        });

        send('wave_complete', {
            wave, resultsThisWave: waveNewResults, totalResults: currentTotal,
            newLeadsFound: uniqueNewLeads.length,
            queueSize: queue.length + uniqueNewLeads.length, timestamp: ts(),
        });

        send('log', { level: 'info', message: `📊 Wave ${wave} complete: ${waveNewResults} new results, ${currentTotal} total`, timestamp: ts() });

        if (uniqueNewLeads.length > 0) {
            send('log', { level: 'system', message: `🔗 ${uniqueNewLeads.length} new lead(s) discovered:`, timestamp: ts() });
            uniqueNewLeads.forEach(l => {
                send('log', { level: 'detail', message: `   → ${l.query} (${l.type}) — ${l.reason}`, timestamp: ts() });
            });
            queue.push(...uniqueNewLeads);
        } else {
            send('log', { level: 'warning', message: `📭 No new leads found — crawler will stop`, timestamp: ts() });
            break;
        }

        console.log(`    → ${waveNewResults} results, ${uniqueNewLeads.length} new leads`);
        await new Promise(r => setTimeout(r, 2000));
    }

    // NOTE: Brute-Force now runs inside the pipeline at Stage 3.5 (Enumerate).
    // After BF, stages 4-6 (Vuln, Intel, Social) naturally enrich BF discoveries.
    // No separate dedicated BF Phase needed — the pipeline handles it.

    send('log', { level: 'system', message: ``, timestamp: ts() });

    send('log', { level: 'system', message: `🧠 POST-CRAWL: Correlation & AI Analysis`, timestamp: ts() });

    send('log', { level: 'info', message: `   Total accumulated: ${ctx.allResults.length} results, ${ctx.subdomains.size} subs, ${ctx.ips.size} IPs, ${ctx.emails.size} emails`, timestamp: ts() });

    let session = ctx.toSession();
    session.id = sessionId;

    session = await runCorrelationStage(ctx, session, { send });
    session = await runAIStage(ctx, session, { send });
    session = finalizePipelineSession(ctx, session, { send, resultCache });

    // Completion Summary
    send('log', { level: 'system', message: ``, timestamp: ts() });

    send('log', { level: 'system', message: `\u{1F577} CRAWLER COMPLETE — Staged Pipeline`, timestamp: ts() });

    send('log', { level: 'info', message: `   Waves: ${crawlState.wave}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Targets Scanned: ${crawlState.totalLeadsProcessed}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Total Results: ${session.results.length}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Subdomains: ${ctx.subdomains.size}  |  IPs: ${ctx.ips.size}  |  Emails: ${ctx.emails.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Live URLs: ${ctx.liveUrls.size}  |  Technologies: ${ctx.technologies.size}  |  CVEs: ${ctx.cveIds.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Unique Queries: ${crawlState.seenQueries.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Threat Score: ${session.threatScore?.score || 0}/100 (${session.threatScore?.riskLevel || 'LOW'})`, timestamp: ts() });
    send('log', { level: 'info', message: `   Pipeline Stages: ${ctx.stageTimings.size}  |  Duration: ${((Date.now() - ctx.startTime) / 1000).toFixed(1)}s`, timestamp: ts() });
    send('log', { level: 'info', message: `   Stopped: ${crawlState.stop ? 'By user' : 'No more leads'}`, timestamp: ts() });

    db.saveReport(session);

    send('complete', session);
    crawlerSessions.delete(sessionId);
    console.log(`  \u{1F577} Crawler done: ${crawlState.wave} waves, ${session.results.length} total results, ${ctx.stageTimings.size} pipeline stages\n`);
    res.end();
});

// Legacy endpoint
app.post('/api/search', async (req, res) => {
    const { query, type } = req.body;
    if (!query || !type) return res.status(400).json({ error: 'Missing query or type' });
    const validTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip', 'crypto', 'url', 'hash', 'mac'];
    if (!validTypes.includes(type)) return res.status(400).json({ error: 'Invalid type' });

    const sessionId = aggregator.createSession(query, type);
    const engines = getEnginesForType(type);
    const promises = engines.map(async (engine) => {
        aggregator.updateEngineStatus(sessionId, engine.name, 'running');
        try {
            const results = await engine.fn(query, type);
            aggregator.addResults(sessionId, results);
            aggregator.updateEngineStatus(sessionId, engine.name, 'completed');
        } catch (err) {
            aggregator.updateEngineStatus(sessionId, engine.name, 'error');
        }
    });
    await Promise.all(promises);
    const session = aggregator.finalize(sessionId);
    session.threatScore = calculateThreatScore(session);
    db.saveReport(session); // Save to persistent disk
    res.json(session);
});

app.get('/api/history', async (req, res) => {
    try {
        const history = await db.getReportHistoryAsync();
        res.json(history);
    } catch (err) {
        console.error('Failed to fetch history:', err);
        res.status(500).json({ error: 'Failed to load history' });
    }
});

app.get('/api/history/:filename', (req, res) => {
    db.streamReportToResponse(req.params.filename, res);
});

app.delete('/api/history/:filename', (req, res) => {
    // Read report content first to extract query/type for cache invalidation
    const session = db.getReportContent(req.params.filename);
    const ok = db.deleteReport(req.params.filename);
    if (!ok) return res.status(404).json({ error: 'Report not found' });
    // Also clear from in-memory result cache
    if (session && session.query && session.queryType) {
        resultCache.deleteByQuery(session.query, session.queryType);
    }
    res.json({ success: true });
});

app.get('/api/session/:id', (req, res) => {
    const session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    res.json(session);
});

app.get('/api/sessions', (req, res) => { res.json(aggregator.getAllSessions()); });

app.get('/api/export/:id', async (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    const format = req.query.format || 'json';

    if (format === 'docx') {
        try {
            const { generateReport } = require('./lib/reportGenerator');
            // Load branding if exists
            const reportOptions = {};
            const brandingFile = path.join(__dirname, 'config', 'branding.json');
            try {
                if (fs.existsSync(brandingFile)) {
                    const branding = JSON.parse(fs.readFileSync(brandingFile, 'utf8'));
                    if (branding.logoPath && fs.existsSync(branding.logoPath)) reportOptions.branding = branding;
                }
            } catch {}
            const buffer = await generateReport(session, reportOptions);
            const safeName = session.query.replace(/[^a-zA-Z0-9.-]/g, '_');
            res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
            res.setHeader('Content-Disposition', `attachment; filename=OSINT_Report_${safeName}_${Date.now()}.docx`);
            res.send(buffer);
        } catch (err) {
            console.error('DOCX generation error:', err);
            res.status(500).json({ error: 'Failed to generate report', details: err.message });
        }
    } else if (format === 'csv') {
        const rows = ['Source,Type,Confidence,Severity,Key,URL'];
        session.results.forEach(r => {
            const sev = r.data.severity || 'N/A';
            const key = r.data.email || r.data.domain || r.data.url || r.data.ip || r.data.query || '';
            const url = r.data.link || r.data.url || '';
            rows.push(`"${r.source}","${r.type}","${r.confidence}","${sev}","${key}","${url}"`);
        });
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename=osint_${session.query}_${Date.now()}.csv`);
        const { generateCSV } = require('./lib/csvExport');
        res.send(generateCSV(session));
    } else {
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Content-Disposition', `attachment; filename=osint_${session.query}_${Date.now()}.json`);
        res.json(session);
    }
});

app.get('/api/iocs/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    if (session.iocs) return res.json(session.iocs);
    const iocData = extractIOCs(session.results);
    res.json(iocData);
});

app.get('/api/iocs/:id/stix', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    const iocData = session.iocs || extractIOCs(session.results);
    const stix = exportIOCsAsSTIX(iocData, session.query || 'unknown');
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="osint-iocs-${req.params.id}.stix.json"`);
    res.json(stix);
});

app.get('/api/profile/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    if (session.threatProfile) return res.json(session.threatProfile);
    const profile = buildThreatProfile(session);
    res.json(profile);
});

app.get('/api/score/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    res.json(session.threatScore || {});
});

app.get('/api/mitre/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    if (session.mitre) return res.json(session.mitre);
    const mitre = mapToATTACK(session.results);
    res.json(mitre);
});

app.get('/api/timeline/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });
    if (session.timeline) return res.json(session.timeline);
    const timeline = buildTimeline(session.results, session.query || '');
    res.json(timeline);
});

app.get('/api/graph/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);

    if (!session) return res.status(404).json({ error: 'Session not found' });

    const nodes = [];
    const edges = [];
    const nodeMap = new Map();

    function addNode(id, label, type, data = {}) {
        if (!nodeMap.has(id)) {
            nodeMap.set(id, nodes.length);
            nodes.push({ id: nodes.length, label, type, ...data });
        }
        return nodeMap.get(id);
    }

    const targetId = addNode('target', session.query, 'target', { size: 30, color: '#00b4d8' });

    (session.summary.emails || []).forEach(email => {
        const eid = addNode(`email:${email}`, email, 'email', { color: '#f59e0b' });
        edges.push({ from: targetId, to: eid, label: 'has email' });
    });

    (session.summary.socialProfiles || []).forEach(p => {
        const pid = addNode(`social:${p.platform}:${p.username}`, `${p.platform}\n@${p.username}`, 'social', { color: '#8b5cf6', url: p.url });
        // Link from target or email
        const linkFrom = p.source === 'EmailProbe' && session.summary.emails.length
            ? nodeMap.get(`email:${session.summary.emails[0]}`) || targetId
            : targetId;
        edges.push({ from: linkFrom, to: pid, label: p.source || 'found on' });
    });

    (session.summary.breaches || []).forEach(b => {
        const bid = addNode(`breach:${b.name}`, b.title || b.name, 'breach', { color: '#ef4444', severity: b.severity });
        edges.push({ from: targetId, to: bid, label: 'breached in' });
    });

    (session.summary.subdomains || []).slice(0, 50).forEach(sub => {
        const sid = addNode(`sub:${sub}`, sub, 'subdomain', { color: '#10b981' });
        edges.push({ from: targetId, to: sid, label: 'subdomain' });
    });

    (session.summary.ips || []).forEach(ip => {
        const iid = addNode(`ip:${ip}`, ip, 'ip', { color: '#06b6d4' });
        edges.push({ from: targetId, to: iid, label: 'resolves to' });
    });

    (session.summary.technologies || []).forEach(tech => {
        const tid = addNode(`tech:${tech}`, tech, 'technology', { color: '#64748b' });
        edges.push({ from: targetId, to: tid, label: 'uses' });
    });

    (session.summary.vulnerabilities || []).slice(0, 20).forEach(v => {
        const vid = addNode(`cve:${v.id}`, v.id, 'cve', { color: v.severity === 'CRITICAL' ? '#dc2626' : '#f97316', severity: v.severity });
        // Link CVE to its technology if possible
        const techNode = session.results.find(r => r.type === 'cve_findings' && r.data.cves.some(c => c.id === v.id));
        const linkTo = techNode ? (nodeMap.get(`tech:${techNode.data.technology}`) ?? targetId) : targetId;
        edges.push({ from: linkTo, to: vid, label: 'vulnerable to' });
    });

    (session.summary.pastes || []).forEach(p => {
        const pid = addNode(`paste:${p.source}:${p.title}`, `${p.source}\n${(p.title || '').substring(0, 30)}`, 'paste', { color: '#f97316' });
        edges.push({ from: targetId, to: pid, label: 'exposed in' });
    });

    // Brute-Force Findings (directories, APIs, backups, hidden routes)
    const bfResults = session.results.filter(r => r.source === 'BruteForce');
    bfResults.forEach(bf => {
        if (bf.type === 'directory_bruteforce' && (bf.data.paths || bf.data.directories)) {
            (bf.data.paths || bf.data.directories).slice(0, 20).forEach(d => {
                const did = addNode(`bf:dir:${d.path}`, d.path, 'endpoint', { color: '#fb923c', url: d.url });
                edges.push({ from: targetId, to: did, label: 'directory' });
            });
        }
        if (bf.type === 'api_bruteforce' && bf.data.endpoints) {
            bf.data.endpoints.slice(0, 20).forEach(ep => {
                const eid = addNode(`bf:api:${ep.path}`, ep.path, 'endpoint', { color: '#a78bfa', url: ep.url });
                edges.push({ from: targetId, to: eid, label: 'API endpoint' });
            });
        }
        if (bf.type === 'backup_bruteforce' && bf.data.files) {
            bf.data.files.slice(0, 10).forEach(f => {
                const fid = addNode(`bf:backup:${f.path}`, f.path, 'endpoint', { color: '#ef4444', url: f.url });
                edges.push({ from: targetId, to: fid, label: 'backup file' });
            });
        }
        if (bf.type === 'hidden_route_bruteforce' && bf.data.routes) {
            bf.data.routes.slice(0, 15).forEach(r => {
                const rid = addNode(`bf:hidden:${r.path}`, r.path, 'endpoint', { color: '#f472b6', url: r.url });
                edges.push({ from: targetId, to: rid, label: 'hidden route' });
            });
        }
        if (bf.type === 'subdomain_bruteforce' && bf.data.subdomains) {
            bf.data.subdomains.slice(0, 30).forEach(s => {
                const sid = addNode(`bf:sub:${s.subdomain}`, s.subdomain, 'subdomain', { color: '#2dd4bf' });
                edges.push({ from: targetId, to: sid, label: 'bf subdomain' });
            });
        }
    });

    res.json({ nodes, edges, query: session.query, queryType: session.queryType });
});

app.get('/api/cache', (req, res) => {
    res.json(resultCache.getStats());
});
app.delete('/api/cache', (req, res) => {
    resultCache.clear();
    res.json({ success: true, message: 'Cache cleared' });
});

app.post('/api/proxy', (req, res) => {
    const { proxies } = req.body;
    if (!Array.isArray(proxies)) return res.status(400).json({ error: 'proxies must be an array' });
    proxyManager.setProxies(proxies);
    res.json({ success: true, count: proxies.length, enabled: proxyManager.enabled });
});
app.get('/api/proxy/stats', (req, res) => {
    res.json(proxyManager.getStats());
});
app.post('/api/proxy/test', async (req, res) => {
    const { proxy } = req.body;
    const result = await proxyManager.testProxy(proxy);
    res.json(result);
});

app.get('/api/bruteforce/config', (req, res) => {
    res.json(getBruteForceConfig());
});
app.post('/api/bruteforce/config', (req, res) => {
    const config = req.body;
    if (!config || typeof config !== 'object') return res.status(400).json({ error: 'Invalid config' });
    // Normalize field names: frontend sends 'maxProbes' but engine expects 'maxProbesPerMode'
    if (config.maxProbes !== undefined && config.maxProbesPerMode === undefined) {
        config.maxProbesPerMode = config.maxProbes;
        delete config.maxProbes;
    }
    setBruteForceConfig(config);
    res.json({ success: true, config: getBruteForceConfig() });
});

// Upload wordlist file and return server-side path
const multer = require('multer');
const wordlistDir = require('path').join(__dirname, 'wordlists');
if (!require('fs').existsSync(wordlistDir)) require('fs').mkdirSync(wordlistDir, { recursive: true });
const wlStorage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, wordlistDir),
    filename: (req, file, cb) => {
        // Preserve original filename (sanitized) so wordlists are identifiable
        const safe = file.originalname.replace(/[^a-zA-Z0-9._\-]/g, '_').replace(/_{2,}/g, '_');
        const base = require('path').basename(safe, require('path').extname(safe));
        const ext = require('path').extname(safe) || '.txt';
        // Add timestamp suffix only if a file with this name already exists
        const fs = require('fs');
        const candidate = require('path').join(wordlistDir, `${base}${ext}`);
        if (fs.existsSync(candidate)) {
            cb(null, `${base}_${Date.now()}${ext}`);
        } else {
            cb(null, `${base}${ext}`);
        }
    },
});
const wlUpload = multer({ storage: wlStorage, limits: { fileSize: 50 * 1024 * 1024 } });

app.post('/api/bruteforce/upload', wlUpload.single('wordlist'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    const serverPath = req.file.path;
    const mode = req.body.mode || 'custom';
    res.json({ success: true, path: serverPath, mode, filename: req.file.originalname });
});

app.post('/api/bruteforce/stop', (req, res) => {
    abortBruteForce();
    console.log('Brute-force abort requested');
    res.json({ success: true, message: 'Brute-force scan abort signal sent' });
});

app.post('/api/bruteforce/scan', async (req, res) => {
    const { domain } = req.body;
    if (!domain) return res.status(400).json({ error: 'Missing domain' });

    const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const send = (evt, data) => {
        try { res.write(`event: ${evt}\ndata: ${JSON.stringify(data)}\n\n`); } catch (e) { /* SSE closed */ }
    };

    const sessionId = aggregator.createSession(cleanDomain, 'domain');
    const bfConfig = getBruteForceConfig();
    const enabledModes = bfConfig.enabledModes || ['subdomain', 'directory', 'api', 'backup', 'hidden_route'];

    send('init', {
        sessionId,
        domain: cleanDomain,
        modes: enabledModes,
        config: {
            concurrency: bfConfig.concurrency,
            timeout: bfConfig.timeout,
            recursiveDepth: bfConfig.recursiveDepth,
            maxProbesPerMode: bfConfig.maxProbesPerMode,
            batchSize: bfConfig.batchSize,
        },
        timestamp: ts(),
    });

    send('log', { level: 'system', message: '🔨 BRUTE-FORCE ENGINE v2.0', timestamp: ts() });
    send('log', { level: 'info', message: `🎯 Target: ${cleanDomain}`, timestamp: ts() });
    send('log', { level: 'info', message: `📋 Modes: ${enabledModes.join(', ')}`, timestamp: ts() });
    send('log', { level: 'info', message: `⚡ Concurrency: ${bfConfig.concurrency} | Recursive depth: ${bfConfig.recursiveDepth}`, timestamp: ts() });

    console.log(`\n[${sessionId}] BruteForce scan: ${cleanDomain} — modes: ${enabledModes.join(', ')}`);

    setBruteForceProgress((level, msg) => {
        try {
            send('log', {
                level: level === 'success' ? 'success' : level === 'warning' ? 'warning' : level === 'error' ? 'error' : level === 'detail' ? 'detail' : 'info',
                message: msg,
                engine: 'BruteForce',
                timestamp: ts()
            });
        } catch (e) { /* SSE closed */ }
    });

    send('phase', { phase: 'bruteforce', status: 'running', timestamp: ts() });
    const bfStartTime = Date.now();
    let bfResults = [];
    try {
        bfResults = await bruteForceSearch(cleanDomain, 'domain');
        aggregator.addResults(sessionId, bfResults);
    } catch (err) {
        send('log', { level: 'error', message: `❌ Brute-force engine error: ${err.message}`, timestamp: ts() });
    }
    const bfElapsed = ((Date.now() - bfStartTime) / 1000).toFixed(1);

    send('phase', { phase: 'bruteforce', status: 'complete', elapsed: `${bfElapsed}s`, totalFindings: bfResults.length, timestamp: ts() });
    send('bf_complete', {
        results: bfResults,
        elapsed: `${bfElapsed}s`,
        totalFindings: bfResults.reduce((s, r) => s + (r.data?.totalFound || 0), 0),
        timestamp: ts(),
    });

    send('phase', { phase: 'osint', status: 'running', timestamp: ts() });
    send('log', { level: 'system', message: '', timestamp: ts() });

    send('log', { level: 'system', message: '🔍 OSINT ANALYSIS PHASE', timestamp: ts() });

    send('log', { level: 'info', message: 'Running OSINT engines on discovered assets...', timestamp: ts() });

    const osintResults = [];
    const osintEngines = [
        { name: 'TechDetect', fn: techDetect },
        { name: 'SSLAnalyzer', fn: sslAnalyzerSearch },
        { name: 'ShodanFree', fn: shodanFreeSearch },
        { name: 'DNSSecurity', fn: dnsSecuritySearch },
        { name: 'CVEMap', fn: cveMapSearch },
        { name: 'BreachDetector', fn: breachSearch },
        { name: 'CertTransparency', fn: certTransparencySearch },
    ];

    const hasBfFindings = bfResults.some(r => r.data?.totalFound > 0);
    if (hasBfFindings) {
        osintEngines.push({ name: 'DomainSimilarity', fn: domainSimilaritySearch });
    }

    send('log', { level: 'info', message: `🎯 Running ${osintEngines.length} OSINT engines on ${cleanDomain}`, timestamp: ts() });
    for (const engine of osintEngines) {
        try {
            send('log', { level: 'engine', message: `   ⚙️ [${engine.name}] Starting...`, engine: engine.name, timestamp: ts() });
            const eStart = Date.now();
            const eResults = await engine.fn(cleanDomain, 'domain');
            const eElapsed = ((Date.now() - eStart) / 1000).toFixed(1);
            if (eResults && eResults.length) {
                osintResults.push(...eResults);
                aggregator.addResults(sessionId, eResults);
            }
            send('log', { level: 'success', message: `   ✅ [${engine.name}] ${eElapsed}s — ${eResults.length} results`, engine: engine.name, timestamp: ts() });
        } catch (err) {
            send('log', { level: 'error', message: `   ❌ [${engine.name}] Failed: ${err.message}`, engine: engine.name, timestamp: ts() });
        }
    }

    const subdomainResult = bfResults.find(r => r.type === 'subdomain_bruteforce');
    if (subdomainResult && subdomainResult.data.subdomains && subdomainResult.data.subdomains.length > 0) {
        const subs = subdomainResult.data.subdomains.slice(0, 10);
        send('log', { level: 'info', message: `🌐 Running OSINT on ${subs.length} discovered subdomain(s)`, timestamp: ts() });
        for (const sub of subs) {
            try {
                send('log', { level: 'detail', message: `   ⚙️ Scanning subdomain: ${sub.subdomain}`, timestamp: ts() });
                // Lightweight: only ShodanFree + SSLAnalyzer on subdomains
                const [shodanRes, sslRes] = await Promise.allSettled([
                    shodanFreeSearch(sub.subdomain, 'domain'),
                    sslAnalyzerSearch(sub.subdomain, 'domain'),
                ]);
                const subResults = [];
                if (shodanRes.status === 'fulfilled' && shodanRes.value) subResults.push(...shodanRes.value);
                if (sslRes.status === 'fulfilled' && sslRes.value) subResults.push(...sslRes.value);
                if (subResults.length > 0) {
                    osintResults.push(...subResults);
                    aggregator.addResults(sessionId, subResults);
                    send('log', { level: 'success', message: `   ✅ ${sub.subdomain}: ${subResults.length} OSINT results`, timestamp: ts() });
                }
            } catch (err) {
                send('log', { level: 'error', message: `   ❌ ${sub.subdomain}: ${err.message}`, timestamp: ts() });
            }
        }
    }

    send('phase', { phase: 'osint', status: 'complete', totalOsintResults: osintResults.length, timestamp: ts() });

    const partialSession = aggregator.getSession(sessionId);
    if (partialSession) await runCorrelationPipeline(partialSession, aggregator, send);

    const session = aggregator.finalize(sessionId);
    session.results = deduplicateResults(session.results);
    session.results = validateCVEs(session.results);

    const correlations = generateCorrelations(session.results, cleanDomain);
    if (correlations.length > 0) session.results.push(...correlations);

    session.threatScore = calculateThreatScore(session);

    db.saveReport(session); // Save to persistent disk

    const iocData = extractIOCs(session.results);
    session.iocs = iocData;

    const profile = buildThreatProfile(session);
    session.threatProfile = profile;

    const mitre = mapToATTACK(session.results);
    session.mitre = mitre;

    const timeline = buildTimeline(session.results, cleanDomain);
    session.timeline = timeline;

    resultCache.set(cleanDomain, 'domain', session);

    send('log', { level: 'system', message: '', timestamp: ts() });

    send('log', { level: 'system', message: '📊 BRUTE-FORCE + OSINT COMPLETE', timestamp: ts() });

    send('log', { level: 'info', message: `   BF Findings: ${bfResults.reduce((s, r) => s + (r.data?.totalFound || 0), 0)}`, timestamp: ts() });
    send('log', { level: 'info', message: `   OSINT Results: ${osintResults.length}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Total Results: ${session.results.length}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Threat Score: ${session.threatScore.score}/100 (${session.threatScore.riskLevel})`, timestamp: ts() });
    send('log', { level: 'info', message: `   IOCs: ${iocData.summary.totalIOCs}`, timestamp: ts() });

    send('complete', session);
    console.log(`  BF+OSINT done: ${session.results.length} results, threat: ${session.threatScore.score}/100\n`);
    res.end();
});

app.get('/api/schedules', (req, res) => res.json(scheduler.getSchedules()));

app.post('/api/schedules', (req, res) => {
    const { query, queryType, intervalMinutes, label } = req.body;
    if (!query || !queryType) return res.status(400).json({ error: 'query and queryType required' });
    const s = scheduler.createSchedule({ query, queryType, intervalMinutes, label });
    res.json(s);
});

app.patch('/api/schedules/:id', (req, res) => {
    const s = scheduler.updateSchedule(req.params.id, req.body);
    if (!s) return res.status(404).json({ error: 'Not found' });
    res.json(s);
});

app.delete('/api/schedules/:id', (req, res) => {
    if (scheduler.deleteSchedule(req.params.id)) res.json({ ok: true });
    else res.status(404).json({ error: 'Not found' });
});

app.post('/api/schedules/:id/toggle', (req, res) => {
    const s = scheduler.toggleSchedule(req.params.id);
    if (!s) return res.status(404).json({ error: 'Not found' });
    res.json(s);
});

app.post('/api/schedules/:id/run-now', async (req, res) => {
    const schedules = scheduler.getSchedules();
    const s = schedules.find(x => x.id === req.params.id);
    if (!s) return res.status(404).json({ error: 'Not found' });
    res.json({ ok: true, message: `Triggered scan for "${s.query}"` });
    // Fire async
    runScheduledScan(s.query, s.queryType).catch(e => console.error('[Scheduler] run-now error:', e.message));
});

app.get('/api/engines', (req, res) => {
    const allTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip'];
    const engineSet = new Set();
    allTypes.forEach(t => getEnginesForType(t).forEach(e => engineSet.add(e.name)));
    const engines = [...engineSet].map(name => {
        const types = allTypes.filter(t => getEnginesForType(t).some(e => e.name === name));
        return { name, types };
    });
    res.json(engines);
});

app.get('/api/ratelimiter', (req, res) => {
    res.json(rateLimiter.getStats());
});

app.post('/api/scan', async (req, res) => {
    const { query, type } = req.body;
    if (!query || !type) return res.status(400).json({ error: 'Missing query or type' });
    const validTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip', 'crypto', 'url', 'hash', 'mac'];
    if (!validTypes.includes(type)) return res.status(400).json({ error: 'Invalid type' });

    const cached = resultCache.get(query, type);
    if (cached) return res.json({ ...cached.session, cached: true, cachedAt: cached.cachedAt });

    const sessionId = aggregator.createSession(query, type);
    const engines = getEnginesForType(type);

    const enginePromises = engines.map(async (engine) => {
        try {
            const results = await engine.fn(query, type);
            if (results && results.length) aggregator.addResults(sessionId, results);
        } catch (e) {
            aggregator.addResults(sessionId, [{ source: engine.name, type: 'error', confidence: 0, data: { error: e.message } }]);
        }
    });

    await Promise.all(enginePromises);
    const session = aggregator.finalize(sessionId);
    session.results = deduplicateResults(session.results);
    session.results = validateCVEs(session.results);
    const correlations = generateCorrelations(session.results, query);
    if (correlations.length) session.results.push(...correlations);
    session.threatScore = calculateThreatScore(session);
    resultCache.set(query, type, session);
    res.json(session);
});

// Wrap any engine function with a hard timeout so slow engines never block the whole scan
function withTimeout(fn, ms, name) {
    return async (query, type) => {
        return Promise.race([
            fn(query, type),
            new Promise((_, reject) =>
                setTimeout(() => reject(new Error(`Engine timeout after ${ms / 1000}s`)), ms)
            ),
        ]);
    };
}

function getEnginesForType(type) {
    // Per-engine timeout tiers (ms)
    const FAST = 30000;    // 30s — simple API lookups
    const MEDIUM = 60000;  // 60s — multi-request scrapers
    const SLOW = 180000;   // 180s — heavy dorking / crawling
    const CLI = 300000;    // 300s — external CLI tools (nmap, nikto, nuclei)

    const allEngines = [
        { name: 'WHOIS', fn: whoisLookup, types: ['domain'], cap: FAST },
        { name: 'DNS', fn: dnsLookup, types: ['domain'], cap: FAST },
        { name: 'Google', fn: googleDork, types: ['name', 'company', 'domain', 'email', 'phone'], cap: SLOW },
        // SocialMedia removed — duplicate of WhatsMyName/Blackbird
        // EmailHunter removed — duplicate of Hunter.io API
        { name: 'PhoneLookup', fn: phoneLookup, types: ['phone'], cap: FAST },
        { name: 'WebScraper', fn: webScraper, types: ['domain', 'company', 'name'], cap: SLOW },
        { name: 'BreachDetector', fn: breachSearch, types: ['email', 'domain', 'name', 'company', 'phone'], cap: SLOW },
        { name: 'SubdomainEnum', fn: subdomainEnum, types: ['domain'], cap: MEDIUM },
        { name: 'TechDetect', fn: techDetect, types: ['domain'], cap: FAST },
        { name: 'IPGeo', fn: ipGeoLookup, types: ['domain', 'ip'], cap: FAST },
        { name: 'DeepDork', fn: deepDork, types: ['domain', 'company', 'email', 'name', 'phone'], cap: SLOW },
        { name: 'Censys', fn: censysSearch, types: ['domain'], cap: FAST },
        { name: 'Shodan', fn: shodanSearch, types: ['domain'], cap: FAST },
        { name: 'DuckDuckGo', fn: duckDuckGoSearch, types: ['domain', 'email', 'name', 'company', 'phone'], cap: SLOW },
        { name: 'Telegram', fn: telegramSearch, types: ['domain', 'email', 'name', 'company', 'phone'], cap: MEDIUM },
        { name: 'DarkWeb', fn: darkWebSearch, types: ['domain', 'email', 'name', 'company', 'phone'], cap: SLOW },
        // LinkedIn removed — unreliable
        { name: 'WhatsMyName', fn: whatsMyNameSearch, types: ['name', 'email', 'company', 'domain'], cap: MEDIUM },
        { name: 'EmailProbe', fn: emailPhoneProbe, types: ['email', 'phone'], cap: MEDIUM },
        { name: 'CertTransparency', fn: certTransparencySearch, types: ['domain', 'company'], cap: FAST },
        { name: 'PasteMonitor', fn: pasteMonitorSearch, types: ['email', 'domain', 'name', 'company'], cap: MEDIUM },
        { name: 'CVEMap', fn: cveMapSearch, types: ['domain'], cap: MEDIUM },
        { name: 'Blackbird', fn: blackbirdSearch, types: ['name', 'email', 'company'], cap: MEDIUM },
        { name: 'ThreatFeed', fn: threatFeedSearch, types: ['domain'], cap: FAST },
        { name: 'GitHubDeep', fn: githubDeepSearch, types: ['domain', 'email', 'company'], cap: MEDIUM },
        { name: 'WHOISHistory', fn: whoisHistorySearch, types: ['domain'], cap: FAST },
        { name: 'DomainSimilarity', fn: domainSimilaritySearch, types: ['domain'], cap: MEDIUM },
        { name: 'ASNMapper', fn: asnMapperSearch, types: ['domain'], cap: FAST },
        // ReverseImage removed — Gravatar-only
        { name: 'ShodanFree', fn: shodanFreeSearch, types: ['domain', 'ip'], cap: FAST },
        { name: 'Wayback', fn: waybackSearch, types: ['domain'], cap: MEDIUM },
        { name: 'DNSSecurity', fn: dnsSecuritySearch, types: ['domain'], cap: MEDIUM },
        { name: 'HIBP', fn: hibpSearch, types: ['email'], cap: FAST },
        { name: 'SSLAnalyzer', fn: sslAnalyzerSearch, types: ['domain'], cap: FAST },
        { name: 'AbuseCH', fn: abusechSearch, types: ['domain', 'email', 'ip'], cap: FAST },
        { name: 'GreyNoise', fn: greynoiseSearch, types: ['domain', 'ip'], cap: FAST },
        { name: 'BGPView', fn: bgpViewSearch, types: ['ip'], cap: FAST },
        { name: 'URLScan', fn: urlScanSearch, types: ['domain'], cap: FAST },
        { name: 'SecurityTrails', fn: securityTrailsSearch, types: ['domain'], cap: FAST },
        // FullHunt removed — API discontinued
        { name: 'DeHashed', fn: dehashedSearch, types: ['domain', 'email'], cap: FAST },
        { name: 'LeakCheck', fn: leakCheckSearch, types: ['email'], cap: FAST },
        { name: 'Hunter', fn: hunterSearch, types: ['domain', 'email'], cap: FAST },
        { name: 'Netlas', fn: netlasSearch, types: ['domain', 'ip'], cap: FAST },
        { name: 'VTDeep', fn: vtDeepSearch, types: ['domain', 'ip', 'hash'], cap: MEDIUM },
        // Spyse removed — API discontinued
        { name: 'SubdomainTakeover', fn: subdomainTakeoverSearch, types: ['domain'], cap: MEDIUM },
        { name: 'ShodanCVEDB',       fn: shodanCvedbSearch,      types: ['domain', 'ip'],  cap: FAST },
        { name: 'EmailRep',          fn: emailRepSearch,          types: ['email'],          cap: FAST },
        { name: 'RansomLook',        fn: ransomLookSearch,        types: ['domain', 'company', 'name'], cap: MEDIUM },
        { name: 'NmapScan', fn: nmapScan, types: ['domain', 'ip'], cap: CLI },
        { name: 'WAFDetect', fn: wafDetect, types: ['domain'], cap: FAST },
        { name: 'AbuseIPDB', fn: abuseipdbSearch, types: ['domain', 'ip'], cap: FAST },
        { name: 'Nikto', fn: runNikto, types: ['domain', 'ip'], cap: CLI },
        { name: 'ZAPScan', fn: runZapScan, types: ['domain'], cap: CLI },
        // SQLMap is NOT listed here — it runs via the correlation pipeline only,
        // where it receives actual discovered login/form URLs from HTTPX + Katana.
        { name: 'Subfinder',  fn: runSubfinder,      types: ['domain'], cap: MEDIUM },
        { name: 'HTTPX',      fn: httpxProbeSearch,   types: ['domain', 'ip'], cap: MEDIUM },
        { name: 'Nuclei',     fn: nucleiScanSearch,   types: ['domain', 'ip'], cap: CLI },
        { name: 'Katana',     fn: katanaCrawlSearch,  types: ['domain'], cap: CLI },
        { name: 'CloudEnum',     fn: cloudEnumSearch,    types: ['domain', 'company', 'name'], cap: FAST },
        { name: 'WebScreenshot', fn: webScreenshotSearch, types: ['domain', 'url'], cap: MEDIUM },
        { name: 'SecretScanner', fn: secretScannerSearch, types: ['domain', 'url'], cap: MEDIUM },
        { name: 'CryptoTrace',    fn: cryptoTraceSearch,    types: ['crypto'],                          cap: FAST },
        { name: 'URLAnalyzer',    fn: urlAnalyzerSearch,    types: ['url', 'domain'],                   cap: MEDIUM },
        { name: 'FileHash',       fn: fileHashSearch,       types: ['hash'],                            cap: FAST },
        { name: 'PassiveDNS',     fn: passiveDNSSearch,     types: ['domain', 'ip'],                    cap: MEDIUM },
        { name: 'SMTPProbe',      fn: smtpProbeSearch,      types: ['email'],                           cap: MEDIUM },
        { name: 'CarrierLookup',  fn: carrierLookupSearch,  types: ['phone'],                           cap: FAST },
        { name: 'PhishTank',      fn: phishTankSearch,      types: ['domain', 'url'],                   cap: FAST },
        { name: 'GitLabSecrets',  fn: gitlabSecretsSearch,  types: ['domain', 'email', 'company'],      cap: MEDIUM },
        { name: 'WiGLE',          fn: wigleSearch,          types: ['ip', 'mac'],                       cap: FAST },
        { name: 'MetaExtractor',  fn: metaExtractorSearch,  types: ['domain', 'url'],                   cap: MEDIUM },
        { name: 'MACLookup',      fn: macLookupSearch,      types: ['mac'],                             cap: FAST },
        { name: 'ProxyNovaCOMB',  fn: proxyNovaSearch,      types: ['domain', 'email', 'name', 'company'], cap: MEDIUM },
    ];
    const overrides = loadTimeouts();
    return allEngines
        .filter(e => e.types.includes(type))
        .map(e => {
            const cap = overrides[e.name] || e.cap;
            return { ...e, cap, fn: withTimeout(e.fn, cap, e.name) };
        });
}

function buildEngineDetails(engineName, results) {
    const details = [];
    const nonErrors = results.filter(r => !r.type.includes('error'));
    if (nonErrors.length === 0) return details;

    switch (engineName) {
        case 'WHOIS': nonErrors.forEach(r => { if (r.data.registrar) details.push(`Registrar: ${r.data.registrar}`); if (r.data.creationDate) details.push(`Created: ${r.data.creationDate}`); }); break;
        case 'DNS': nonErrors.forEach(r => details.push(`${r.data.recordType}: ${Array.isArray(r.data.records) ? r.data.records.length + ' records' : '1 record'}`)); break;
        case 'BreachDetector': {
            const breaches = nonErrors.filter(r => r.type === 'confirmed_breach');
            const pastes = nonErrors.filter(r => r.type.includes('paste'));
            const mentions = nonErrors.filter(r => r.type === 'breach_mention');
            const sources = nonErrors.filter(r => r.type === 'breach_source_hit');
            const github = nonErrors.filter(r => r.type === 'github_exposure');
            const wayback = nonErrors.filter(r => r.type === 'wayback_exposure');
            if (breaches.length) { details.push(`🔓 ${breaches.length} CONFIRMED breach(es)`); breaches.forEach(b => details.push(`   → ${b.data.breachName} (${b.data.severity}): ${b.data.pwnCount?.toLocaleString() || '?'} records`)); }
            if (pastes.length) details.push(`📋 ${pastes.length} paste exposure(s)`);
            if (sources.length) details.push(`🔍 ${sources.length} breach source hit(s) across ${new Set(sources.map(s => s.data.breachSource)).size} databases`);
            if (mentions.length) details.push(`⚠️  ${mentions.length} breach mention(s) via Google dorks`);
            if (github.length) details.push(`🐙 Credentials found in ${github.length} GitHub repo(s)`);
            if (wayback.length) details.push(`🕰  Historical exposure via Wayback Machine`);
        } break;
        case 'Censys': {
            const hosts = nonErrors.filter(r => r.type === 'exposed_host');
            const certs = nonErrors.find(r => r.type === 'certificates');
            const mentions = nonErrors.filter(r => r.type === 'censys_exposure');
            if (hosts.length) details.push(`🖥  ${hosts.length} exposed host(s) with ${hosts.reduce((a, h) => a + (h.data.services?.length || 0), 0)} services`);
            if (certs) details.push(`📜 ${certs.data.certificateCount} certificate(s) found`);
            if (mentions.length) details.push(`🔍 ${mentions.length} Censys mention(s)`);
        } break;
        case 'Shodan': {
            const hosts = nonErrors.filter(r => r.type === 'host_scan');
            const vulns = nonErrors.filter(r => r.type === 'vulnerabilities');
            const search = nonErrors.filter(r => r.type === 'search_result');
            if (hosts.length) hosts.forEach(h => details.push(`🖥  ${h.data.ip}: ${h.data.ports?.length || 0} open ports, ${h.data.totalServices} services`));
            if (vulns.length) vulns.forEach(v => details.push(`🚨 ${v.data.vulnCount} CVE(s) detected on ${v.data.ip}`));
            if (search.length) details.push(`🔍 ${search.length} additional Shodan result(s)`);
        } break;
        case 'DuckDuckGo': {
            const critical = nonErrors.filter(r => r.data.severity === 'CRITICAL');
            const high = nonErrors.filter(r => r.data.severity === 'HIGH');
            if (critical.length) details.push(`🚨 ${critical.length} CRITICAL finding(s)`);
            if (high.length) details.push(`⚠️  ${high.length} HIGH severity finding(s)`);
            details.push(`🦆 ${nonErrors.length} total result(s) from DuckDuckGo`);
        } break;
        case 'Telegram': {
            const channels = nonErrors.filter(r => r.data.isTelegramLink);
            const mentions = nonErrors.filter(r => !r.data.isTelegramLink);
            if (channels.length) details.push(`📱 ${channels.length} Telegram channel(s)/group(s) found`);
            if (mentions.length) details.push(`💬 ${mentions.length} Telegram-related mention(s)`);
        } break;
        case 'DarkWeb': {
            const cats = {};
            nonErrors.forEach(r => { const c = r.data.category || r.type; if (!cats[c]) cats[c] = 0; cats[c]++; });
            Object.entries(cats).forEach(([cat, count]) => details.push(`🕳  ${cat}: ${count} finding(s)`));
        } break;
        case 'LinkedIn': {
            const employees = nonErrors.filter(r => r.type === 'employee_profile');
            const profiles = nonErrors.filter(r => r.type === 'linkedin_profile');
            const companies = nonErrors.filter(r => r.type === 'company_page');
            const summary = nonErrors.find(r => r.type === 'employee_summary');
            if (employees.length) {
                details.push(`👥 ${employees.length} employee(s) found`);
                const depts = {};
                employees.forEach(e => { const d = e.data.department || 'Other'; if (!depts[d]) depts[d] = 0; depts[d]++; });
                Object.entries(depts).forEach(([dept, count]) => details.push(`   ${dept}: ${count}`));
            }
            if (profiles.length) details.push(`👤 ${profiles.length} LinkedIn profile(s)`);
            if (companies.length) details.push(`🏢 ${companies.length} company page(s)`);
            if (summary) details.push(`📊 ${summary.data.totalEmployeesFound} employees across ${Object.keys(summary.data.departments).length} departments`);
        } break;
        case 'SubdomainEnum': {
            const cert = nonErrors.find(r => r.type === 'cert_transparency');
            const dns = nonErrors.find(r => r.type === 'dns_bruteforce');
            if (cert) details.push(`📜 ${cert.data.count} subdomains from CT logs`);
            if (dns) details.push(`🔎 ${dns.data.count} active subdomains via DNS`);
        } break;
        case 'TechDetect': {
            const tech = nonErrors.find(r => r.type === 'technology_stack');
            const sec = nonErrors.find(r => r.type === 'security_headers');
            if (tech) details.push(`🔧 ${tech.data.technologiesDetected} technologies: ${tech.data.technologies.map(t => t.name).slice(0, 8).join(', ')}`);
            if (sec) details.push(`🛡  Security grade: ${sec.data.grade} (${sec.data.securityScore}/100)`);
        } break;
        case 'IPGeo': nonErrors.filter(r => r.type === 'geolocation').forEach(r => { details.push(`📍 ${r.data.ip} → ${r.data.city || '?'}, ${r.data.country || '?'}`); }); break;
        case 'DeepDork': {
            const byCat = {};
            nonErrors.forEach(r => { const cat = r.data.category || 'unknown'; if (!byCat[cat]) byCat[cat] = { count: 0, sev: r.data.severity }; byCat[cat].count++; });
            Object.entries(byCat).forEach(([cat, info]) => details.push(`${info.sev === 'CRITICAL' ? '🚨' : '🔍'} ${cat}: ${info.count} finding(s)`));
        } break;
        case 'SocialMedia': nonErrors.forEach(r => details.push(`👤 ${r.data.platform}: @${r.data.username}`)); break;
        case 'EmailHunter': {
            const d = nonErrors.filter(r => r.type === 'discovered_email');
            const p = nonErrors.filter(r => r.type === 'predicted_email');
            if (d.length) details.push(`📧 ${d.length} email(s) discovered`);
            if (p.length) details.push(`🔮 ${p.length} email pattern(s) predicted`);
        } break;
        case 'WhatsMyName': {
            const matches = nonErrors.filter(r => r.type === 'username_match');
            const summary = nonErrors.find(r => r.type === 'enumeration_summary');
            if (summary) details.push(`🌐 Checked ${summary.data.totalPlatformsChecked} platform(s), found ${summary.data.totalFound} match(es)`);
            const byCat = {};
            matches.forEach(m => { const c = m.data.category || 'other'; if (!byCat[c]) byCat[c] = 0; byCat[c]++; });
            Object.entries(byCat).forEach(([cat, count]) => details.push(`   ${cat}: ${count} profile(s)`));
        } break;
        case 'EmailProbe': {
            const gravatar = nonErrors.find(r => r.type === 'gravatar_profile');
            const linked = nonErrors.filter(r => r.type === 'linked_account');
            const social = nonErrors.filter(r => r.type === 'email_social_hit' || r.type === 'phone_social_hit');
            const presence = nonErrors.filter(r => r.type === 'email_presence');
            if (gravatar) details.push(`🖼️  Gravatar profile: ${gravatar.data.displayName}`);
            if (linked.length) details.push(`🔗 ${linked.length} linked account(s) from Gravatar`);
            if (social.length) details.push(`📱 ${social.length} social media hit(s) via email/phone lookup`);
            if (presence.length) details.push(`🌐 ${presence.length} web presence(s) found`);
        } break;
        case 'CertTransparency': {
            const cs = nonErrors.find(r => r.type === 'cert_summary');
            const interesting = nonErrors.find(r => r.type === 'interesting_subdomains');
            if (cs) details.push(`📜 ${cs.data.totalCertificates} certificate(s), ${cs.data.uniqueSubdomains} unique subdomain(s)`);
            if (interesting) details.push(`⚠️  ${interesting.data.count} interesting subdomain(s) (admin, dev, staging, etc.)`);
        } break;
        case 'PasteMonitor': {
            const pastes = nonErrors.filter(r => r.type === 'paste_found');
            const code = nonErrors.filter(r => r.type === 'code_exposure');
            if (pastes.length) details.push(`📋 ${pastes.length} paste(s) across ${new Set(pastes.map(p => p.data.pasteSite)).size} site(s)`);
            if (code.length) details.push(`🐙 ${code.length} code exposure(s) in public repos`);
        } break;
        case 'CVEMap': {
            const summary = nonErrors.find(r => r.type === 'cve_summary');
            const kev = nonErrors.find(r => r.type === 'kev_alert');
            if (summary) details.push(`🛡  ${summary.data.totalVulnerabilities} CVE(s): ${summary.data.critical} CRITICAL, ${summary.data.high} HIGH`);
            if (kev) details.push(`🚨 ${kev.data.vulnerabilities.length} actively exploited (CISA KEV)!`);
        } break;
        case 'Blackbird': {
            const matches = nonErrors.filter(r => r.type === 'username_match');
            const profile = nonErrors.find(r => r.type === 'behavioral_profile');
            if (profile) details.push(`🐦‍⬛ ${profile.data.totalFound} profile(s) across ${profile.data.totalPlatformsChecked} site(s)`);
            if (profile && profile.data.profile) profile.data.profile.forEach(p => details.push(`   ${p}`));
        } break;
        case 'ThreatFeed': {
            const vt = nonErrors.find(r => r.type === 'virustotal_report');
            const otx = nonErrors.find(r => r.type === 'otx_report');
            if (vt) details.push(`🛡 VirusTotal: ${vt.data.malicious} malicious / ${vt.data.totalEngines} engines`);
            if (otx) details.push(`👽 OTX: ${otx.data.pulseCount} threat pulse(s)`);
        } break;
        case 'GitHubDeep': {
            const summary = nonErrors.find(r => r.type === 'github_deep_summary');
            if (summary) details.push(`🔑 ${summary.data.totalFindings} code exposure(s): ${summary.data.critical} CRITICAL`);
        } break;
        case 'WHOISHistory': {
            const hist = nonErrors.find(r => r.type === 'history_summary');
            if (hist) details.push(`📜 DNS history: ${hist.data.dnsHistoryRecords} record(s), ${hist.data.historicalSubdomains} historical subs`);
        } break;
        case 'DomainSimilarity': {
            const sim = nonErrors.find(r => r.type === 'similarity_summary');
            if (sim) details.push(`🎭 ${sim.data.registeredLookalikes} lookalike(s) registered, ${sim.data.phishingSuspected} phishing suspected`);
        } break;
        case 'ASNMapper': {
            const asn = nonErrors.find(r => r.type === 'asn_summary');
            if (asn) details.push(`🌐 AS${asn.data.asn}: ${asn.data.org} — ${asn.data.totalPrefixes} prefix(es), ${asn.data.totalNeighbors} neighbor(s)`);
        } break;
        // ReverseImage removed
        case 'ShodanFree': {
            const scan = nonErrors.find(r => r.type === 'internetdb_scan');
            if (scan) details.push(`🔓 ${scan.data.totalPorts} port(s) open, ${scan.data.totalVulns} known CVE(s)`);
        } break;
        case 'Wayback': {
            const wb = nonErrors.find(r => r.type === 'wayback_summary');
            if (wb) details.push(`📜 ${wb.data.totalSnapshots} snapshot(s), ${wb.data.interestingPages?.length || 0} interesting page(s)`);
        } break;
        case 'DNSSecurity': {
            const dns = nonErrors.find(r => r.type === 'dns_security_summary');
            if (dns) details.push(`🛡️ DNS Security: ${dns.data.grade} (${dns.data.totalIssues} issue(s)) SPF:${dns.data.hasSPF ? '✅' : '❌'} DMARC:${dns.data.hasDMARC ? '✅' : '❌'} DKIM:${dns.data.hasDKIM ? '✅' : '❌'}`);
        } break;
        case 'HIBP': {
            const h = nonErrors.find(r => r.type === 'hibp_breaches');
            if (h) details.push(`🔑 HIBP: ${h.data.totalBreaches} known breach(es)`);
        } break;
        case 'SSLAnalyzer': {
            const ssl = nonErrors.find(r => r.type === 'ssl_certificate');
            if (ssl) details.push(`🔒 SSL Grade: ${ssl.data.grade} | ${ssl.data.issuer} | Expires: ${ssl.data.daysRemaining}d | SAN: ${ssl.data.sanCount}`);
        } break;
        case 'AbuseCH': {
            const uh = nonErrors.find(r => r.type === 'urlhaus_host');
            const tf = nonErrors.find(r => r.type === 'threatfox_iocs');
            if (uh) details.push(`🚨 URLhaus: ${uh.data.urlCount} malicious URL(s)!`);
            if (tf) details.push(`🧪 ThreatFox: ${tf.data.totalIOCs} threat indicator(s)`);
        } break;
        case 'BruteForce': {
            const bfSummary = nonErrors.find(r => r.type === 'bruteforce_summary');
            if (bfSummary) details.push(`🔨 ${bfSummary.data.totalFindings} finding(s) across ${bfSummary.data.modesRun} brute-force mode(s)`);
            const subBf = nonErrors.find(r => r.type === 'subdomain_bruteforce');
            const dirBf = nonErrors.find(r => r.type === 'directory_bruteforce');
            const apiBf = nonErrors.find(r => r.type === 'api_bruteforce');
            const backBf = nonErrors.find(r => r.type === 'backup_bruteforce');
            const hidBf = nonErrors.find(r => r.type === 'hidden_route_bruteforce');
            if (subBf) details.push(`   🌐 ${subBf.data.totalFound} subdomain(s) via DNS brute-force`);
            if (dirBf) details.push(`   📁 ${dirBf.data.totalFound} director${dirBf.data.totalFound === 1 ? 'y' : 'ies'} discovered`);
            if (apiBf) details.push(`   🔌 ${apiBf.data.totalFound} API endpoint(s) found`);
            if (backBf) details.push(`   💾 ${backBf.data.totalFound} backup file(s) found!`);
            if (hidBf) details.push(`   🕵️ ${hidBf.data.totalFound} hidden route(s) found`);
        } break;
        case 'GreyNoise': {
            const gn = nonErrors.find(r => r.type === 'ip_reputation');
            if (gn) details.push(`📡 GreyNoise: ${gn.data.classification} ${gn.data.noise ? '(NOISY)' : ''}`);
        } break;
        case 'BGPView': {
            const inf = nonErrors.find(r => r.type === 'bgp_ip_info');
            const det = nonErrors.find(r => r.type === 'bgp_asn_details');
            if (inf) details.push(`🌐 ASN: ${inf.data.asn} (${inf.data.asnName || ''})`);
            if (det) details.push(`📍 Prefix: ${inf?.data?.prefix} | IPv4: ${det.data.totalIpv4Prefixes}`);
        } break;
        case 'URLScan': {
            const w = nonErrors.find(r => r.type === 'website_analysis');
            if (w) details.push(`📸 IP: ${w.data.serverIP} | Loc: ${w.data.country}`);
            if (w) details.push(`[Screenshot Captured]`);
        } break;
        case 'SecurityTrails': {
            const subs = nonErrors.find(r => r.type === 'subdomain_recon');
            if (subs) details.push(`🌐 DNS Subdomains: ${subs.data.totalSubdomains}`);
        } break;
        // FullHunt removed
        case 'DeHashed': {
            const leak = nonErrors.find(r => r.type === 'credential_leak');
            if (leak) details.push(`🔓 CLEAR-TEXT PASSWORDS: ${leak.data.totalFound}`);
        } break;
        case 'LeakCheck': {
            const leak = nonErrors.find(r => r.type === 'credential_leak');
            if (leak) details.push(`🔎 Leaks Found: ${leak.data.totalFound}`);
        } break;
        case 'Hunter': {
            const em = nonErrors.find(r => r.type === 'domain_emails');
            if (em) details.push(`📧 Checked Emails: ${em.data.totalFound}`);
        } break;
        case 'Netlas': {
            const as = nonErrors.find(r => r.type === 'attack_surface_recon');
            if (as) details.push(`🕸️ Responses: ${as.data.totalResponses}`);
        } break;
        case 'VTDeep': {
            const sum = nonErrors.find(r => r.type === 'analysis_summary');
            if (sum && sum.data.malicious > 0) details.push(`🚨 Malicious: ${sum.data.malicious}`);
            else if (sum) details.push(`✅ Harmless: ${sum.data.harmless}`);
        } break;
        // Spyse removed
        case 'SubdomainTakeover': {
            const vulns = nonErrors.filter(r => r.type === 'subdomain_takeover_vulnerable');
            const safe = nonErrors.filter(r => r.type === 'subdomain_takeover_safe');
            if (vulns.length) details.push(`🚨 ${vulns.length} subdomain(s) VULNERABLE to takeover!`);
            if (safe.length) details.push(`✅ ${safe.length} subdomain(s) checked — not vulnerable`);
        } break;
        case 'ShodanCVEDB': {
            const cves = nonErrors.filter(r => r.type === 'shodancvedb_cve');
            const summary = nonErrors.find(r => r.type === 'shodancvedb_summary');
            if (summary) details.push(`🛡 ${summary.data.totalCVEs} CVE(s) via Shodan CVEDB: ${summary.data.critical} critical, ${summary.data.high} high`);
            else if (cves.length) details.push(`🛡 ${cves.length} CVE(s) found via Shodan CVEDB`);
        } break;
        case 'EmailRep': {
            const rep = nonErrors.find(r => r.type === 'email_reputation');
            if (rep) details.push(`📧 Reputation: ${rep.data.reputation} | Suspicious: ${rep.data.suspicious ? 'YES' : 'NO'} | Breach count: ${rep.data.breachCount || 0}`);
        } break;
        case 'RansomLook': {
            const victims = nonErrors.filter(r => r.type === 'ransomware_victim');
            const posts = nonErrors.filter(r => r.type === 'ransomware_post');
            if (victims.length) details.push(`🚨 ${victims.length} ransomware victim listing(s) found!`);
            if (posts.length) details.push(`⚠️  ${posts.length} ransomware group post(s)`);
        } break;
        case 'NmapScan': {
            const summary = nonErrors.find(r => r.type === 'port_scan_summary');
            const portResult = nonErrors.find(r => r.type === 'port_scan');
            const allPorts = nonErrors.flatMap(r => r.data?.openPorts || []);
            const critical = allPorts.filter(p => p.severity === 'CRITICAL').length;
            const high = allPorts.filter(p => p.severity === 'HIGH').length;
            const method = (summary?.data?.scanMethod || portResult?.data?.scanMethod || 'tcp_connect');
            details.push(`🔌 Port Scan (${method}): ${allPorts.length} open port(s)`);
            if (critical) details.push(`   🚨 ${critical} CRITICAL port(s) exposed`);
            if (high) details.push(`   ⚠️  ${high} HIGH-risk port(s)`);
            const critPorts = allPorts.filter(p => p.severity === 'CRITICAL').map(p => p.port);
            if (critPorts.length) details.push(`   Ports: ${critPorts.join(', ')}`);
        } break;
        case 'AbuseIPDB': {
            const rep = nonErrors.find(r => r.type === 'ip_abuse_report');
            if (rep) {
                const s = rep.data.abuseScore;
                if (s >= 50) details.push(`🚨 Abuse Score: ${s}% — ${rep.data.totalReports} reports from ${rep.data.numDistinctUsers} users`);
                else if (s > 0) details.push(`⚠️ Abuse Score: ${s}% — ${rep.data.totalReports} report(s)`);
                else details.push(`✅ No abuse reports in last 90 days`);
                if (rep.data.isTor) details.push(`🧅 Tor exit node detected`);
                details.push(`🌍 ${rep.data.countryName} | ${rep.data.isp} | ${rep.data.usageType}`);
            }
        } break;
        case 'WAFDetect': {
            const sum = nonErrors.find(r => r.type === 'waf_summary');
            const det = nonErrors.find(r => r.type === 'waf_detection');
            if (sum) {
                if (sum.data.wafDetected) {
                    details.push(`🛡️ WAF Detected: ${sum.data.wafName || 'Unknown'}`);
                    if (sum.data.cdnDetected) details.push(`   CDN: ${sum.data.cdnName || 'yes'}`);
                    if (sum.data.activeBlocking) details.push(`   🚫 Active blocking confirmed`);
                } else {
                    details.push(`✅ No WAF detected — direct connection`);
                }
            }
            if (det) details.push(`   Detection methods: ${(det.data.detectionMethod || []).join(', ')}`);
        } break;
        case 'WebSecurityScanner': {
            const critical = nonErrors.filter(r => r.data?.severity === 'CRITICAL').length;
            const high     = nonErrors.filter(r => r.data?.severity === 'HIGH').length;
            const exposed  = nonErrors.filter(r => r.type === 'exposed_sensitive_file').length;
            const admins   = nonErrors.filter(r => r.type === 'admin_panel_found').length;
            const headers  = nonErrors.filter(r => r.type === 'missing_security_header').length;
            if (critical || high) details.push(`🚨 ${critical} critical, ${high} high severity findings`);
            if (exposed)  details.push(`📂 ${exposed} sensitive file(s) exposed`);
            if (admins)   details.push(`🔑 ${admins} admin panel(s) found`);
            if (headers)  details.push(`🛡 ${headers} missing security header(s)`);
        } break;
        case 'Nikto': {
            const summary = nonErrors.find(r => r.type === 'nikto_summary');
            const findings = nonErrors.filter(r => r.type === 'nikto_finding');
            if (summary) details.push(`Web server scan: ${summary.data.totalFindings || findings.length} findings (${summary.data.critical||0} critical, ${summary.data.high||0} high)`);
            const critical = findings.filter(r => r.data.severity === 'CRITICAL' || r.data.severity === 'HIGH');
            if (critical.length) critical.slice(0,3).forEach(f => details.push(`[${f.data.severity}] ${f.data.title}`));
        } break;
        case 'SQLMap': {
            const injected = nonErrors.filter(r => r.type === 'sql_injection_found');
            const tested = nonErrors.find(r => r.type === 'sql_injection_tested');
            if (injected.length) details.push(`🚨 CRITICAL: ${injected.length} injectable parameter(s) found`);
            else if (tested) details.push(`SQL injection: ${tested.data.paramsTested || 0} params tested — no injection detected`);
        } break;
        case 'ZAPScan': {
            const summary = nonErrors.find(r => r.type === 'zap_summary');
            const alerts = nonErrors.filter(r => r.type === 'zap_alert' || r.type === 'web_security_issue');
            if (summary) details.push(`ZAP scan: ${summary.data.total || alerts.length} alerts (${summary.data.high||0} high, ${summary.data.medium||0} medium)`);
            else if (alerts.length) details.push(`${alerts.length} web security issue(s) detected`);
        } break;
        case 'CryptoTrace': {
            const wallet = nonErrors.find(r => r.type === 'crypto_wallet');
            if (wallet) details.push(`₿ ${wallet.data.addressType || 'Crypto'} wallet: ${wallet.data.balance || '?'} balance, ${wallet.data.txCount || 0} tx(s)`);
        } break;
        case 'URLAnalyzer': {
            const phish = nonErrors.find(r => r.type === 'phishing_check');
            const analysis = nonErrors.find(r => r.type === 'url_analysis');
            if (phish && phish.data.isPhishing) details.push(`🚨 PHISHING URL DETECTED`);
            if (analysis) details.push(`🔗 URL analysis: ${analysis.data.scanCount || 0} scan(s) found`);
        } break;
        case 'FileHash': {
            const hash = nonErrors.find(r => r.type === 'file_hash_analysis');
            const malware = nonErrors.find(r => r.type === 'malware_match');
            if (malware) details.push(`🚨 Malware match: ${malware.data.malwareFamily || 'Unknown'}`);
            if (hash) details.push(`#️⃣ ${hash.data.detections || 0}/${hash.data.totalEngines || 0} engines flagged`);
        } break;
        case 'PassiveDNS': {
            const records = nonErrors.filter(r => r.type === 'passive_dns_record');
            details.push(`📡 ${records.length} passive DNS record(s) found`);
        } break;
        case 'SMTPProbe': {
            const verify = nonErrors.find(r => r.type === 'email_verification');
            if (verify) details.push(`📧 Email ${verify.data.exists ? 'EXISTS' : 'NOT FOUND'} (MX: ${verify.data.mx_server || 'N/A'})`);
        } break;
        case 'CarrierLookup': {
            const info = nonErrors.find(r => r.type === 'carrier_info');
            if (info) details.push(`📱 ${info.data.carrier || 'Unknown'} (${info.data.lineType || info.data.line_type || 'unknown'}) — ${info.data.country || '?'}`);
        } break;
        case 'PhishTank': {
            const urls = nonErrors.filter(r => r.type === 'malware_url' || r.type === 'phishing_url');
            if (urls.length) details.push(`🚨 ${urls.length} malicious URL(s) found via URLhaus/PhishTank`);
        } break;
        case 'GitLabSecrets': {
            const secrets = nonErrors.filter(r => r.type === 'code_exposure' || r.type === 'leaked_secret');
            if (secrets.length) details.push(`🔑 ${secrets.length} code exposure(s) across GitLab/Bitbucket/Sourcegraph`);
        } break;
        case 'WiGLE': {
            const nets = nonErrors.filter(r => r.type === 'wifi_network');
            if (nets.length) details.push(`📶 ${nets.length} WiFi network(s) found nearby`);
        } break;
        case 'MetaExtractor': {
            const meta = nonErrors.filter(r => r.type === 'metadata_extraction');
            if (meta.length) details.push(`📄 Metadata extracted from ${meta.length} file(s)`);
        } break;
        case 'MACLookup': {
            const vendor = nonErrors.find(r => r.type === 'mac_vendor');
            if (vendor) details.push(`🏭 Vendor: ${vendor.data.vendor || 'Unknown'} (${vendor.data.oui_prefix || ''})`);
        } break;
        case 'ClaudeLeakSearch': {
            const breaches = nonErrors.filter(r => r.type === 'claude_breach_intel');
            const related = nonErrors.filter(r => r.type === 'claude_related_leak');
            const downloads = nonErrors.filter(r => r.type === 'claude_download_intel');
            const risk = nonErrors.find(r => r.type === 'claude_leak_risk');
            if (breaches.length) details.push(`🤖 ${breaches.length} breach(es) identified by Claude AI`);
            if (downloads.length) {
                const withDL = downloads.filter(d => d.data?.hasConfirmedDownloads).length;
                details.push(`📥 ${downloads.length} breach(es) investigated for downloads${withDL ? `, ${withDL} with confirmed links` : ''}`);
            }
            if (related.length) details.push(`🔗 ${related.length} related leak(s)`);
            if (risk) details.push(`⚠️  Risk: ${risk.data.overallRisk?.toUpperCase()} — ${risk.data.exposedDataTypes?.length || 0} data type(s) exposed`);
        } break;
        case 'ProxyNovaCOMB': {
            const summary = nonErrors.find(r => r.type === 'comb_summary');
            const creds = nonErrors.filter(r => r.type === 'comb_credential');
            if (summary) {
                details.push(`🔓 ${summary.data.totalRecords?.toLocaleString()} credential records in COMB dataset`);
                if (summary.data.plaintextPasswords > 0) details.push(`🚨 ${summary.data.plaintextPasswords} PLAINTEXT password(s) found!`);
                if (summary.data.hashedPasswords > 0) details.push(`#️⃣ ${summary.data.hashedPasswords} hashed password(s)`);
                if (summary.data.emailsExposed > 0) details.push(`📧 ${summary.data.emailsExposed} email(s) exposed`);
            }
            if (creds.length) details.push(`🔑 ${creds.length} unique credential pair(s) extracted`);
        } break;
        default: if (nonErrors.length) details.push(`${nonErrors.length} result(s)`);
    }
    return details;
}

function ts() { return new Date().toISOString(); }

app.get('/api/entity-graph/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    const graph = buildEntityGraph(session.results || [], session.query, session.queryType);
    res.json(graph);
});

app.get('/api/entity-graph/:id/visualization', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    const graph = buildEntityGraph(session.results || [], session.query, session.queryType);
    res.json(toVisualization(graph));
});

app.get('/api/entity-graph/:id/attack-paths', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    const graph = buildEntityGraph(session.results || [], session.query, session.queryType);
    res.json(findAttackPaths(graph));
});

app.get('/api/entity-graph/:id/pivots/:entityId', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    const graph = buildEntityGraph(session.results || [], session.query, session.queryType);
    res.json(getPivotSuggestions(graph, req.params.entityId));
});

app.get('/api/entity-graph/:id/temporal', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    const graph = buildEntityGraph(session.results || [], session.query, session.queryType);
    res.json(getTemporalAnalysis(graph));
});

app.get('/api/diff/:id1/:id2', (req, res) => {
    let s1, s2;
    if (req.params.id1.endsWith('.json')) s1 = db.getReportContent(req.params.id1);
    else s1 = aggregator.getSession(req.params.id1);
    if (req.params.id2.endsWith('.json')) s2 = db.getReportContent(req.params.id2);
    else s2 = aggregator.getSession(req.params.id2);
    if (!s1 || !s2) return res.status(404).json({ error: 'Session not found' });
    const diff = scanDiff.diffSessions(s1, s2);
    diff.report = scanDiff.generateDiffReport(diff);
    res.json(diff);
});

app.get('/api/alerts', (req, res) => {
    res.json(alertManager.loadAlertRules());
});

app.post('/api/alerts', (req, res) => {
    const rule = alertManager.createRule(req.body);
    res.json({ success: true, rule });
});

app.put('/api/alerts/:id', (req, res) => {
    const rule = alertManager.updateRule(req.params.id, req.body);
    res.json({ success: true, rule });
});

app.delete('/api/alerts/:id', (req, res) => {
    const ok = alertManager.deleteRule(req.params.id);
    res.json({ success: ok });
});

app.patch('/api/alerts/:id/toggle', (req, res) => {
    const rule = alertManager.toggleRule(req.params.id);
    res.json({ success: true, rule });
});

app.get('/api/alerts/history', (req, res) => {
    res.json(alertManager.getAlertHistory());
});

app.get('/api/monitors', (req, res) => {
    res.json(continuousMonitor.getMonitors());
});

app.post('/api/monitors', (req, res) => {
    const { query, type, intervalMinutes, alertRuleIds } = req.body;
    if (!query || !type) return res.status(400).json({ error: 'query and type required' });
    const monitor = continuousMonitor.startMonitor(query, type, intervalMinutes || 60, alertRuleIds || []);
    res.json({ success: true, monitor });
});

app.delete('/api/monitors/:id', (req, res) => {
    const ok = continuousMonitor.stopMonitor(req.params.id);
    res.json({ success: ok });
});

app.post('/api/ai/test-claude', async (req, res) => {
    const { apiKey } = req.body;
    if (!apiKey) return res.status(400).json({ ok: false, error: 'API key required' });
    const axios = require('axios');
    try {
        const r = await axios.post('https://api.anthropic.com/v1/messages', {
            model: 'claude-sonnet-4-6',
            max_tokens: 32,
            messages: [{ role: 'user', content: 'Say "ok"' }]
        }, {
            headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
            timeout: 15000
        });
        res.json({ ok: true, models: ['claude-sonnet-4-6', 'claude-haiku-4-5-20251001', 'claude-opus-4-6'] });
    } catch (e) {
        res.json({ ok: false, error: e.response?.data?.error?.message || e.message });
    }
});

const origAIConfigPost = app._router.stack.find(r => r.route && r.route.path === '/api/ai/config' && r.route.methods.post);
app.post('/api/ai/config/v2', (req, res) => {
    const allowed = [
        'ollamaUrl', 'model', 'orchestrationModel', 'analysisModel',
        'enabled', 'orchestration', 'preSelection', 'progressiveInsights',
        'fpFiltering', 'attackPath', 'maxAIWaves',
        'provider', 'claudeApiKey', 'claudeModel',
    ];
    const updates = {};
    for (const k of allowed) {
        if (req.body[k] !== undefined) updates[k] = req.body[k];
    }
    const saved = saveAIConfig(updates);
    res.json({ success: true, config: saved });
});

auth.ensureDefaultAdmin();

app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    const result = auth.authenticate(username, password);
    if (!result) return res.status(401).json({ error: 'Invalid credentials' });
    auditLog.log('login', { ip: req.ip, meta: { username } }, result.user.id);
    res.json(result);
});

app.get('/api/auth/me', (req, res) => {
    const header = req.headers.authorization;
    const token = header && header.startsWith('Bearer ') ? header.slice(7) : null;
    const payload = auth.verifyToken(token);
    if (!payload) return res.status(401).json({ error: 'Not authenticated' });
    res.json(payload);
});

app.get('/api/auth/setup-check', (req, res) => {
    res.json({ authEnabled: auth.isAuthEnabled() });
});

app.get('/api/auth/users', auth.authMiddleware, auth.requireRole('admin'), (req, res) => {
    res.json(auth.getUsers());
});

app.post('/api/auth/users', auth.authMiddleware, auth.requireRole('admin'), (req, res) => {
    const { username, password, role } = req.body;
    const result = auth.createUser(username, password, role);
    if (result.error) return res.status(400).json(result);
    auditLog.log('user_created', { meta: { username, role } }, req.user.id);
    res.json(result);
});

app.put('/api/auth/users/:id', auth.authMiddleware, auth.requireRole('admin'), (req, res) => {
    const result = auth.updateUser(req.params.id, req.body);
    if (result.error) return res.status(400).json(result);
    auditLog.log('user_updated', { meta: { userId: req.params.id, changes: Object.keys(req.body) } }, req.user.id);
    res.json(result);
});

app.delete('/api/auth/users/:id', auth.authMiddleware, auth.requireRole('admin'), (req, res) => {
    if (req.params.id === req.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
    const ok = auth.deleteUser(req.params.id);
    if (!ok) return res.status(400).json({ error: 'Cannot delete (last admin or not found)' });
    auditLog.log('user_deleted', { meta: { userId: req.params.id } }, req.user.id);
    res.json({ success: true });
});

app.get('/api/audit', (req, res) => {
    const filters = {
        action: req.query.action,
        userId: req.query.userId,
        since: req.query.since,
        query: req.query.query,
        limit: parseInt(req.query.limit) || 500,
    };
    res.json(auditLog.getLog(filters));
});

app.get('/api/audit/stats', (req, res) => {
    res.json(auditLog.getStats());
});

app.delete('/api/audit/purge', (req, res) => {
    const before = req.query.before || new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString();
    const count = auditLog.purge(before);
    res.json({ purged: count });
});

app.get('/api/engines/health', (req, res) => {
    res.json(engineHealth.getHealthSummary());
});

app.post('/api/engines/health/:name/reset', (req, res) => {
    engineHealth.resetEngine(req.params.name);
    res.json({ success: true });
});

app.post('/api/triage', (req, res) => {
    const { key, status, note } = req.body;
    const userId = req.headers['x-user-id'] || 'admin';
    const result = triage.setStatus(key, status, note, userId);
    if (!result) return res.status(400).json({ error: 'Invalid key or status' });
    auditLog.log('triage_update', { meta: { key, status } }, userId);
    res.json(result);
});

app.post('/api/triage/bulk', (req, res) => {
    const { entries } = req.body;
    const userId = req.headers['x-user-id'] || 'admin';
    const count = triage.bulkSet(entries || [], userId);
    res.json({ updated: count });
});

app.get('/api/triage/:sessionId', (req, res) => {
    let session;
    if (req.params.sessionId.endsWith('.json')) session = db.getReportContent(req.params.sessionId);
    else session = aggregator.getSession(req.params.sessionId);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    res.json(triage.getForSession(session));
});

app.get('/api/triage', (req, res) => {
    res.json(triage.getAll());
});

app.get('/api/triage-stats', (req, res) => {
    res.json(triage.getStats());
});

app.delete('/api/triage/:key', (req, res) => {
    const ok = triage.remove(decodeURIComponent(req.params.key));
    res.json({ success: ok });
});

app.get('/api/scan-diff/compare', (req, res) => {
    const { id1, id2 } = req.query;
    if (!id1 || !id2) return res.status(400).json({ error: 'id1 and id2 required' });
    let session1, session2;
    if (id1.endsWith('.json')) session1 = db.getReportContent(id1);
    else session1 = aggregator.getSession(id1);
    if (id2.endsWith('.json')) session2 = db.getReportContent(id2);
    else session2 = aggregator.getSession(id2);
    if (!session1 || !session2) return res.status(404).json({ error: 'One or both sessions not found' });
    const diff = scanDiff.diffSessions(session1, session2);
    diff.session1Query = session1.query;
    diff.session2Query = session2.query;
    diff.session1Date = session1.startTime || session1.timestamp;
    diff.session2Date = session2.startTime || session2.timestamp;
    res.json(diff);
});

app.get('/api/export/:id/preview', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });

    const sections = req.query.sections ? req.query.sections.split(',') : null;
    const html = generateHTMLReport(session, { sections });
    res.setHeader('Content-Type', 'text/html');
    res.send(html);
});

app.get('/api/report/sections', (req, res) => {
    res.json(REPORT_SECTION_REGISTRY);
});

app.get('/api/scan/profiles', (req, res) => {
    res.json(SCAN_PROFILES);
});

app.get('/api/scan/pipeline-summary', (req, res) => {
    const { queryType, profileId } = req.query;
    res.json(getPipelineSummary(queryType || 'domain', profileId || 'full'));
});

app.get('/api/engine-health', (req, res) => {
    res.json(pipelineHealth.getSummary());
});

app.post('/api/export/:id/docx', async (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });

    try {
        const { generateReport } = require('./lib/reportGenerator');
        const options = {};
        if (req.body.sections && Array.isArray(req.body.sections)) options.sections = req.body.sections;

        // Load branding if exists
        const brandingFile = path.join(__dirname, 'config', 'branding.json');
        try {
            if (fs.existsSync(brandingFile)) {
                const branding = JSON.parse(fs.readFileSync(brandingFile, 'utf8'));
                if (branding.logoPath && fs.existsSync(branding.logoPath)) options.branding = branding;
            }
        } catch {}

        const buffer = await generateReport(session, options);
        const safeName = session.query.replace(/[^a-zA-Z0-9.-]/g, '_');
        res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
        res.setHeader('Content-Disposition', `attachment; filename=OSINT_Report_${safeName}_${Date.now()}.docx`);
        auditLog.log('export_docx', { query: session.query, sessionId: req.params.id }, req.headers['x-user-id'] || 'admin');
        res.send(buffer);
    } catch (err) {
        console.error('DOCX generation error:', err);
        res.status(500).json({ error: 'Failed to generate report', details: err.message });
    }
});

const brandingDir = path.join(__dirname, 'config', 'branding');
if (!fs.existsSync(brandingDir)) fs.mkdirSync(brandingDir, { recursive: true });
const brandingUpload = multerUpload({ dest: brandingDir, limits: { fileSize: 2 * 1024 * 1024 } });

app.get('/api/branding', (req, res) => {
    const brandingFile = path.join(__dirname, 'config', 'branding.json');
    try {
        if (fs.existsSync(brandingFile)) return res.json(JSON.parse(fs.readFileSync(brandingFile, 'utf8')));
    } catch {}
    res.json({ companyName: '', logoPath: '', tagline: '' });
});

app.post('/api/branding', (req, res) => {
    const brandingFile = path.join(__dirname, 'config', 'branding.json');
    const current = (() => { try { return JSON.parse(fs.readFileSync(brandingFile, 'utf8')); } catch { return {}; } })();
    if (req.body.companyName !== undefined) current.companyName = req.body.companyName;
    if (req.body.tagline !== undefined) current.tagline = req.body.tagline;
    fs.writeFileSync(brandingFile, JSON.stringify(current, null, 2));
    res.json(current);
});

app.post('/api/branding/logo', brandingUpload.single('logo'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    const logoPath = req.file.path;
    const brandingFile = path.join(__dirname, 'config', 'branding.json');
    const current = (() => { try { return JSON.parse(fs.readFileSync(brandingFile, 'utf8')); } catch { return {}; } })();
    current.logoPath = logoPath;
    fs.writeFileSync(brandingFile, JSON.stringify(current, null, 2));
    res.json({ success: true, logoPath });
});

app.delete('/api/branding/logo', (req, res) => {
    const brandingFile = path.join(__dirname, 'config', 'branding.json');
    try {
        const current = JSON.parse(fs.readFileSync(brandingFile, 'utf8'));
        if (current.logoPath && fs.existsSync(current.logoPath)) fs.unlinkSync(current.logoPath);
        current.logoPath = '';
        fs.writeFileSync(brandingFile, JSON.stringify(current, null, 2));
    } catch {}
    res.json({ success: true });
});

app.get('/report-builder', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'report-builder.html'));
});

const rbTemplatesDir = path.join(__dirname, 'config', 'report-templates');
if (!fs.existsSync(rbTemplatesDir)) fs.mkdirSync(rbTemplatesDir, { recursive: true });
const rbUploadsDir = path.join(__dirname, 'config', 'report-uploads');
if (!fs.existsSync(rbUploadsDir)) fs.mkdirSync(rbUploadsDir, { recursive: true });
const rbImageUpload = multerUpload({ dest: rbUploadsDir, limits: { fileSize: 5 * 1024 * 1024 } });

app.get('/api/report-builder/session/:id', (req, res) => {
    let session;
    if (req.params.id.endsWith('.json')) session = db.getReportContent(req.params.id);
    else session = aggregator.getSession(req.params.id);
    if (!session) return res.status(404).json({ error: 'Session not found' });
    res.json(session);
});

app.get('/api/report-builder/templates', (req, res) => {
    try {
        const files = fs.readdirSync(rbTemplatesDir).filter(f => f.endsWith('.json'));
        const templates = files.map(f => {
            try { return JSON.parse(fs.readFileSync(path.join(rbTemplatesDir, f), 'utf8')); }
            catch { return null; }
        }).filter(Boolean);
        res.json(templates);
    } catch { res.json([]); }
});

app.post('/api/report-builder/templates', (req, res) => {
    const { name, description, sections } = req.body;
    if (!name || !sections) return res.status(400).json({ error: 'Name and sections required' });
    const safeName = name.replace(/[^a-zA-Z0-9_-]/g, '_');
    const tpl = { name, description: description || '', sections, createdAt: new Date().toISOString() };
    fs.writeFileSync(path.join(rbTemplatesDir, `${safeName}.json`), JSON.stringify(tpl, null, 2));
    res.json({ success: true, template: tpl });
});

app.delete('/api/report-builder/templates/:name', (req, res) => {
    const safeName = req.params.name.replace(/[^a-zA-Z0-9_-]/g, '_');
    const filePath = path.join(rbTemplatesDir, `${safeName}.json`);
    try { if (fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch {}
    res.json({ success: true });
});

app.post('/api/report-builder/upload-image', rbImageUpload.single('image'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    res.json({ success: true, path: req.file.path, filename: req.file.filename });
});

app.post('/api/report-builder/generate', async (req, res) => {
    const { sessionId, sections, branding } = req.body;
    if (!sessionId) return res.status(400).json({ error: 'Session ID required' });

    let session;
    if (sessionId.endsWith('.json')) session = db.getReportContent(sessionId);
    else session = aggregator.getSession(sessionId);
    if (!session) return res.status(404).json({ error: 'Session not found' });

    try {
        const { generateReport } = require('./lib/reportGenerator');
        const options = {};

        // Map builder sections to reportGenerator section IDs
        const sectionIdMap = {
            ioc_table: 'appendix_iocs',
            mitre_mapping: 'appendix_mitre',
            timeline: 'appendix_timeline',
            enumeration: 'attack_surface',  // enumeration data is in attack_surface section
            testing: 'vulnerabilities',     // testing data is in vulnerabilities section
        };
        if (sections && Array.isArray(sections)) {
            options.sections = sections.map(s => sectionIdMap[s.typeId] || s.typeId).filter(Boolean);
            options.builderConfig = sections;
        }

        // Handle branding from builder
        if (branding) {
            options.branding = {};
            if (branding.companyName) options.branding.companyName = branding.companyName;
            if (branding.logo) {
                // If logo is a base64 data URL, save it temporarily
                if (branding.logo.startsWith('data:')) {
                    const matches = branding.logo.match(/^data:image\/(\w+);base64,(.+)$/);
                    if (matches) {
                        const ext = matches[1];
                        const data = Buffer.from(matches[2], 'base64');
                        const tmpPath = path.join(rbUploadsDir, `logo_${Date.now()}.${ext}`);
                        fs.writeFileSync(tmpPath, data);
                        options.branding.logoPath = tmpPath;
                    }
                } else if (fs.existsSync(branding.logo)) {
                    options.branding.logoPath = branding.logo;
                }
            }
        }

        const buffer = await generateReport(session, options);
        const safeName = session.query.replace(/[^a-zA-Z0-9.-]/g, '_');
        res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
        res.setHeader('Content-Disposition', `attachment; filename=OSINT_Report_${safeName}_${Date.now()}.docx`);
        res.send(buffer);
    } catch (err) {
        console.error('Report builder DOCX error:', err);
        res.status(500).json({ error: 'Failed to generate report', details: err.message });
    }
});

let dashboardStatsCache = null;
let dashboardStatsCacheTime = 0;
const DASHBOARD_CACHE_TTL = 30_000; // 30 seconds

app.get('/api/dashboard/stats', async (req, res) => {
    try {
        const now = Date.now();
        if (dashboardStatsCache && (now - dashboardStatsCacheTime) < DASHBOARD_CACHE_TTL) {
            return res.json(dashboardStatsCache);
        }

        const history = await db.getReportHistoryAsync();
        const recentScans = history.slice(0, 10);
        const totalScans = history.length;
        const avgScore = totalScans > 0 ? Math.round(history.reduce((s, h) => s + (h.score || 0), 0) / totalScans) : 0;

        // Most scanned targets
        const targetCounts = {};
        for (const h of history) {
            const key = `${h.query}:${h.type}`;
            targetCounts[key] = (targetCounts[key] || 0) + 1;
        }
        const topTargets = Object.entries(targetCounts).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, c]) => {
            const [query, type] = k.split(':');
            return { query, type, count: c };
        });

        // Score distribution
        const scoreDist = { low: 0, medium: 0, high: 0, critical: 0 };
        for (const h of history) {
            if (h.score >= 80) scoreDist.critical++;
            else if (h.score >= 60) scoreDist.high++;
            else if (h.score >= 30) scoreDist.medium++;
            else scoreDist.low++;
        }

        // Engine health summary
        const health = engineHealth.getHealthSummary();
        const healthSummary = {
            total: health.length,
            healthy: health.filter(h => h.status === 'healthy').length,
            degraded: health.filter(h => h.status === 'degraded').length,
            error: health.filter(h => h.status === 'error').length,
            noKey: health.filter(h => h.status === 'no_key').length,
            untested: health.filter(h => h.status === 'untested' || h.status === 'unknown').length,
        };

        // Recent audit
        const recentAudit = auditLog.getLog({ limit: 10 });
        const triageStats = triage.getStats();

        const stats = {
            totalScans, avgScore, recentScans, topTargets, scoreDist,
            healthSummary, recentAudit, triageStats,
        };

        // Update cache
        dashboardStatsCache = stats;
        dashboardStatsCacheTime = now;

        res.json(stats);
    } catch (err) {
        console.error('Failed to compute dashboard stats:', err);
        res.status(500).json({ error: 'Failed to load dashboard stats' });
    }
});

const batchUpload = multerUpload({ storage: multerUpload.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });
batchScanner.setRunScanCallback(async (query, queryType) => {
    const session = await runScheduledScan(query, queryType);
    return session.id || session._historyFilename;
});

app.post('/api/batch/upload', batchUpload.single('file'), (req, res) => {
    let csvText;
    if (req.file) {
        csvText = req.file.buffer.toString('utf8');
    } else if (req.body.csv) {
        csvText = req.body.csv;
    } else {
        return res.status(400).json({ error: 'No CSV provided' });
    }
    const targets = batchScanner.parseCSV(csvText);
    if (targets.length === 0) return res.status(400).json({ error: 'No valid targets found. CSV must have a "query" column header.' });
    const batch = batchScanner.createBatch(targets, req.body.label);
    auditLog.log('batch_created', { meta: { batchId: batch.id, count: targets.length } }, req.headers['x-user-id'] || 'admin');
    res.json(batch);
});

app.post('/api/batch/:id/start', (req, res) => {
    const batch = batchScanner.getBatch(req.params.id);
    if (!batch) return res.status(404).json({ error: 'Batch not found' });
    // Start async — don't wait for completion
    batchScanner.startBatch(req.params.id).catch(e => console.error('Batch error:', e));
    auditLog.log('batch_started', { meta: { batchId: req.params.id } }, req.headers['x-user-id'] || 'admin');
    res.json({ success: true, message: 'Batch started' });
});

app.get('/api/batch/:id', (req, res) => {
    const batch = batchScanner.getBatch(req.params.id);
    if (!batch) return res.status(404).json({ error: 'Batch not found' });
    res.json(batch);
});

app.get('/api/batch', (req, res) => {
    res.json(batchScanner.getAllBatches());
});

app.delete('/api/batch/:id', (req, res) => {
    if (batchScanner.deleteBatch(req.params.id)) res.json({ success: true });
    else res.status(404).json({ error: 'Batch not found' });
});

app.post('/api/batch/:id/cancel', (req, res) => {
    if (batchScanner.cancelBatch(req.params.id)) res.json({ success: true });
    else res.status(404).json({ error: 'Batch not found' });
});

// SSE for batch progress
app.get('/api/batch/:id/stream', (req, res) => {
    const batch = batchScanner.getBatch(req.params.id);
    if (!batch) return res.status(404).json({ error: 'Batch not found' });

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    const listener = (data) => {
        res.write(`data: ${JSON.stringify(data)}\n\n`);
        if (data.type === 'batch_completed') res.end();
    };
    batchScanner.addProgressListener(req.params.id, listener);

    req.on('close', () => {
        batchScanner.removeProgressListeners(req.params.id);
    });
});

app.get('/api/schedules/:id/history', (req, res) => {
    // Return run history for a schedule (from audit log)
    const entries = auditLog.getLog({ action: 'scheduled_scan', limit: 50 })
        .filter(e => e.meta && e.meta.scheduleId === req.params.id);
    res.json(entries);
});

initPipelineDeps({
    calculateThreatScore, extractIOCs, buildThreatProfile, mapToATTACK, buildTimeline,
    buildEntityGraph, toVisualization,
    runFullCorrelation,
    loadAIConfig, claudeDeepLeakHunt: claudeDeepLeakHunt || (async () => []),
    filterFalsePositives, analyzeVulnerabilities, generateAttackPath, generateExecutiveSummary,
    scanDiff, alertManager, db,
});

const ENGINE_FN_MAP = new Map([
    ['whoisLookup', whoisLookup], ['dnsLookup', dnsLookup], ['dnsSecuritySearch', dnsSecuritySearch],
    ['certTransparencySearch', certTransparencySearch], ['subdomainEnum', subdomainEnum],
    ['runSubfinder', runSubfinder], ['passiveDNSSearch', passiveDNSSearch], ['asnMapperSearch', asnMapperSearch],
    ['bgpViewSearch', bgpViewSearch], ['whoisHistorySearch', whoisHistorySearch], ['ipGeoLookup', ipGeoLookup],
    ['emailPhoneProbe', emailPhoneProbe], ['emailRepSearch', emailRepSearch],
    ['smtpProbeSearch', smtpProbeSearch], ['phoneLookup', phoneLookup], ['carrierLookupSearch', carrierLookupSearch],
    ['httpxProbeSearch', httpxProbeSearch], ['techDetect', techDetect], ['sslAnalyzerSearch', sslAnalyzerSearch],
    ['wafDetect', wafDetect], ['shodanFreeSearch', shodanFreeSearch], ['shodanSearch', shodanSearch],
    ['censysSearch', censysSearch], ['shodanCvedbSearch', shodanCvedbSearch],
    ['abuseipdbSearch', abuseipdbSearch], ['greynoiseSearch', greynoiseSearch],
    ['katanaCrawlSearch', katanaCrawlSearch], ['googleDork', googleDork], ['deepDork', deepDork],
    ['duckDuckGoSearch', duckDuckGoSearch], ['waybackSearch', waybackSearch], ['urlScanSearch', urlScanSearch],
    ['webScraper', webScraper], ['webScreenshotSearch', webScreenshotSearch],
    ['secretScannerSearch', secretScannerSearch], ['domainSimilaritySearch', domainSimilaritySearch],
    ['cloudEnumSearch', cloudEnumSearch], ['metaExtractorSearch', metaExtractorSearch],
    ['urlAnalyzerSearch', urlAnalyzerSearch],
    ['nmapScan', nmapScan], ['nucleiScanSearch', nucleiScanSearch], ['runNikto', runNikto],
    ['runZapScan', runZapScan], ['runSqlmap', runSqlmap], ['cveMapSearch', cveMapSearch],
    ['aiVulnScan', aiVulnScan], ['subdomainTakeoverSearch', subdomainTakeoverSearch],
    ['hibpSearch', hibpSearch], ['breachSearch', breachSearch], ['dehashedSearch', dehashedSearch],
    ['leakCheckSearch', leakCheckSearch], ['darkWebSearch', darkWebSearch], ['telegramSearch', telegramSearch],
    ['ransomLookSearch', ransomLookSearch], ['threatFeedSearch', threatFeedSearch],
    ['abusechSearch', abusechSearch], ['phishTankSearch', phishTankSearch],
    ['githubDeepSearch', githubDeepSearch], ['gitlabSecretsSearch', gitlabSecretsSearch],
    ['pasteMonitorSearch', pasteMonitorSearch], ['claudeLeakSearch', claudeLeakSearch],
    ['hunterSearch', hunterSearch], ['vtDeepSearch', vtDeepSearch],
    ['whatsMyNameSearch', whatsMyNameSearch], ['blackbirdSearch', blackbirdSearch],
    ['cryptoTraceSearch', cryptoTraceSearch], ['fileHashSearch', fileHashSearch],
    ['macLookupSearch', macLookupSearch],
    ['bruteForceSearch', bruteForceSearch],
    ['proxyNovaSearch', proxyNovaSearch],
]);

const server = app.listen(PORT, () => {
    // Increase timeouts for long-running SSE scans
    server.timeout = 600000;        // 10 min for SSE connections
    server.keepAliveTimeout = 120000; // 2 min keepalive
    server.headersTimeout = 610000;  // Must be > server.timeout
    const allTypes = ['name', 'company', 'domain', 'phone', 'email', 'ip'];
    const totalEngines = getEnginesForType('domain').length;
    console.log(`OSINT Deep Scraper running at http://localhost:${PORT} — ${totalEngines} engines loaded`);

    // Start scheduled scan engine
    scheduler.start(runScheduledScan);
});

async function runScheduledScan(query, queryType) {
    const sessionId = aggregator.createSession(query, queryType);
    const engines   = getEnginesForType(queryType);
    await Promise.all(engines.map(async engine => {
        try {
            const results = await engine.fn(query, queryType);
            if (results && results.length) aggregator.addResults(sessionId, results);
        } catch (e) {
            aggregator.addResults(sessionId, [{ source: engine.name, type: 'error', confidence: 0, data: { error: e.message } }]);
        }
    }));
    const session = aggregator.finalize(sessionId);
    session.results      = deduplicateResults(session.results);
    session.results      = validateCVEs(session.results);
    const correlations   = generateCorrelations(session.results, query);
    if (correlations.length) session.results.push(...correlations);
    session.threatScore  = calculateThreatScore(session);
    resultCache.set(query, queryType, session);
    db.saveReport(session);
    return session;
}
