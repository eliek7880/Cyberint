const fs = require('fs');
const path = require('path');

const CONFIG_FILE = path.join(__dirname, '..', 'config', 'api-keys.json');

const DEFAULT_CONFIG = {
    shodan: { key: '', enabled: false, label: 'Shodan', description: 'Port scanning, banner grabbing, vulnerability detection' },
    censys: { key: '', secret: '', enabled: false, label: 'Censys', description: 'Host discovery, certificate transparency, exposed services' },
    hibp: { key: '', enabled: false, label: 'Have I Been Pwned', description: 'Confirmed breach lookups for emails' },
    virustotal: { key: '', enabled: false, label: 'VirusTotal', description: 'URL/domain reputation, malware detection' },
    securitytrails: { key: '', enabled: false, label: 'SecurityTrails', description: 'Historical DNS, massive subdomain enumeration' },
    hunter: { key: '', enabled: false, label: 'Hunter.io', description: 'Email finding and verification' },
    intelx: { key: '', enabled: false, label: 'Intelligence X', description: 'Dark web, paste sites, breach data' },
    dehashed: { key: '', enabled: false, label: 'DeHashed', description: 'Full credential database search (email, username, password hash, IP)' },
    dehashed_email: { key: '', enabled: false, label: 'DeHashed Account Email', description: 'Your DeHashed account email (used with DeHashed API key)' },
    rapidapi: { key: '', enabled: false, label: 'RapidAPI', description: 'BreachDirectory and other RapidAPI breach sources' },
    leakcheck: { key: '', enabled: false, label: 'LeakCheck', description: 'Full credential leak search via LeakCheck API' },
    abuseipdb: { key: '', enabled: false, label: 'AbuseIPDB', description: 'IP abuse history — 1000 free checks/day, no CC required' },
    etherscan: { key: '', enabled: false, label: 'Etherscan', description: 'Ethereum blockchain explorer API for crypto address analysis' },
    wigle: { key: '', enabled: false, label: 'WiGLE', description: 'WiFi network OSINT — nearby wireless network discovery' },
    numverify: { key: '', enabled: false, label: 'NumVerify', description: 'Phone number validation and carrier lookup' },
};

function ensureConfigDir() {
    const dir = path.dirname(CONFIG_FILE);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
}

function loadConfig() {
    ensureConfigDir();
    try {
        if (fs.existsSync(CONFIG_FILE)) {
            const raw = fs.readFileSync(CONFIG_FILE, 'utf-8');
            const saved = JSON.parse(raw);
            // Merge with defaults to include any new keys
            const merged = { ...DEFAULT_CONFIG };
            for (const [k, v] of Object.entries(saved)) {
                if (merged[k]) {
                    merged[k] = { ...merged[k], ...v };
                }
            }
            return merged;
        }
    } catch (err) {
        console.error('Error loading config:', err.message);
    }
    return { ...DEFAULT_CONFIG };
}

function saveConfig(config) {
    ensureConfigDir();
    // Only save user-editable fields
    const toSave = {};
    for (const [k, v] of Object.entries(config)) {
        toSave[k] = {
            key: v.key || '',
            secret: v.secret || '',
            enabled: !!v.enabled,
        };
    }
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(toSave, null, 2), 'utf-8');
}

function getApiKey(service) {
    const config = loadConfig();
    const entry = config[service];
    if (entry && entry.enabled && entry.key) {
        return entry.key;
    }
    return null;
}

function getApiSecret(service) {
    const config = loadConfig();
    const entry = config[service];
    if (entry && entry.enabled && entry.secret) {
        return entry.secret;
    }
    return null;
}

function getFullConfig() {
    return loadConfig();
}

module.exports = { loadConfig, saveConfig, getApiKey, getApiSecret, getFullConfig, DEFAULT_CONFIG };
