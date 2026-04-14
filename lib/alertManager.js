const fs = require('fs');
const path = require('path');
const axios = require('axios');

const ALERTS_FILE = path.join(__dirname, '../config/alerts.json');
const alertHistory = [];
const MAX_HISTORY = 100;

function ensureDir() {
    const dir = path.dirname(ALERTS_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function loadAlertRules() {
    ensureDir();
    try {
        if (fs.existsSync(ALERTS_FILE)) return JSON.parse(fs.readFileSync(ALERTS_FILE, 'utf8'));
    } catch (e) { /* ignore */ }
    return [];
}

function saveAlertRules(rules) {
    ensureDir();
    fs.writeFileSync(ALERTS_FILE, JSON.stringify(rules, null, 2));
}

function createRule(rule) {
    const rules = loadAlertRules();
    const newRule = {
        id: require('uuid').v4(),
        name: rule.name || 'Untitled Alert',
        enabled: rule.enabled !== false,
        conditions: rule.conditions || [],
        actions: rule.actions || [],
        createdAt: new Date().toISOString(),
    };
    rules.push(newRule);
    saveAlertRules(rules);
    return newRule;
}

function updateRule(id, updates) {
    const rules = loadAlertRules();
    const idx = rules.findIndex(r => r.id === id);
    if (idx === -1) return null;
    rules[idx] = { ...rules[idx], ...updates, id };
    saveAlertRules(rules);
    return rules[idx];
}

function deleteRule(id) {
    const rules = loadAlertRules();
    const filtered = rules.filter(r => r.id !== id);
    if (filtered.length === rules.length) return false;
    saveAlertRules(filtered);
    return true;
}

function toggleRule(id) {
    const rules = loadAlertRules();
    const rule = rules.find(r => r.id === id);
    if (!rule) return null;
    rule.enabled = !rule.enabled;
    saveAlertRules(rules);
    return rule;
}

function evaluateCondition(condition, session, previousSession) {
    const { field, operator, value } = condition;

    let actual;
    switch (field) {
        case 'threatScore':
            actual = session.threatScore?.score || 0;
            break;
        case 'newBreaches': {
            if (!previousSession) { actual = (session.summary?.breaches?.length || 0); break; }
            const prevBreaches = new Set((previousSession.summary?.breaches || []).map(b => b.name));
            actual = (session.summary?.breaches || []).filter(b => !prevBreaches.has(b.name)).length;
            break;
        }
        case 'newSubdomains': {
            if (!previousSession) { actual = (session.summary?.subdomains?.length || 0); break; }
            const prevSubs = new Set(previousSession.summary?.subdomains || []);
            actual = (session.summary?.subdomains || []).filter(s => !prevSubs.has(s)).length;
            break;
        }
        case 'severity':
            actual = session.threatScore?.riskLevel || 'LOW';
            break;
        case 'source':
            actual = (session.results || []).some(r => r.source === value);
            return actual;
        case 'resultType':
            actual = (session.results || []).some(r => r.type === value);
            return actual;
        case 'any_new':
            if (!previousSession) return true;
            return (session.results?.length || 0) !== (previousSession.results?.length || 0);
        default:
            return false;
    }

    switch (operator) {
        case '>': return actual > parseFloat(value);
        case '<': return actual < parseFloat(value);
        case '>=': return actual >= parseFloat(value);
        case '<=': return actual <= parseFloat(value);
        case '==': return String(actual) === String(value);
        case '!=': return String(actual) !== String(value);
        default: return false;
    }
}

function evaluateAlerts(session, previousSession) {
    const rules = loadAlertRules().filter(r => r.enabled);
    const triggered = [];

    for (const rule of rules) {
        const allMatch = rule.conditions.every(c => evaluateCondition(c, session, previousSession));
        if (allMatch) {
            triggered.push(rule);
        }
    }

    return triggered;
}

async function executeActions(triggeredRules, session) {
    for (const rule of triggeredRules) {
        const summary = {
            alert: rule.name,
            query: session.query,
            type: session.queryType,
            threatScore: session.threatScore?.score || 0,
            riskLevel: session.threatScore?.riskLevel || 'LOW',
            totalResults: session.results?.length || 0,
            timestamp: new Date().toISOString(),
        };

        for (const action of (rule.actions || [])) {
            try {
                switch (action.type) {
                    case 'webhook':
                        await axios({
                            method: action.config?.method || 'POST',
                            url: action.config?.url,
                            data: summary,
                            headers: action.config?.headers || { 'Content-Type': 'application/json' },
                            timeout: 10000,
                        });
                        break;

                    case 'slack':
                        if (action.config?.webhookUrl) {
                            const scoreColor = summary.threatScore >= 70 ? '#ef4444' : summary.threatScore >= 40 ? '#f59e0b' : '#10b981';
                            await axios.post(action.config.webhookUrl, {
                                text: `🔔 Alert: ${rule.name}`,
                                blocks: [
                                    { type: 'header', text: { type: 'plain_text', text: `🔔 ${rule.name}` } },
                                    { type: 'section', text: { type: 'mrkdwn', text: `*Target:* ${summary.query} (${summary.type})\n*Threat Score:* ${summary.threatScore}/100 (${summary.riskLevel})\n*Results:* ${summary.totalResults}` } },
                                ],
                            }, { timeout: 10000 });
                        }
                        break;

                    case 'discord':
                        if (action.config?.webhookUrl) {
                            const color = summary.threatScore >= 70 ? 0xef4444 : summary.threatScore >= 40 ? 0xf59e0b : 0x10b981;
                            await axios.post(action.config.webhookUrl, {
                                content: `🔔 **Alert: ${rule.name}**`,
                                embeds: [{
                                    title: `${summary.query} (${summary.type})`,
                                    color,
                                    fields: [
                                        { name: 'Threat Score', value: `${summary.threatScore}/100`, inline: true },
                                        { name: 'Risk Level', value: summary.riskLevel, inline: true },
                                        { name: 'Results', value: `${summary.totalResults}`, inline: true },
                                    ],
                                    timestamp: summary.timestamp,
                                }],
                            }, { timeout: 10000 });
                        }
                        break;

                    case 'email':
                        console.log(`[Alert] Would email ${action.config?.to}: ${rule.name} — ${summary.query} (score: ${summary.threatScore})`);
                        break;

                    case 'console':
                    default:
                        console.log(`[Alert] ${rule.name}: ${summary.query} — score ${summary.threatScore} (${summary.riskLevel})`);
                        break;
                }
            } catch (e) {
                console.error(`Alert action failed (${action.type}): ${e.message}`);
            }
        }

        // Record in history
        alertHistory.unshift({
            ruleId: rule.id,
            ruleName: rule.name,
            query: session.query,
            type: session.queryType,
            score: summary.threatScore,
            timestamp: summary.timestamp,
        });
        if (alertHistory.length > MAX_HISTORY) alertHistory.length = MAX_HISTORY;
    }
}

function getAlertHistory() {
    return alertHistory;
}

module.exports = {
    loadAlertRules,
    saveAlertRules,
    createRule,
    updateRule,
    deleteRule,
    toggleRule,
    evaluateAlerts,
    executeActions,
    getAlertHistory,
};
