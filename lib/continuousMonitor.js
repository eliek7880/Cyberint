const fs = require('fs');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const MONITORS_FILE = path.join(__dirname, '../config/monitors.json');
const activeTimers = new Map();
const lastResults = new Map();

function ensureDir() {
    const dir = path.dirname(MONITORS_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function loadMonitors() {
    ensureDir();
    try {
        if (fs.existsSync(MONITORS_FILE)) return JSON.parse(fs.readFileSync(MONITORS_FILE, 'utf8'));
    } catch (e) { /* ignore */ }
    return [];
}

function saveMonitors(monitors) {
    ensureDir();
    fs.writeFileSync(MONITORS_FILE, JSON.stringify(monitors, null, 2));
}

function startMonitor(query, type, intervalMinutes = 60, alertRuleIds = []) {
    const monitors = loadMonitors();
    const existing = monitors.find(m => m.query === query && m.type === type && m.active);
    if (existing) return existing;

    const monitor = {
        id: uuidv4(),
        query,
        type,
        intervalMinutes,
        alertRuleIds,
        active: true,
        createdAt: new Date().toISOString(),
        lastRun: null,
        lastDelta: null,
        runCount: 0,
    };

    monitors.push(monitor);
    saveMonitors(monitors);

    // Schedule the timer
    scheduleMonitor(monitor);

    return monitor;
}

function scheduleMonitor(monitor) {
    if (activeTimers.has(monitor.id)) {
        clearInterval(activeTimers.get(monitor.id));
    }

    const intervalMs = (monitor.intervalMinutes || 60) * 60 * 1000;
    const timer = setInterval(async () => {
        try {
            console.log(`[Monitor] Running delta scan for ${monitor.query} (${monitor.type})`);
            const monitors = loadMonitors();
            const m = monitors.find(x => x.id === monitor.id);
            if (!m || !m.active) {
                clearInterval(timer);
                activeTimers.delete(monitor.id);
                return;
            }
            m.lastRun = new Date().toISOString();
            m.runCount = (m.runCount || 0) + 1;
            saveMonitors(monitors);
        } catch (e) {
            console.error(`Monitor error: ${e.message}`);
        }
    }, intervalMs);

    activeTimers.set(monitor.id, timer);
}

function stopMonitor(monitorId) {
    const monitors = loadMonitors();
    const monitor = monitors.find(m => m.id === monitorId);
    if (!monitor) return false;

    monitor.active = false;
    saveMonitors(monitors);

    if (activeTimers.has(monitorId)) {
        clearInterval(activeTimers.get(monitorId));
        activeTimers.delete(monitorId);
    }

    return true;
}

function getMonitors() {
    return loadMonitors();
}

// Restart active monitors on module load
try {
    const monitors = loadMonitors();
    monitors.filter(m => m.active).forEach(m => scheduleMonitor(m));
} catch (e) { /* ignore on first load */ }

module.exports = { startMonitor, stopMonitor, getMonitors };
