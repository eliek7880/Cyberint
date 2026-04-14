const fs    = require('fs');
const path  = require('path');
const { v4: uuidv4 } = require('uuid');

const SCHEDULES_FILE = path.join(__dirname, '../config/schedules.json');

// In-memory schedules + timer
let schedules  = [];
let timerHandle = null;
let _runScanCb  = null; // injected by server.js

function loadSchedules() {
    try {
        if (fs.existsSync(SCHEDULES_FILE)) {
            schedules = JSON.parse(fs.readFileSync(SCHEDULES_FILE, 'utf8'));
        }
    } catch { schedules = []; }
}

function saveSchedules() {
    try {
        const dir = path.dirname(SCHEDULES_FILE);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(SCHEDULES_FILE, JSON.stringify(schedules, null, 2));
    } catch (e) { console.error('Scheduler: save failed', e.message); }
}

function getSchedules() { return schedules; }

function createSchedule({ query, queryType, intervalMinutes, label }) {
    const s = {
        id:              uuidv4(),
        query,
        queryType,
        label:           label || query,
        intervalMinutes: Math.max(5, parseInt(intervalMinutes) || 60),
        enabled:         true,
        createdAt:       new Date().toISOString(),
        lastRun:         null,
        nextRun:         new Date(Date.now() + Math.max(5, parseInt(intervalMinutes) || 60) * 60 * 1000).toISOString(),
        lastStatus:      'pending',
        runCount:        0,
    };
    schedules.push(s);
    saveSchedules();
    return s;
}

function updateSchedule(id, patch) {
    const idx = schedules.findIndex(s => s.id === id);
    if (idx === -1) return null;
    Object.assign(schedules[idx], patch);
    // Recompute nextRun if interval changed
    if (patch.intervalMinutes) {
        schedules[idx].nextRun = new Date(Date.now() + patch.intervalMinutes * 60 * 1000).toISOString();
    }
    saveSchedules();
    return schedules[idx];
}

function deleteSchedule(id) {
    const before = schedules.length;
    schedules = schedules.filter(s => s.id !== id);
    if (schedules.length !== before) { saveSchedules(); return true; }
    return false;
}

function toggleSchedule(id) {
    const s = schedules.find(s => s.id === id);
    if (!s) return null;
    s.enabled = !s.enabled;
    if (s.enabled) s.nextRun = new Date(Date.now() + s.intervalMinutes * 60 * 1000).toISOString();
    saveSchedules();
    return s;
}

async function tick() {
    const now = new Date();
    for (const s of schedules) {
        if (!s.enabled) continue;
        if (!s.nextRun || new Date(s.nextRun) > now) continue;

        // Run it
        s.lastRun    = now.toISOString();
        s.lastStatus = 'running';
        s.nextRun    = new Date(now.getTime() + s.intervalMinutes * 60 * 1000).toISOString();
        s.runCount   = (s.runCount || 0) + 1;
        saveSchedules();

        console.log(`[Scheduler] Running "${s.label}" (${s.query})`);
        if (_runScanCb) {
            try {
                await _runScanCb(s.query, s.queryType);
                s.lastStatus = 'success';
            } catch (e) {
                s.lastStatus = 'error';
                console.error(`[Scheduler] "${s.label}" failed:`, e.message);
            }
        } else {
            s.lastStatus = 'no-runner';
        }
        saveSchedules();
    }
}

function start(runScanCallback) {
    loadSchedules();
    _runScanCb = runScanCallback;
    // Check every 60 seconds
    timerHandle = setInterval(tick, 60 * 1000);
    console.log(`[Scheduler] Started — ${schedules.length} schedule(s) loaded`);
}

function stop() {
    if (timerHandle) { clearInterval(timerHandle); timerHandle = null; }
}

module.exports = { getSchedules, createSchedule, updateSchedule, deleteSchedule, toggleSchedule, start, stop, loadSchedules };
