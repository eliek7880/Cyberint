(function () {
  'use strict';

  const state = { currentType: 'domain', currentSession: null, sessions: {}, history: [], isSearching: false, crawlerMode: false, crawlerSessionId: null, scanProfile: 'full', pipelineStages: [], currentStageIndex: -1, totalEnginesInPipeline: 0, completedEnginesInPipeline: 0, discoveries: [] };

  const dom = {
    searchSection: document.getElementById('searchSection'),
    resultsSection: document.getElementById('resultsSection'),
    searchInput: document.getElementById('searchInput'),
    searchBtn: document.getElementById('searchBtn'),
    statusDot: document.getElementById('statusDot'),
    statusText: document.getElementById('statusText'),
    resultsQuery: document.getElementById('resultsQuery'),
    resultsMeta: document.getElementById('resultsMeta'),
    statTotal: document.getElementById('statTotal'),
    statBreaches: document.getElementById('statBreaches'),
    statEmails: document.getElementById('statEmails'),
    statSubdomains: document.getElementById('statSubdomains'),
    statSocial: document.getElementById('statSocial'),
    statCVEs: document.getElementById('statCVEs'),
    statPastes: document.getElementById('statPastes'),
    statPhones: document.getElementById('statPhones'),
    engineStatusBar: document.getElementById('engineStatusBar'),
    historySidebar: document.getElementById('historySidebar'),
    historyList: document.getElementById('historyList'),
    historyToggle: document.getElementById('historyToggle'),
    historyClose: document.getElementById('historyClose'),
    backBtn: document.getElementById('backBtn'),
    exportJsonBtn: document.getElementById('exportJsonBtn'),
    exportCsvBtn: document.getElementById('exportCsvBtn'),
    customReportBtn: document.getElementById('customReportBtn'),
    searchHints: document.getElementById('searchHints'),
    gaugeArc: document.getElementById('gaugeArc'),
    gaugeValue: document.getElementById('gaugeValue'),
    threatLevel: document.getElementById('threatLevel'),
    liveConsole: document.getElementById('liveConsole'),
    consoleBody: document.getElementById('consoleBody'),
    consoleProgressBar: document.getElementById('consoleProgressBar'),
    consoleEngineTracker: document.getElementById('consoleEngineTracker'),
    consoleEngineCount: document.getElementById('consoleEngineCount'),
    consoleStatus: document.getElementById('consoleStatus'),
    consoleElapsed: document.getElementById('consoleElapsed'),
    consoleMinimize: document.getElementById('consoleMinimize'),
    consoleWaveBadge: document.getElementById('consoleWaveBadge'),
    consoleWaveNum: document.getElementById('consoleWaveNum'),
    consoleStopBtn: document.getElementById('consoleStopBtn'),
    crawlerToggle: document.getElementById('crawlerToggle'),
    settingsOverlay: document.getElementById('settingsOverlay'),
    settingsBody: document.getElementById('settingsBody'),
    settingsToggle: document.getElementById('settingsToggle'),
    settingsClose: document.getElementById('settingsClose'),
    settingsSaveBtn: document.getElementById('settingsSaveBtn'),
    settingsStatus: document.getElementById('settingsStatus'),
    schedulesSidebar: document.getElementById('schedulesSidebar'),
    schedulesToggle: document.getElementById('schedulesToggle'),
    schedulesClose: document.getElementById('schedulesClose'),
    schedulesList: document.getElementById('schedulesList'),
    docsOverlay: document.getElementById('docsOverlay'),
    docsToggle: document.getElementById('docsToggle'),
    docsClose: document.getElementById('docsClose'),
    docsContent: document.getElementById('docsContent'),
    pipelineFlow: document.getElementById('pipelineFlow'),
    discoveryFeed: document.getElementById('discoveryFeed'),
    discoveryCount: document.getElementById('discoveryCount'),
    stageProgressLabel: document.getElementById('stageProgressLabel'),
    logToggle: document.getElementById('logToggle'),
    logContent: document.getElementById('logContent'),
  };

  const PLACEHOLDERS = {
    domain: 'Enter a domain (e.g. example.com)',
    name: 'Enter a person\'s name (e.g. John Doe)',
    company: 'Enter a company name (e.g. Acme Corp)',
    email: 'Enter an email address (e.g. user@example.com)',
    phone: 'Enter a phone number (e.g. +1234567890)',
    ip: 'Enter an IP address or CIDR (e.g. 1.2.3.4 or 10.0.0.0/24)',
    crypto: 'Enter a cryptocurrency address (e.g. 1A1zP1...)',
    url: 'Enter a URL to analyze (e.g. https://example.com)',
    hash: 'Enter a file hash (MD5/SHA1/SHA256)',
    mac: 'Enter a MAC address (e.g. 44:85:00:AA:BB:CC)',
  };

  let consoleTimer = null, engineList = [], completedEngines = 0;

  function init() { bindEvents(); loadHistory(); initBruteForcePanel(); }

  function initBruteForcePanel() {
    const header = document.getElementById('bruteforceToggleHeader');
    const body = document.getElementById('bruteforceBody');
    const expandBtn = document.getElementById('bruteforceExpandBtn');
    const saveBtn = document.getElementById('bfSaveBtn');
    const statusEl = document.getElementById('bfStatus');

    if (header) {
      header.addEventListener('click', () => {
        body.classList.toggle('hidden');
        expandBtn.classList.toggle('expanded');
      });
    }

    if (saveBtn) {
      saveBtn.addEventListener('click', async () => {
        await saveBruteForceConfig();
        statusEl.textContent = '✅ Saved!';
        setTimeout(() => { statusEl.textContent = ''; }, 3000);
      });
    }

    document.querySelectorAll('.bf-browse-btn').forEach(btn => {
      const mode = btn.dataset.wlBrowse;
      const fileInput = document.querySelector(`input[data-wl-file="${mode}"]`);
      const textInput = document.querySelector(`input[data-wl="${mode}"]`);

      btn.addEventListener('click', (e) => {
        e.preventDefault();
        fileInput.click();
      });

      fileInput.addEventListener('change', async () => {
        const files = fileInput.files;
        if (!files || files.length === 0) return;
        btn.textContent = '⏳ Uploading...';
        btn.disabled = true;

        const uploadedPaths = [];
        let successCount = 0;

        try {
          for (let i = 0; i < files.length; i++) {
            const fd = new FormData();
            fd.append('wordlist', files[i]);
            fd.append('mode', mode);
            const res = await fetch('/api/bruteforce/upload', { method: 'POST', body: fd });
            const data = await res.json();
            if (data.success) {
              uploadedPaths.push(data.path);
              successCount++;
            }
          }

          if (successCount > 0) {
            const existing = textInput.value.trim();
            const newValues = uploadedPaths.join(', ');
            textInput.value = existing ? `${existing}, ${newValues}` : newValues;

            btn.textContent = `✅ ${successCount}`;
            setTimeout(() => { btn.textContent = '📂'; }, 4000);
          } else {
            btn.textContent = '❌';
            setTimeout(() => { btn.textContent = '📂'; }, 3000);
          }
        } catch (err) {
          console.error('Upload failed:', err);
          btn.textContent = '❌';
          setTimeout(() => { btn.textContent = '📂'; }, 3000);
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  async function saveBruteForceConfig() {
    const enabledModes = [];
    document.querySelectorAll('.bf-mode-toggle input[type="checkbox"]').forEach(cb => {
      if (cb.checked) enabledModes.push(cb.dataset.mode);
    });
    const concurrencyEl = document.getElementById('bfConcurrency');
    const concurrency = concurrencyEl ? parseInt(concurrencyEl.value) || 20 : 20;
    const recursiveDepthEl = document.getElementById('bfRecursiveDepth');
    const recursiveDepth = recursiveDepthEl ? parseInt(recursiveDepthEl.value) || 2 : 2;
    const maxProbesEl = document.getElementById('bfMaxProbes');
    const maxProbes = maxProbesEl ? parseInt(maxProbesEl.value) || 5000 : 5000;
    const wordlists = {};

    document.querySelectorAll('.bf-wl-input').forEach(input => {
      const mode = input.dataset.wl;
      const val = input.value.trim();
      if (val) {
        wordlists[mode] = val.split(',').map(s => s.trim()).filter(Boolean);
      }
    });

    try {
      await fetch('/api/bruteforce/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabledModes, concurrency, recursiveDepth, maxProbes, wordlists }),
      });
    } catch (e) { console.error('Failed to save brute-force config:', e); }
  }

  function bindEvents() {
    document.querySelectorAll('.type-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.type-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        state.currentType = btn.dataset.type;
        dom.searchInput.placeholder = PLACEHOLDERS[state.currentType];
        dom.searchInput.focus();
      });
    });

    dom.searchBtn.addEventListener('click', performSearch);
    dom.searchInput.addEventListener('keydown', e => { if (e.key === 'Enter') performSearch(); });

    dom.searchHints.addEventListener('click', e => {
      const chip = e.target.closest('.hint-chip');
      if (chip) {
        dom.searchInput.value = chip.dataset.query;
        const type = chip.dataset.type;
        document.querySelectorAll('.type-btn').forEach(b => b.classList.remove('active'));
        document.querySelector(`[data-type="${type}"]`).classList.add('active');
        state.currentType = type;
        performSearch();
      }
    });

    dom.backBtn.addEventListener('click', showSearchView);

    // Scan profile selector
    document.querySelectorAll('.profile-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.profile-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        state.scanProfile = btn.dataset.profile;
      });
    });

    // Console log toggle
    if (dom.logToggle) {
      dom.logToggle.addEventListener('click', () => {
        const section = dom.logToggle.closest('.lif-log-section');
        if (section) section.classList.toggle('collapsed');
      });
    }

    document.querySelectorAll('.tab').forEach(tab => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
        tab.classList.add('active');
        document.getElementById(`pane-${tab.dataset.tab}`).classList.add('active');
      });
    });

    dom.historyToggle.addEventListener('click', () => { dom.historySidebar.classList.toggle('hidden'); dom.historySidebar.classList.toggle('visible'); });
    dom.historyClose.addEventListener('click', () => { dom.historySidebar.classList.add('hidden'); dom.historySidebar.classList.remove('visible'); });

    // History item click — load from API if not in memory
    dom.historyList.addEventListener('click', async e => {
      const item = e.target.closest('.history-item');
      if (!item || !item.dataset.sessionId) return;
      const sessionId = item.dataset.sessionId;

      if (!state.sessions[sessionId]) {
        const statusDiv = item.querySelector('.history-status');
        const origText = statusDiv ? statusDiv.textContent : '';
        if (statusDiv) statusDiv.textContent = 'Loading...';
        try {
          // If the ID looks like a JSON filename, load from history DB, else active session
          const endpoint = sessionId.endsWith('.json') ? `/api/history/${sessionId}` : `/api/session/${sessionId}`;
          const res = await fetch(endpoint);
          if (res.ok) {
            const sessionData = await res.json();
            // Track the filename so API calls (export, graph, etc.) can reach disk-based sessions
            if (sessionId.endsWith('.json')) sessionData._historyFilename = sessionId;
            state.sessions[sessionId] = sessionData;
          } else {
            if (statusDiv) { statusDiv.textContent = 'Expired ❌'; statusDiv.classList.add('faded'); }
            item.classList.remove('clickable'); item.classList.add('unavailable');
            return;
          }
        } catch (err) {
          if (statusDiv) statusDiv.textContent = 'Network Error';
          return;
        }
      }

      const session = state.sessions[sessionId];
      if (session) {
        state.currentSession = session;
        showResults(session);
        dom.historySidebar.classList.add('hidden');
        dom.historySidebar.classList.remove('visible');
      }
    });

    dom.exportJsonBtn.addEventListener('click', () => exportData('json'));
    dom.exportCsvBtn.addEventListener('click', () => exportData('csv'));
    dom.customReportBtn.addEventListener('click', () => openReportBuilder());
    dom.consoleMinimize.addEventListener('click', () => dom.liveConsole.classList.add('hidden'));

    dom.crawlerToggle.addEventListener('click', () => {
      dom.crawlerToggle.classList.toggle('active');
      state.crawlerMode = dom.crawlerToggle.classList.contains('active');
      dom.searchBtn.querySelector('.search-btn-text').textContent = state.crawlerMode ? '🕷 Crawl' : 'Deep Scan';

      const optionsRow = document.getElementById('crawlerOptionsRow');
      if (optionsRow) {
        optionsRow.style.display = state.crawlerMode ? 'flex' : 'none';
      }
    });

    dom.consoleStopBtn.addEventListener('click', stopCrawler);
    dom.settingsToggle.addEventListener('click', openSettings);
    dom.settingsClose.addEventListener('click', closeSettings);
    dom.settingsSaveBtn.addEventListener('click', saveSettings);
    dom.settingsOverlay.addEventListener('click', e => { if (e.target === dom.settingsOverlay) closeSettings(); });

    if (dom.schedulesToggle) dom.schedulesToggle.addEventListener('click', () => {
      dom.schedulesSidebar.classList.toggle('hidden');
      dom.schedulesSidebar.classList.toggle('visible');
      loadSchedules();
    });
    if (dom.schedulesClose) dom.schedulesClose.addEventListener('click', () => {
      dom.schedulesSidebar.classList.add('hidden');
      dom.schedulesSidebar.classList.remove('visible');
    });
    const schCreateBtn = document.getElementById('schCreateBtn');
    if (schCreateBtn) schCreateBtn.addEventListener('click', createSchedule);

    if (dom.docsToggle) dom.docsToggle.addEventListener('click', openDocs);
    if (dom.docsClose) dom.docsClose.addEventListener('click', () => dom.docsOverlay.classList.add('hidden'));
    if (dom.docsOverlay) dom.docsOverlay.addEventListener('click', e => { if (e.target === dom.docsOverlay) dom.docsOverlay.classList.add('hidden'); });

    const bfLaunchBtn = document.getElementById('bfLaunchBtn');
    if (bfLaunchBtn) {
      bfLaunchBtn.addEventListener('click', () => {
        const query = dom.searchInput.value.trim();
        if (!query) { dom.searchInput.focus(); return; }
        performBruteForce(query);
      });
    }
    const bfBackBtn = document.getElementById('bfBackBtn');
    if (bfBackBtn) bfBackBtn.addEventListener('click', () => {
      document.getElementById('bruteforceSection').classList.add('hidden');
      showSearchView();
    });
    const bfStopBtn = document.getElementById('bfStopBtn');
    if (bfStopBtn) bfStopBtn.addEventListener('click', async () => {
      try { await fetch('/api/bruteforce/stop', { method: 'POST' }); } catch (e) { }
      bfStopBtn.disabled = true;
      bfStopBtn.textContent = '⏹ Stopping...';
    });
  }

  async function performBruteForce(domain) {
    await saveBruteForceConfig();

    const bfSection = document.getElementById('bruteforceSection');
    const bfTerminal = document.getElementById('bfTerminalBody');
    const bfPhase1 = document.getElementById('bfPhase1');
    const bfPhase2 = document.getElementById('bfPhase2');
    const bfPhase3 = document.getElementById('bfPhase3');
    const bfElapsed = document.getElementById('bfElapsed');
    const bfStopBtn = document.getElementById('bfStopBtn');
    const bfViewResults = document.getElementById('bfViewResultsBtn');
    const bfProbes = document.getElementById('bfStatProbes');
    const bfHits = document.getElementById('bfStatHits');

    bfSection.classList.remove('hidden');
    dom.searchSection.classList.add('hidden');
    dom.resultsSection.classList.add('hidden');
    document.getElementById('bfTargetDomain').textContent = domain;
    bfTerminal.innerHTML = '';
    bfPhase1.className = 'bf-phase active';
    bfPhase2.className = 'bf-phase';
    bfPhase3.className = 'bf-phase';
    bfStopBtn.disabled = false;
    bfStopBtn.textContent = '⏹ Stop Scan';
    bfViewResults.classList.add('hidden');

    let probeCount = 0;
    let hitCount = 0;
    const startTime = Date.now();

    const timerInterval = setInterval(() => {
      const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
      bfElapsed.textContent = `${elapsed}s`;
    }, 100);

    function addTerminalLine(level, message) {
      const now = new Date();
      const ts = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`;
      const line = document.createElement('div');
      line.className = `console-line ${level}`;
      line.innerHTML = `<span class="console-timestamp">[${ts}]</span><span class="console-text">${escapeHtml(message)}</span>`;
      bfTerminal.appendChild(line);
      // Auto-scroll only if near bottom
      const isAtBottom = bfTerminal.scrollHeight - bfTerminal.scrollTop - bfTerminal.clientHeight < 80;
      if (isAtBottom) bfTerminal.scrollTop = bfTerminal.scrollHeight;

      if (message.includes('Progress:') || message.includes('probed') || message.match(/\d+\/\d+/)) {
        const match = message.match(/(\d+)\/(\d+)/);
        if (match) { probeCount = Math.max(probeCount, parseInt(match[1])); bfProbes.textContent = probeCount; }
        const totalMatch = message.match(/probed\s*(\d+)/i);
        if (totalMatch) { probeCount = Math.max(probeCount, parseInt(totalMatch[1])); bfProbes.textContent = probeCount; }
      }
      if (level === 'success' && (message.includes('FOUND') || message.includes('Discovered') || message.includes('\ud83d\udfe2') || message.includes('\ud83d\udfe1') || message.includes('\ud83d\udd35') || message.includes('\ud83c\udfaf'))) {
        hitCount++;
        bfHits.textContent = hitCount;
        addDiscoveryItem(message);
      }

      updateBfModeProgress(message);
    }

    function addDiscoveryItem(message) {
      const list = document.getElementById('bfDiscoveryList');
      const count = document.getElementById('bfDiscoveryCount');
      if (!list || !count) return;

      const pathMatch = message.match(/(?:\/[\w\-\.\/]+|[\w\-]+\.[\w\-\.]+)/);
      const path = pathMatch ? pathMatch[0] : message.substring(0, 60);

      const statusMatch = message.match(/(\d{3})/);
      const status = statusMatch ? statusMatch[1] : '';
      const statusColor = status === '200' ? '#10b981' : status >= '400' ? '#ef4444' : status >= '300' ? '#3b82f6' : '#a78bfa';

      const item = document.createElement('div');
      item.className = 'bf-discovery-item';
      item.innerHTML = `<span class="bf-discovery-path">${escapeHtml(path)}</span>${status ? `<span class="bf-discovery-status" style="color:${statusColor}">HTTP ${status}</span>` : ''}`;
      list.prepend(item);

      const current = parseInt(count.textContent) || 0;
      count.textContent = current + 1;
    }

    function updateBfModeProgress(message) {
      const modeMap = {
        'subdomain': 'bfModeSubdomain', 'directory': 'bfModeDirectory',
        'api': 'bfModeApi', 'backup': 'bfModeBackup', 'hidden': 'bfModeHidden',
      };
      const progressMatch = message.match(/(\d+)\/(\d+)/);
      if (!progressMatch) return;

      const current = parseInt(progressMatch[1]);
      const total = parseInt(progressMatch[2]);
      const pct = Math.round((current / total) * 100);

      const msgLower = message.toLowerCase();
      for (const [modeName, modeId] of Object.entries(modeMap)) {
        if (msgLower.includes(modeName)) {
          const bar = document.getElementById(modeId);
          if (bar) {
            const fill = bar.querySelector('.bf-mode-fill');
            const pctEl = bar.querySelector('.bf-mode-pct');
            if (fill) fill.style.width = `${pct}%`;
            if (pctEl) pctEl.textContent = `${pct}%`;
            bar.classList.add('active');
          }
          break;
        }
      }
    }

    function escapeHtml(s) {
      return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }

    let bfSessionData = null;

    try {
      // Use fetch + ReadableStream for POST SSE (EventSource only supports GET)
      const response = await fetch('/api/bruteforce/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain }),
      });

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop();

        let currentEvent = null;
        for (const line of lines) {
          if (line.startsWith('event: ')) {
            currentEvent = line.slice(7).trim();
          } else if (line.startsWith('data: ') && currentEvent) {
            try {
              const data = JSON.parse(line.slice(6));
              handleBFEvent(currentEvent, data);
            } catch (e) { /* ignore parse errors */ }
            currentEvent = null;
          }
        }
      }
    } catch (err) {
      addTerminalLine('error', `Connection error: ${err.message}`);
    }

    clearInterval(timerInterval);
    const totalElapsed = ((Date.now() - startTime) / 1000).toFixed(1);
    bfElapsed.textContent = `${totalElapsed}s`;
    bfStopBtn.disabled = true;

    function handleBFEvent(event, data) {
      switch (event) {
        case 'init':
          addTerminalLine('system', `Session ${data.sessionId} initialized`);
          break;
        case 'log':
          addTerminalLine(data.level || 'info', data.message || '');
          break;
        case 'phase':
          if (data.phase === 'bruteforce' && data.status === 'running') {
            bfPhase1.className = 'bf-phase active';
          } else if (data.phase === 'bruteforce' && data.status === 'complete') {
            bfPhase1.className = 'bf-phase complete';
          } else if (data.phase === 'osint' && data.status === 'running') {
            bfPhase2.className = 'bf-phase active';
          } else if (data.phase === 'osint' && data.status === 'complete') {
            bfPhase2.className = 'bf-phase complete';
          }
          break;
        case 'bf_complete':
          addTerminalLine('system', `Brute-force phase complete: ${data.totalFindings} finding(s) in ${data.elapsed}`);
          break;
        case 'complete':
          bfPhase3.className = 'bf-phase complete';
          bfSessionData = data;
          addTerminalLine('system', '✅ SCAN COMPLETE — Click "View Full Results" to explore findings');
          bfViewResults.classList.remove('hidden');
          bfViewResults.onclick = () => {
            bfSection.classList.add('hidden');
            state.currentSession = bfSessionData;
            showResults(bfSessionData);
          };
          break;
      }
    }
  }

  async function openSettings() {
    dom.settingsOverlay.classList.remove('hidden');
    dom.settingsBody.innerHTML = '<div class="settings-loading">Loading settings...</div>';
    dom.settingsStatus.textContent = '';
    try {
      const res = await fetch('/api/settings');
      renderSettings(await res.json());
    } catch (err) { dom.settingsBody.innerHTML = '<div class="settings-loading">Failed to load</div>'; }
  }
  function closeSettings() { dom.settingsOverlay.classList.add('hidden'); }
  function renderSettings(config) {
    dom.settingsBody.innerHTML = Object.entries(config).map(([key, s]) => {
      const badge = s.hasKey ? '<span class="settings-badge configured">Configured</span>' : '<span class="settings-badge not-configured">Not Set</span>';
      return `<div class="settings-group" data-service="${key}">
        <div class="settings-group-header"><div><span class="settings-group-title">${esc(s.label)}</span> ${badge}</div>
        <button class="settings-toggle ${s.enabled ? 'active' : ''}" data-service="${key}"></button></div>
        <div class="settings-group-desc">${esc(s.description)}</div>
        <div class="settings-input-group"><input type="password" class="settings-input" data-service="${key}" data-field="key" value="${s.hasKey ? s.key : ''}" placeholder="Enter API key..."></div>
        ${key === 'censys' ? `<span class="settings-input-label">API Secret</span><div class="settings-input-group"><input type="password" class="settings-input" data-service="${key}" data-field="secret" value="${s.hasSecret ? s.secret : ''}" placeholder="Enter API secret..."></div>` : ''}</div>`;
    }).join('');
    dom.settingsBody.querySelectorAll('.settings-toggle').forEach(b => b.addEventListener('click', () => b.classList.toggle('active')));
  }
  async function saveSettings() {
    const u = {};
    dom.settingsBody.querySelectorAll('.settings-group').forEach(g => {
      const s = g.dataset.service; u[s] = {};
      const k = g.querySelector('input[data-field="key"]'); if (k) u[s].key = k.value;
      const sc = g.querySelector('input[data-field="secret"]'); if (sc) u[s].secret = sc.value;
      const t = g.querySelector('.settings-toggle'); if (t) u[s].enabled = t.classList.contains('active');
    });
    try {
      const r = await fetch('/api/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(u) });
      const d = await r.json();
      dom.settingsStatus.textContent = '✅ ' + (d.message || 'Saved!');
      setTimeout(() => { dom.settingsStatus.textContent = ''; }, 3000);
    } catch { dom.settingsStatus.textContent = '❌ Save failed'; }
  }

  (function initSettingsTabs() {
    const tabBar = document.getElementById('settingsTabBar');
    if (!tabBar) return;
    tabBar.addEventListener('click', e => {
      const btn = e.target.closest('.settings-tab');
      if (!btn) return;
      const tab = btn.dataset.tab;
      tabBar.querySelectorAll('.settings-tab').forEach(t => t.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.settings-pane').forEach(p => p.classList.remove('active'));
      const pane = document.getElementById('settingsPane-' + tab);
      if (pane) pane.classList.add('active');
      if (tab === 'timeouts') renderTimeoutsTab();
      if (tab === 'integrations') renderIntegrationsTab();
      if (tab === 'ai') renderAITab();
    });
    const timeoutsSave = document.getElementById('timeoutsSaveBtn');
    if (timeoutsSave) timeoutsSave.addEventListener('click', saveTimeouts);
    const timeoutsReset = document.getElementById('timeoutsResetBtn');
    if (timeoutsReset) timeoutsReset.addEventListener('click', resetTimeouts);
    const integrationAdd = document.getElementById('integrationAddBtn');
    if (integrationAdd) integrationAdd.addEventListener('click', showIntegrationForm);
    const aiSave = document.getElementById('aiSaveBtn');
    if (aiSave) aiSave.addEventListener('click', saveAISettings);
  })();

  let _timeoutsData = null;
  async function renderTimeoutsTab() {
    const body = document.getElementById('timeoutsBody');
    body.innerHTML = '<div class="settings-loading">Loading engines...</div>';
    try {
      const res = await fetch('/api/engines/timeouts');
      _timeoutsData = await res.json();
      const engines = _timeoutsData.engines;
      let html = '<div class="timeout-grid">';
      engines.forEach(e => {
        const tier = e.customMs ? 'custom' : e.defaultTier.toLowerCase();
        const secs = Math.round(e.effectiveMs / 1000);
        html += `<div class="timeout-card" data-engine="${esc(e.name)}">
          <div class="timeout-card-left">
            <div class="timeout-card-name">${esc(e.name)}</div>
            <div class="timeout-card-types">${e.types.join(', ')}</div>
          </div>
          <div class="timeout-card-right">
            <span class="timeout-tier-badge ${tier}">${tier}</span>
            <input type="number" class="timeout-input" min="5" max="600" value="${secs}" data-engine="${esc(e.name)}" data-default="${Math.round(e.defaultMs / 1000)}"> <span style="font-size:10px;color:var(--text-muted)">sec</span>
          </div>
        </div>`;
      });
      html += '</div>';
      body.innerHTML = html;
      body.querySelectorAll('.timeout-input').forEach(inp => {
        inp.addEventListener('input', () => {
          const def = parseInt(inp.dataset.default);
          const cur = parseInt(inp.value);
          const card = inp.closest('.timeout-card');
          const badge = card.querySelector('.timeout-tier-badge');
          if (cur !== def) { badge.className = 'timeout-tier-badge custom'; badge.textContent = 'custom'; }
          else { const e = _timeoutsData.engines.find(x => x.name === inp.dataset.engine); badge.className = 'timeout-tier-badge ' + (e?.defaultTier?.toLowerCase() || 'fast'); badge.textContent = e?.defaultTier?.toLowerCase() || 'fast'; }
        });
      });
    } catch { body.innerHTML = '<div class="settings-loading">Failed to load</div>'; }
  }

  async function saveTimeouts() {
    const overrides = {};
    document.querySelectorAll('#timeoutsBody .timeout-input').forEach(inp => {
      const engine = inp.dataset.engine;
      const def = parseInt(inp.dataset.default);
      const val = parseInt(inp.value);
      if (val !== def && val > 0) overrides[engine] = val * 1000;
    });
    const status = document.getElementById('timeoutsStatus');
    try {
      await fetch('/api/engines/timeouts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ overrides }) });
      status.textContent = '✅ Timeouts saved! Changes apply on next scan.';
      status.style.color = 'var(--accent-green)';
      setTimeout(() => { status.textContent = ''; }, 4000);
    } catch { status.textContent = '❌ Save failed'; status.style.color = '#f87171'; }
  }

  async function resetTimeouts() {
    try {
      await fetch('/api/engines/timeouts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ overrides: {} }) });
      renderTimeoutsTab();
      const status = document.getElementById('timeoutsStatus');
      status.textContent = '🔄 Reset to defaults';
      setTimeout(() => { status.textContent = ''; }, 3000);
    } catch {}
  }

  async function renderIntegrationsTab() {
    const body = document.getElementById('integrationsBody');
    body.innerHTML = '<div class="settings-loading">Loading tools...</div>';
    try {
      const res = await fetch('/api/integrations');
      const data = await res.json();
      let html = '<div id="integrationFormContainer"></div>';
      html += '<div class="integration-grid">';
      data.tools.forEach(t => {
        const sourceClass = (t.source || 'custom').toLowerCase();
        html += `<div class="integration-card">
          <div class="integration-card-left">
            <div class="integration-card-name">${esc(t.name)}</div>
            <div class="integration-card-desc">${esc(t.description || '')}</div>
            <span class="integration-card-source ${sourceClass}">${esc(t.source || 'custom')}</span>
          </div>
          <div class="integration-card-right">
            <span class="integration-status ${t.installed ? 'installed' : 'missing'}">${t.installed ? '✅ Installed' : '❌ Missing'}</span>
            ${!t.installed ? `<button class="integration-install-btn" onclick="window._installTool(this, '${esc(t.name)}', '${esc(t.command)}', '${esc(t.source)}', \`${esc(t.installCmd)}\`, '${esc(t.description || '')}')">⬇️ Install</button>` : ''}
            ${!t.builtIn ? `<button class="pipeline-action-btn danger" style="padding:4px 8px" onclick="window._removeTool('${esc(t.name)}')">🗑️</button>` : ''}
          </div>
        </div>`;
      });
      html += '</div>';
      body.innerHTML = html;
    } catch { body.innerHTML = '<div class="settings-loading">Failed to load</div>'; }
  }

  function showIntegrationForm() {
    const container = document.getElementById('integrationFormContainer');
    if (!container) return renderIntegrationsTab().then(() => setTimeout(showIntegrationForm, 200));
    const vis = container.querySelector('.integration-add-form');
    if (vis) { container.innerHTML = ''; return; }
    container.innerHTML = `<div class="integration-add-form visible">
      <h4 style="margin:0 0 12px;color:var(--text-primary);font-size:13px">➕ Add Custom Tool</h4>
      <div class="form-row">
        <div><label>Tool Name</label><input type="text" id="intToolName" placeholder="mytool"></div>
        <div><label>Command Name</label><input type="text" id="intToolCmd" placeholder="mytool"></div>
      </div>
      <div class="form-row">
        <div><label>Source</label><select id="intToolSource">
          <option value="brew">brew</option><option value="pip3">pip3</option><option value="npm">npm</option>
          <option value="go">go install</option><option value="github">GitHub</option><option value="custom">Custom</option>
        </select></div>
        <div><label>Description</label><input type="text" id="intToolDesc" placeholder="What does this tool do?"></div>
      </div>
      <div class="form-row full">
        <div><label>Install Command</label><input type="text" id="intToolInstallCmd" placeholder="brew install mytool"></div>
      </div>
      <div style="display:flex;gap:8px;margin-top:10px">
        <button class="settings-save-btn" onclick="window._addCustomTool()">⬇️ Install & Add</button>
        <button class="pipeline-action-btn" onclick="document.getElementById('integrationFormContainer').innerHTML=''">Cancel</button>
      </div>
    </div>`;
  }

  window._installTool = async (btn, name, command, source, installCmd, description) => {
    btn.textContent = '⏳ Installing...';
    btn.classList.add('installing');
    const status = document.getElementById('integrationsStatus');
    try {
      const res = await fetch('/api/integrations/install', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, command, source, installCmd, description }),
      });
      const data = await res.json();
      if (data.success) {
        status.textContent = `✅ ${name} installed!`;
        status.style.color = 'var(--accent-green)';
        renderIntegrationsTab();
      } else {
        status.textContent = `❌ ${data.error || 'Install failed'}`;
        status.style.color = '#f87171';
        btn.textContent = '⬇️ Install';
        btn.classList.remove('installing');
      }
      setTimeout(() => { status.textContent = ''; }, 5000);
    } catch (e) {
      status.textContent = '❌ Install failed';
      status.style.color = '#f87171';
      btn.textContent = '⬇️ Install';
      btn.classList.remove('installing');
    }
  };

  window._addCustomTool = async () => {
    const name = document.getElementById('intToolName')?.value;
    const command = document.getElementById('intToolCmd')?.value;
    const source = document.getElementById('intToolSource')?.value;
    const description = document.getElementById('intToolDesc')?.value;
    const installCmd = document.getElementById('intToolInstallCmd')?.value;
    if (!name || !installCmd) return alert('Name and install command are required');
    const status = document.getElementById('integrationsStatus');
    status.textContent = '⏳ Installing...';
    try {
      const res = await fetch('/api/integrations/install', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, command: command || name, source, installCmd, description }),
      });
      const data = await res.json();
      if (data.success) {
        status.textContent = `✅ ${name} installed!`;
        status.style.color = 'var(--accent-green)';
        renderIntegrationsTab();
      } else {
        status.textContent = `❌ ${data.error}`;
        status.style.color = '#f87171';
      }
      setTimeout(() => { status.textContent = ''; }, 5000);
    } catch { status.textContent = '❌ Failed'; status.style.color = '#f87171'; }
  };

  window._removeTool = async (name) => {
    if (!confirm(`Remove ${name} from integrations?`)) return;
    await fetch('/api/integrations/' + name, { method: 'DELETE' });
    renderIntegrationsTab();
  };

  let _aiConfig = null;

  async function renderAITab() {
    const body = document.getElementById('aiBody');
    if (!body) return;
    body.innerHTML = '<div class="settings-loading">Loading AI settings...</div>';

    const safeJson = async (url, opts) => {
      try { const r = await fetch(url, opts); if (!r.ok) return null; return await r.json(); }
      catch (e) { return null; }
    };

    try {
      const [cfgData, modelsData] = await Promise.all([
        safeJson('/api/ai/config'),
        safeJson('/api/ollama/models'),
      ]);

      const serverReady = cfgData !== null;
      _aiConfig = cfgData || { ollamaUrl: 'http://localhost:11434', orchestrationModel: '', analysisModel: '', enabled: false, provider: 'ollama', claudeApiKey: '', claudeModel: 'claude-sonnet-4-6' };
      const detectedModels = modelsData?.ok ? (modelsData.models || []) : [];
      const ollamaOk = !!modelsData?.ok;
      const cfg = _aiConfig;
      const isOllama = (cfg.provider || 'ollama') === 'ollama';
      const isHybrid = cfg.provider === 'hybrid';
      const isClaude = cfg.provider === 'claude';

      const statusDot = !serverReady
        ? `<span style="color:#eab308;font-weight:600">⚠️ Restart server</span> <span style="font-size:11px;color:var(--text-muted)">— Stop & run: node server.js</span>`
        : ollamaOk
        ? `<span style="color:#10b981;font-weight:600">● Ollama connected</span> <span style="font-size:11px;color:var(--text-muted)">${detectedModels.length} model(s) available</span>`
        : `<span style="color:#94a3b8;font-weight:600">● Ollama not detected</span> <span style="font-size:11px;color:var(--text-muted)">— Click Test Connection</span>`;

      const mkOptions = (selected) => detectedModels.length
        ? `<option value="">— Select model —</option>` + detectedModels.map(m => `<option value="${esc(m)}"${selected === m ? ' selected' : ''}>${esc(m)}</option>`).join('')
        : `<option value="${esc(selected || '')}">${selected || '— No models detected —'}</option>`;

      const toggle = (id, checked, label, desc, color='139,92,246') =>
        `<div style="display:flex;align-items:center;gap:12px;margin-bottom:10px;padding:10px 12px;background:rgba(${color},0.05);border:1px solid rgba(${color},0.15);border-radius:8px">
          <label class="toggle-switch" style="flex-shrink:0"><input type="checkbox" id="${id}" ${checked ? 'checked' : ''}><span class="toggle-slider"></span></label>
          <div><div style="font-size:12px;font-weight:600;color:var(--text-primary)">${label}</div><div style="font-size:11px;color:var(--text-muted);margin-top:2px">${desc}</div></div>
        </div>`;

      const secTitle = (t) => `<div style="font-size:11px;font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin:18px 0 10px">${t}</div>`;

      body.innerHTML = `
        ${secTitle('🤖 AI Provider')}
        <div style="display:flex;gap:8px;margin-bottom:14px">
          <button id="aiProvOllama" class="settings-save-btn" style="flex:1;padding:10px;border-radius:8px;font-size:12px;font-weight:600;transition:all .2s;${isOllama ? 'background:var(--accent);color:#fff;border-color:var(--accent)' : 'background:rgba(255,255,255,0.04);color:var(--text-muted);border:1px solid rgba(255,255,255,0.1)'}">
            🦙 Ollama <span style="display:block;font-size:10px;font-weight:400;margin-top:2px">Local / Free</span>
          </button>
          <button id="aiProvClaude" class="settings-save-btn" style="flex:1;padding:10px;border-radius:8px;font-size:12px;font-weight:600;transition:all .2s;${isClaude ? 'background:var(--accent);color:#fff;border-color:var(--accent)' : 'background:rgba(255,255,255,0.04);color:var(--text-muted);border:1px solid rgba(255,255,255,0.1)'}">
            🧠 Claude API <span style="display:block;font-size:10px;font-weight:400;margin-top:2px">Anthropic Cloud</span>
          </button>
          <button id="aiProvHybrid" class="settings-save-btn" style="flex:1;padding:10px;border-radius:8px;font-size:12px;font-weight:600;transition:all .2s;${isHybrid ? 'background:linear-gradient(135deg,#8b5cf6,#3b82f6);color:#fff;border-color:#8b5cf6' : 'background:rgba(255,255,255,0.04);color:var(--text-muted);border:1px solid rgba(255,255,255,0.1)'}">
            ⚡ Hybrid <span style="display:block;font-size:10px;font-weight:400;margin-top:2px">Ollama + Claude</span>
          </button>
        </div>
        ${isHybrid ? `<div style="font-size:11px;color:#a78bfa;padding:8px 12px;background:rgba(139,92,246,0.08);border:1px solid rgba(139,92,246,0.2);border-radius:6px;margin-bottom:12px">⚡ <strong>Hybrid mode:</strong> Ollama handles orchestration, analysis, attack paths & correlation. Claude handles breach intelligence & leak search.</div>` : ''}
        <input type="hidden" id="aiProvider" value="${esc(cfg.provider || 'ollama')}">

        <div id="aiOllamaSection" style="display:${isOllama || isHybrid ? 'block' : 'none'}">
        ${secTitle('🔌 Ollama Connection')}
        <div style="display:flex;gap:10px;align-items:center;margin-bottom:6px">
          <div style="flex:1">
            <label class="settings-label">Ollama URL</label>
            <input id="aiOllamaUrl" class="settings-input" type="text" value="${esc(cfg.ollamaUrl || 'http://localhost:11434')}" placeholder="http://localhost:11434" style="font-family:var(--font-mono);font-size:12px">
          </div>
          <button id="aiTestBtn" class="settings-save-btn" style="margin-top:20px;padding:8px 14px;white-space:nowrap">🔌 Test</button>
          <button id="aiRefreshModels" class="settings-save-btn" style="margin-top:20px;padding:8px 10px;white-space:nowrap;font-size:11px">🔄</button>
        </div>
        <div id="aiConnectionStatus" style="font-size:12px;padding:4px 0 10px">${statusDot}</div>

        ${secTitle('🧠 Two-Model Architecture')}
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:6px">
          <div>
            <label class="settings-label" style="display:flex;align-items:center;gap:6px">⚡ Orchestration Model <span style="font-size:10px;color:var(--text-muted);font-weight:400">(fast)</span></label>
            <select id="aiOrchModel" class="settings-input" style="appearance:none;cursor:pointer">${mkOptions(cfg.orchestrationModel || cfg.model)}</select>
            <div style="font-size:10px;color:var(--text-muted);margin-top:3px">Crawler waves, engine selection, progressive insights</div>
          </div>
          <div>
            <label class="settings-label" style="display:flex;align-items:center;gap:6px">🧬 Analysis Model <span style="font-size:10px;color:var(--text-muted);font-weight:400">(deep)</span></label>
            <select id="aiAnalModel" class="settings-input" style="appearance:none;cursor:pointer">${mkOptions(cfg.analysisModel || cfg.model)}</select>
            <div style="font-size:10px;color:var(--text-muted);margin-top:3px">Correlation, attack paths, executive summaries</div>
          </div>
        </div>
        ${detectedModels.length === 0 ? `<div style="font-size:11px;color:#eab308;margin-bottom:8px">⚠️ No models. Run: <code style="background:rgba(255,255,255,0.06);padding:1px 6px;border-radius:3px">ollama pull llama3.2</code></div>` : ''}
        <div style="font-size:10px;color:var(--text-muted);padding:8px 10px;background:rgba(255,255,255,0.03);border-radius:6px;margin-bottom:4px">
          💡 <strong>Recommended:</strong> Orchestration → llama3.2:3b or qwen2.5:3b &nbsp;|&nbsp; Analysis → llama3.1:8b, mistral:7b or qwen2.5:14b
        </div>
        </div>

        <div id="aiClaudeSection" style="display:${isClaude || isHybrid ? 'block' : 'none'}">
        ${secTitle('🔑 Claude API Configuration')}
        <div style="margin-bottom:10px">
          <label class="settings-label">API Key</label>
          <div style="display:flex;gap:10px;align-items:center">
            <input id="aiClaudeKey" class="settings-input" type="password" value="${esc(cfg.claudeApiKey || '')}" placeholder="sk-ant-api03-..." style="flex:1;font-family:var(--font-mono);font-size:12px">
            <button id="aiClaudeTestBtn" class="settings-save-btn" style="padding:8px 14px;white-space:nowrap">🔌 Test</button>
          </div>
          <div style="font-size:10px;color:var(--text-muted);margin-top:4px">Get your key at <a href="https://console.anthropic.com/settings/keys" target="_blank" style="color:var(--accent)">console.anthropic.com</a></div>
        </div>
        <div id="aiClaudeStatus" style="font-size:12px;padding:0 0 10px"></div>
        <div style="margin-bottom:10px">
          <label class="settings-label">Model</label>
          <select id="aiClaudeModel" class="settings-input" style="appearance:none;cursor:pointer">
            <option value="claude-sonnet-4-6"${(cfg.claudeModel||'') === 'claude-sonnet-4-6' ? ' selected' : ''}>Claude Sonnet 4.6 (fast, recommended)</option>
            <option value="claude-opus-4-6"${(cfg.claudeModel||'') === 'claude-opus-4-6' ? ' selected' : ''}>Claude Opus 4.6 (most capable)</option>
            <option value="claude-haiku-4-5-20251001"${(cfg.claudeModel||'') === 'claude-haiku-4-5-20251001' ? ' selected' : ''}>Claude Haiku 4.5 (fastest, cheapest)</option>
          </select>
        </div>
        <div style="font-size:10px;color:var(--text-muted);padding:8px 10px;background:rgba(255,255,255,0.03);border-radius:6px;margin-bottom:4px">
          💡 <strong>Claude API</strong> provides superior reasoning and correlation quality. Usage is billed per token at <a href="https://www.anthropic.com/pricing" target="_blank" style="color:var(--accent)">anthropic.com/pricing</a>
        </div>
        </div>

        ${secTitle('🕹️ Feature Toggles')}
        ${toggle('aiEnabled', cfg.enabled, 'Enable AI Integration', 'Master switch. Enables all AI features below.')}
        ${toggle('aiOrchestration', cfg.orchestration, 'Crawler Orchestration', 'AI controls which targets to scan next in crawler mode, wave by wave.')}
        ${toggle('aiPreSelection', cfg.preSelection, 'Engine Pre-Selection', 'AI picks the best engines for the target before scanning (skips irrelevant ones).')}
        ${toggle('aiProgInsights', cfg.progressiveInsights, 'Progressive Streaming Insights', 'AI emits real-time correlation insights as each engine finishes (uses orchestration model).')}
        ${toggle('aiDeepCorr', cfg.deepCorrelation !== false, 'Deep AI Correlation', 'AI correlates all results post-scan using the analysis model (augments rule-based).')}
        ${toggle('aiAttackPath', cfg.attackPath, 'Attack Path Generation', 'AI builds a step-by-step attacker playbook from collected evidence.')}
        ${toggle('aiFpFilter', cfg.fpFiltering, 'False Positive Filtering', 'AI validates social/username results and removes obvious false positives.')}

        <div style="display:flex;align-items:center;gap:12px;margin-top:4px">
          <div><label class="settings-label">Max AI Waves (crawler)</label>
            <input id="aiMaxWaves" class="settings-input" type="number" min="1" max="20" value="${cfg.maxAIWaves || 5}" style="width:70px">
          </div>
          <div style="font-size:11px;color:var(--text-muted);padding-top:16px">AI-driven crawler waves before stopping</div>
        </div>`;

      const refreshAllSelects = (models) => {
        ['aiOrchModel', 'aiAnalModel'].forEach(id => {
          const sel = document.getElementById(id);
          if (!sel) return;
          const cur = sel.value;
          sel.innerHTML = `<option value="">— Select model —</option>` + models.map(m => `<option value="${esc(m)}"${cur === m ? ' selected' : ''}>${esc(m)}</option>`).join('');
        });
      };

      document.getElementById('aiTestBtn').addEventListener('click', async () => {
        const btn = document.getElementById('aiTestBtn');
        const statusEl = document.getElementById('aiConnectionStatus');
        const url = document.getElementById('aiOllamaUrl').value.trim();
        btn.textContent = '⏳'; btn.disabled = true;
        try {
          const res = await fetch('/api/ollama/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) });
          if (!res.ok) { statusEl.innerHTML = `<span style="color:#ef4444;font-weight:600">❌ Server error ${res.status}</span> <span style="font-size:11px;color:var(--text-muted)">— Restart the server</span>`; }
          else {
            let data; try { data = await res.json(); } catch (je) { data = { ok: false, error: 'Bad response — restart server' }; }
            if (data.ok) {
              statusEl.innerHTML = `<span style="color:#10b981;font-weight:600">✅ Connected!</span> <span style="font-size:11px;color:var(--text-muted)">${data.models.length} model(s): ${data.models.slice(0, 5).join(', ')}</span>`;
              refreshAllSelects(data.models);
            } else {
              statusEl.innerHTML = `<span style="color:#ef4444;font-weight:600">❌ Ollama unreachable:</span> <span style="font-size:11px;color:var(--text-muted)">${esc(data.error || 'Cannot connect')}</span>`;
            }
          }
        } catch (e) { statusEl.innerHTML = `<span style="color:#ef4444;font-weight:600">❌ Error:</span> <span style="font-size:11px">${esc(e.message)}</span>`; }
        btn.textContent = '🔌 Test'; btn.disabled = false;
      });

      document.getElementById('aiRefreshModels').addEventListener('click', async () => {
        const url = document.getElementById('aiOllamaUrl').value.trim();
        try {
          const res = await fetch('/api/ollama/models', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) });
          if (!res.ok) return;
          const data = await res.json();
          if (data.ok && data.models.length) refreshAllSelects(data.models);
        } catch (e) { /* ignore */ }
      });

      const inactiveStyle = { background: 'rgba(255,255,255,0.04)', color: 'var(--text-muted)', borderColor: 'rgba(255,255,255,0.1)' };
      const setProvider = (prov) => {
        document.getElementById('aiProvider').value = prov;
        const olBtn = document.getElementById('aiProvOllama');
        const clBtn = document.getElementById('aiProvClaude');
        const hyBtn = document.getElementById('aiProvHybrid');
        const olSec = document.getElementById('aiOllamaSection');
        const clSec = document.getElementById('aiClaudeSection');
        // Reset all buttons
        [olBtn, clBtn, hyBtn].forEach(b => { Object.assign(b.style, inactiveStyle); });
        // Activate selected
        if (prov === 'ollama') {
          olBtn.style.background = 'var(--accent)'; olBtn.style.color = '#fff'; olBtn.style.borderColor = 'var(--accent)';
          olSec.style.display = 'block'; clSec.style.display = 'none';
        } else if (prov === 'claude') {
          clBtn.style.background = 'var(--accent)'; clBtn.style.color = '#fff'; clBtn.style.borderColor = 'var(--accent)';
          olSec.style.display = 'none'; clSec.style.display = 'block';
        } else if (prov === 'hybrid') {
          hyBtn.style.background = 'linear-gradient(135deg,#8b5cf6,#3b82f6)'; hyBtn.style.color = '#fff'; hyBtn.style.borderColor = '#8b5cf6';
          olSec.style.display = 'block'; clSec.style.display = 'block';
        }
        const existingBanner = document.querySelector('[data-hybrid-banner]');
        if (existingBanner) existingBanner.remove();
        if (prov === 'hybrid') {
          const banner = document.createElement('div');
          banner.setAttribute('data-hybrid-banner', '1');
          banner.style.cssText = 'font-size:11px;color:#a78bfa;padding:8px 12px;background:rgba(139,92,246,0.08);border:1px solid rgba(139,92,246,0.2);border-radius:6px;margin-bottom:12px';
          banner.innerHTML = '⚡ <strong>Hybrid mode:</strong> Ollama handles orchestration, analysis, attack paths & correlation. Claude handles breach intelligence & leak search.';
          document.getElementById('aiProvider').parentNode.insertBefore(banner, olSec);
        }
        const poweredBy = document.getElementById('aiPoweredBy');
        if (poweredBy) poweredBy.textContent = prov === 'hybrid' ? 'Powered by Ollama + Claude' : prov === 'claude' ? 'Powered by Claude API' : 'Powered by Ollama';
      };
      document.getElementById('aiProvOllama').addEventListener('click', () => setProvider('ollama'));
      document.getElementById('aiProvClaude').addEventListener('click', () => setProvider('claude'));
      document.getElementById('aiProvHybrid').addEventListener('click', () => setProvider('hybrid'));

      document.getElementById('aiClaudeTestBtn')?.addEventListener('click', async () => {
        const btn = document.getElementById('aiClaudeTestBtn');
        const statusEl = document.getElementById('aiClaudeStatus');
        const apiKey = document.getElementById('aiClaudeKey').value.trim();
        const model = document.getElementById('aiClaudeModel').value;
        if (!apiKey) { statusEl.innerHTML = '<span style="color:#eab308">⚠️ Enter an API key first</span>'; return; }
        btn.textContent = '⏳'; btn.disabled = true;
        try {
          const res = await fetch('/api/ai/claude/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apiKey, model }) });
          const data = await res.json();
          if (data.ok) {
            statusEl.innerHTML = `<span style="color:#10b981;font-weight:600">✅ Connected!</span> <span style="font-size:11px;color:var(--text-muted)">Model: ${esc(data.model || model)}</span>`;
          } else {
            statusEl.innerHTML = `<span style="color:#ef4444;font-weight:600">❌ Failed:</span> <span style="font-size:11px">${esc(data.error || 'Unknown error')}</span>`;
          }
        } catch (e) { statusEl.innerHTML = `<span style="color:#ef4444">❌ ${esc(e.message)}</span>`; }
        btn.textContent = '🔌 Test'; btn.disabled = false;
      });

    } catch (e) {
      body.innerHTML = `<div class="settings-loading" style="color:#ef4444">Failed: ${esc(e.message)}</div>`;
    }
  }

  async function saveAISettings() {
    const btn = document.getElementById('aiSaveBtn');
    const status = document.getElementById('aiStatus');
    if (!btn) return;
    const g = (id) => document.getElementById(id);
    const provider = g('aiProvider')?.value || 'ollama';
    const payload = {
      provider,
      ollamaUrl: (g('aiOllamaUrl')?.value || '').trim() || 'http://localhost:11434',
      orchestrationModel: g('aiOrchModel')?.value || '',
      analysisModel: g('aiAnalModel')?.value || '',
      claudeApiKey: (g('aiClaudeKey')?.value || '').trim(),
      claudeModel: g('aiClaudeModel')?.value || 'claude-sonnet-4-6',
      enabled: g('aiEnabled')?.checked || false,
      orchestration: g('aiOrchestration')?.checked || false,
      preSelection: g('aiPreSelection')?.checked || false,
      progressiveInsights: g('aiProgInsights')?.checked || false,
      deepCorrelation: g('aiDeepCorr')?.checked !== false,
      attackPath: g('aiAttackPath')?.checked || false,
      fpFiltering: g('aiFpFilter')?.checked || false,
      maxAIWaves: parseInt(g('aiMaxWaves')?.value || '5', 10) || 5,
    };
    payload.model = payload.orchestrationModel; // backward compat
    btn.disabled = true; btn.textContent = '💾 Saving...';
    try {
      const res = await fetch('/api/ai/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      let data; try { data = await res.json(); } catch (e) { data = {}; }
      if (data.success) { _aiConfig = data.config; status.textContent = '✅ Saved'; status.style.color = '#10b981'; }
      else { status.textContent = '❌ Save failed'; status.style.color = '#ef4444'; }
    } catch (e) { status.textContent = `❌ ${e.message}`; status.style.color = '#ef4444'; }
    btn.textContent = '💾 Save AI Settings'; btn.disabled = false;
    setTimeout(() => { if (status) status.textContent = ''; }, 3000);
  }

  async function stopCrawler() {
    try {
      dom.consoleStopBtn.textContent = '⏳ Stopping...'; dom.consoleStopBtn.disabled = true;
      await fetch('/api/crawler/stop', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sessionId: state.crawlerSessionId }) });
      consoleLog('warning', '🛑 Stop signal sent — finishing current wave...');
    } catch { consoleLog('error', '❌ Failed to send stop signal'); }
  }

  async function performSearch() {
    const query = dom.searchInput.value.trim();
    if (!query || state.isSearching) return;
    state.isSearching = true;
    setStatus('scanning', state.crawlerMode ? 'Crawling...' : 'Deep scanning...');
    dom.searchBtn.classList.add('loading'); dom.searchBtn.disabled = true;
    showConsole(query, state.crawlerMode);
    await saveBruteForceConfig(); // Send brute-force config before search
    const endpoint = state.crawlerMode ? '/api/search/crawl' : '/api/search/stream';
    const payload = { query, type: state.currentType, profileId: state.scanProfile };
    if (state.crawlerMode) {
      const mwEl = document.getElementById('crawlerMaxWaves');
      payload.maxWaves = mwEl ? parseInt(mwEl.value) || 0 : 0;
    }

    try {
      const response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      if (!response.ok) { const err = await response.json(); throw new Error(err.error || 'Search failed'); }
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let sseEventType = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n'); buffer = lines.pop();
        for (const line of lines) {
          if (line.startsWith('event: ')) sseEventType = line.substring(7).trim();
          else if (line.startsWith('data: ')) { try { handleSSEEvent(sseEventType, JSON.parse(line.substring(6))); } catch (e) { } }
        }
      }
      if (buffer.trim()) {
        const lines = buffer.split('\n');
        for (const line of lines) {
          if (line.startsWith('event: ')) sseEventType = line.substring(7).trim();
          else if (line.startsWith('data: ')) { try { handleSSEEvent(sseEventType, JSON.parse(line.substring(6))); } catch (e) { } }
        }
      }
    } catch (err) {
      if (state.currentSession?.results?.length > 0) {
        consoleLog('warning', `⚠️ Connection lost. Showing partial results (${state.currentSession.results.length} found).`);
        setStatus('ready', 'Partial');
        stopConsoleTimer();
        setTimeout(() => { hideConsole(); showResults(state.currentSession); }, 1500);
      } else {
        consoleLog('error', `❌ ${err.message}`); alert('Search failed: ' + err.message);
        setStatus('ready', 'Error'); hideConsole();
      }
    } finally {
      state.isSearching = false; state.crawlerSessionId = null;
      dom.searchBtn.classList.remove('loading'); dom.searchBtn.disabled = false;
    }
  }

  function handleSSEEvent(type, data) {
    switch (type) {
      case 'pipeline_init': {
        state.pipelineStages = data.stages || [];
        state.totalEnginesInPipeline = data.stages.reduce((a, s) => a + (s.engineCount || 0), 0);
        state.completedEnginesInPipeline = 0;
        renderPipelineFlowBar(data.stages);
        dom.consoleEngineCount.textContent = `0 / ${state.totalEnginesInPipeline} engines`;
        break;
      }
      case 'stage_start': {
        const baseStageId = data.stageId.replace(/^w\d+_/, '');
        state.currentStageIndex = state.pipelineStages.findIndex(s => s.id === baseStageId);
        updatePipelineStageNode(baseStageId, 'running');
        const stageEngines = data.engines || [];
        engineList = stageEngines; completedEngines = 0;
        renderEngineTracker();
        const title = document.getElementById('lifLeftTitle');
        if (title) title.textContent = `Stage ${(state.currentStageIndex + 1)}: ${data.name}`;
        if (dom.stageProgressLabel) dom.stageProgressLabel.textContent = `0/${stageEngines.length}`;
        const stText = dom.consoleStatus.querySelector('span, .lif-status-text');
        if (stText) stText.textContent = `Stage ${(state.currentStageIndex + 1)}: ${data.name}`;
        break;
      }
      case 'stage_complete': {
        const baseCompleteId = data.stageId.replace(/^w\d+_/, '');
        updatePipelineStageNode(baseCompleteId, 'complete', data.discoveries);
        if (data.contextStats) updateContextStats(data.contextStats);
        break;
      }
      case 'engine_start': {
        updateEngineTracker(data.name || data.engine, 'running', '');
        logEngineStart(data.name || data.engine, data.timestamp);
        break;
      }
      case 'engine_complete': {
        const eName = data.name || data.engine;
        completedEngines++;
        state.completedEnginesInPipeline++;
        updateEngineTracker(eName, 'done', `${data.duration || data.elapsed || ''}ms · ${data.count || data.resultCount || 0}`);
        logEngineComplete(eName, { ...data, engine: eName, resultCount: data.count || data.resultCount || 0, elapsed: data.duration || data.elapsed });
        dom.consoleEngineCount.textContent = `${state.completedEnginesInPipeline} / ${state.totalEnginesInPipeline} engines`;
        if (dom.stageProgressLabel) dom.stageProgressLabel.textContent = `${completedEngines}/${engineList.length}`;
        const pct = state.totalEnginesInPipeline > 0 ? Math.round((state.completedEnginesInPipeline / state.totalEnginesInPipeline) * 100) : 0;
        dom.consoleProgressBar.style.width = `${pct}%`;
        const stSt = dom.consoleStatus.querySelector('span, .lif-status-text');
        if (stSt) stSt.textContent = `${eName} — ${data.count || data.resultCount || 0} results`;
        updateLiveStats({ engine: eName, resultCount: data.count || data.resultCount || 0 });
        break;
      }
      case 'engine_skip': {
        updateEngineTracker(data.name || data.engine, 'done', 'skipped');
        completedEngines++;
        state.completedEnginesInPipeline++;
        if (dom.stageProgressLabel) dom.stageProgressLabel.textContent = `${completedEngines}/${engineList.length}`;
        break;
      }
      case 'engine_error': {
        const errName = data.name || data.engine;
        completedEngines++;
        state.completedEnginesInPipeline++;
        updateEngineTracker(errName, 'error', data.duration || data.elapsed || '');
        logEngineError(errName, { ...data, engine: errName, elapsed: data.duration || data.elapsed });
        dom.consoleEngineCount.textContent = `${state.completedEnginesInPipeline} / ${state.totalEnginesInPipeline} engines`;
        if (dom.stageProgressLabel) dom.stageProgressLabel.textContent = `${completedEngines}/${engineList.length}`;
        const errPct = state.totalEnginesInPipeline > 0 ? Math.round((state.completedEnginesInPipeline / state.totalEnginesInPipeline) * 100) : 0;
        dom.consoleProgressBar.style.width = `${errPct}%`;
        break;
      }
      case 'engine_progress': {
        const progEngine = data.name || data.engine || 'Engine';
        const progMsg = data.message || '';
        const progLevel = data.level || 'detail';
        if (progMsg) {
          consoleLog(progLevel, `[${progEngine}] ${progMsg}`);
        }
        break;
      }
      case 'discovery': {
        addDiscoveryItem(data);
        break;
      }
      case 'context_update': {
        const ctxStats = data.stats || data;
        if (ctxStats && (ctxStats.subdomains !== undefined || ctxStats.ips !== undefined)) {
          updateContextStats(ctxStats);
        }
        break;
      }
      case 'pipeline_progress': {
        const pctVal = data.percent || 0;
        dom.consoleProgressBar.style.width = `${pctVal}%`;
        break;
      }

      case 'init':
        if (!state.pipelineStages.length) {
          engineList = data.engines || []; completedEngines = 0; renderEngineTracker(); resetEngineLogs();
          dom.consoleEngineCount.textContent = `0 / ${data.engineCount} engines`;
        }
        if (data.crawler) {
          state.crawlerSessionId = data.sessionId;
          dom.consoleStopBtn.classList.remove('hidden'); dom.consoleStopBtn.textContent = 'Stop Crawler'; dom.consoleStopBtn.disabled = false;
          dom.consoleWaveBadge.classList.remove('hidden');
        }
        break;
      case 'log': consoleLog(data.level || 'info', data.message); break;
      case 'wave_start': dom.consoleWaveNum.textContent = data.wave; dom.consoleProgressBar.style.width = '0%'; completedEngines = 0; break;
      case 'wave_complete': { const wcEl = dom.consoleStatus.querySelector('span, .lif-status-text'); if (wcEl) wcEl.textContent = `Wave ${data.wave}: ${data.totalResults} total results`; } break;
      case 'ai_analysis': {
        if (data.insights && data.insights.length) {
          consoleLog('warning', `AI Wave ${data.wave} Analysis [${data.riskLevel || 'MEDIUM'}]:`);
          data.insights.forEach(i => consoleLog('detail', `   ${i}`));
        }
        if (data.summary) consoleLog('info', data.summary);
        if (data.isDone) consoleLog('success', 'AI: Investigation complete');
        break;
      }
      case 'ai_stream_insight': {
        const sev = data.severity || 'MEDIUM';
        consoleLog(sev === 'CRITICAL' || sev === 'HIGH' ? 'warning' : 'detail',
          `AI [${data.engine}]: ${data.insight}`);
        if (data.recommendation) consoleLog('detail', `   ${data.recommendation}`);
        break;
      }
      case 'complete':
        state.currentSession = data;
        addToHistory(data);
        setStatus('ready', 'Complete');
        dom.consoleProgressBar.style.width = '100%';
        // Mark all remaining stages complete
        state.pipelineStages.forEach(s => updatePipelineStageNode(s.id, 'complete'));
        const stEl = dom.consoleStatus.querySelector('span, .lif-status-text'); if (stEl) stEl.textContent = 'Scan complete!';
        dom.consoleStopBtn.classList.add('hidden');
        stopConsoleTimer();
        updateLiveStatsFinal(data);
        setTimeout(() => { hideConsole(); showResults(data); }, 2000);
        break;
    }
  }

  const STAGE_ICONS = { recon: '&#x1F50D;', enrich: '&#x2699;', discover: '&#x1F578;', enumerate: '&#x1F528;', vuln: '&#x1F6E1;', intel: '&#x1F4E1;', social: '&#x1F465;', correlate: '&#x1F517;', ai_enrich: '&#x1F916;' };
  const STAGE_SHORT = { 'RECONNAISSANCE': 'RECON', 'ENRICHMENT': 'ENRICH', 'DEEP DISCOVERY': 'DISCOVER', 'ENUMERATION & BRUTE-FORCE': 'ENUM', 'VULNERABILITY ASSESSMENT': 'VULN', 'INTELLIGENCE GATHERING': 'INTEL', 'SOCIAL & IDENTITY': 'SOCIAL', 'CORRELATION & SCORING': 'CORRELATE', 'AI ANALYSIS': 'AI' };
  function renderPipelineFlowBar(stages) {
    if (!dom.pipelineFlow) return;
    dom.pipelineFlow.innerHTML = stages.map((s, i) => {
      const icon = STAGE_ICONS[s.id] || '&#x25CF;';
      const shortName = STAGE_SHORT[(s.name || '').toUpperCase()] || s.name;
      const arrow = i < stages.length - 1 ? '<div class="pipeline-arrow" id="arrow-' + s.id + '">&#x25B6;</div>' : '';
      return `<div class="pipeline-stage-node queued" id="stage-node-${s.id}" title="${s.name}: ${s.engineCount || s.engines} engines">
        <div class="pipeline-stage-icon">${icon}</div>
        <div class="pipeline-stage-name">${shortName}</div>
        <div class="pipeline-stage-meta" id="stage-meta-${s.id}"></div>
      </div>${arrow}`;
    }).join('');
  }

  function updatePipelineStageNode(stageId, status, discoveries) {
    const baseId = stageId.replace(/^w\d+_/, '');
    const node = document.getElementById('stage-node-' + baseId) || document.getElementById('stage-node-' + stageId);
    if (!node) return;
    node.className = 'pipeline-stage-node ' + status;
    if (status === 'complete' && discoveries) {
      const meta = document.getElementById('stage-meta-' + baseId) || document.getElementById('stage-meta-' + stageId);
      if (meta) {
        const parts = [];
        if (discoveries.subdomains) parts.push(discoveries.subdomains + ' subs');
        if (discoveries.ips) parts.push(discoveries.ips + ' IPs');
        if (discoveries.emails) parts.push(discoveries.emails + ' emails');
        if (discoveries.liveUrls) parts.push(discoveries.liveUrls + ' live');
        if (discoveries.vulns) parts.push(discoveries.vulns + ' vulns');
        meta.textContent = parts.slice(0, 3).join(', ');
      }
    }
    // Update arrows
    const arrow = document.getElementById('arrow-' + baseId) || document.getElementById('arrow-' + stageId);
    if (arrow) arrow.className = 'pipeline-arrow ' + (status === 'complete' ? 'done' : status === 'running' ? 'active' : '');
  }

  const _discoveryQueue = [];
  let _discoveryFlushTimer = null;
  function addDiscoveryItem(data) {
    if (!dom.discoveryFeed) return;
    state.discoveries.push(data);
    _discoveryQueue.push(data);
    if (!_discoveryFlushTimer) {
      _discoveryFlushTimer = requestAnimationFrame(_flushDiscoveryQueue);
    }
  }
  function _flushDiscoveryQueue() {
    _discoveryFlushTimer = null;
    if (!_discoveryQueue.length) return;
    const typeMap = { subdomain: 'sub', ip: 'ip', email: 'email', liveUrl: 'url', live_url: 'url', port: 'port', technology: 'tech', cve: 'cve', username: 'user', breach: 'breach' };
    const frag = document.createDocumentFragment();
    const batch = _discoveryQueue.splice(0, 50); // max 50 per frame
    for (let i = batch.length - 1; i >= 0; i--) {
      const d = batch[i];
      const badge = typeMap[d.type] || d.type || 'sub';
      const raw = d.artifact || d.value || '';
      const displayVal = typeof raw === 'object' ? (raw.name || raw.value || JSON.stringify(raw)) : String(raw);
      const item = document.createElement('div');
      item.className = 'discovery-item';
      item.innerHTML = `<span class="discovery-badge ${badge}">${badge}</span><span class="discovery-value">${escHtml(displayVal)}</span><span class="discovery-source">${escHtml(d.source || '')}</span>`;
      frag.appendChild(item);
    }
    dom.discoveryFeed.prepend(frag);
    while (dom.discoveryFeed.children.length > 200) dom.discoveryFeed.lastChild.remove();
    if (dom.discoveryCount) dom.discoveryCount.textContent = state.discoveries.length;
    if (_discoveryQueue.length) _discoveryFlushTimer = requestAnimationFrame(_flushDiscoveryQueue);
  }

  function updateContextStats(stats) {
    const set = (id, val) => { const el = document.getElementById(id); if (el && val !== undefined) el.textContent = val; };
    set('liveStatSubdomains', stats.subdomains || 0);
    set('liveStatEmails', stats.emails || 0);
    set('liveStatBreaches', stats.breaches || 0);
    set('liveStatSocial', stats.socialProfiles || 0);
    set('liveStatCVEs', stats.cves || 0);
    set('liveStatLiveUrls', stats.liveUrls || 0);
    set('liveStatPorts', stats.ports || 0);
    set('liveStatTechs', stats.technologies || 0);
    set('liveStatTotal', stats.totalResults || 0);
  }

  let engineLogs = {};

  function resetEngineLogs() { engineLogs = {}; }

  function logEngineStart(name, ts) {
    engineLogs[name] = { name, status: 'running', startTime: ts || Date.now(), endTime: null, elapsed: null, resultCount: null, error: null, warnings: [] };
  }

  function logEngineComplete(name, data) {
    if (!engineLogs[name]) engineLogs[name] = { name };
    const entry = engineLogs[name];
    entry.status      = 'success';
    entry.elapsed     = data.elapsed;
    entry.resultCount = data.resultCount;
    entry.endTime     = Date.now();
    // Flag suspiciously fast zero-result engines
    const secs = parseFloat(data.elapsed);
    if (data.resultCount === 0 && secs < 1.0) {
      entry.warnings.push('Returned 0 results in under 1s — may be misconfigured or missing API key');
      entry.status = 'warn';
    } else if (data.resultCount === 0) {
      entry.warnings.push('No results returned');
    }
  }

  function logEngineError(name, data) {
    if (!engineLogs[name]) engineLogs[name] = { name, warnings: [] };
    const entry = engineLogs[name];
    entry.status  = 'error';
    entry.elapsed = data.elapsed;
    entry.error   = data.error || 'Unknown error';
    entry.endTime = Date.now();
  }

  const liveStats = { emails: 0, breaches: 0, subdomains: 0, social: 0, cves: 0, total: 0, liveUrls: 0, ports: 0, techs: 0 };

  function updateLiveStats(data) {
    if (!data.resultCount) return;
    liveStats.total += data.resultCount;
    const el = document.getElementById('liveStatTotal');
    if (el) el.textContent = liveStats.total;

    const eng = data.engine;
    if (['BreachDetector', 'HIBP'].includes(eng)) {
      liveStats.breaches += data.resultCount;
      const b = document.getElementById('liveStatBreaches'); if (b) b.textContent = liveStats.breaches;
    }
    if (['EmailHunter', 'EmailProbe'].includes(eng)) {
      liveStats.emails += data.resultCount;
      const e = document.getElementById('liveStatEmails'); if (e) e.textContent = liveStats.emails;
    }
    if (['SubdomainEnum', 'CertTransparency', 'BruteForce'].includes(eng)) {
      liveStats.subdomains += data.resultCount;
      const s = document.getElementById('liveStatSubdomains'); if (s) s.textContent = liveStats.subdomains;
    }
    if (['WhatsMyName', 'Blackbird', 'SocialMedia'].includes(eng)) {
      liveStats.social += data.resultCount;
      const s = document.getElementById('liveStatSocial'); if (s) s.textContent = liveStats.social;
    }
    if (['CVEMap'].includes(eng)) {
      liveStats.cves += data.resultCount;
      const c = document.getElementById('liveStatCVEs'); if (c) c.textContent = liveStats.cves;
    }
  }

  function updateLiveStatsFinal(session) {
    if (!session.summary) return;
    const s = session.summary;
    const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    set('liveStatEmails', s.emails.length);
    set('liveStatBreaches', s.breaches.length);
    set('liveStatSubdomains', s.subdomains.length);
    set('liveStatSocial', s.socialProfiles.length);
    set('liveStatCVEs', (s.vulnerabilities || []).length);
    set('liveStatTotal', s.totalResults);
  }

  function resetLiveStats() {
    liveStats.emails = 0; liveStats.breaches = 0; liveStats.subdomains = 0;
    liveStats.social = 0; liveStats.cves = 0; liveStats.total = 0;
    liveStats.liveUrls = 0; liveStats.ports = 0; liveStats.techs = 0;
    ['liveStatEmails', 'liveStatBreaches', 'liveStatSubdomains', 'liveStatSocial', 'liveStatCVEs', 'liveStatTotal', 'liveStatLiveUrls', 'liveStatPorts', 'liveStatTechs']
      .forEach(id => { const el = document.getElementById(id); if (el) el.textContent = '0'; });
  }

  function showConsole(q, crawler) {
    dom.liveConsole.classList.remove('hidden'); dom.consoleBody.innerHTML = ''; dom.consoleProgressBar.style.width = '0%';
    dom.consoleEngineTracker.innerHTML = ''; dom.consoleEngineCount.textContent = '0 / 0 engines';
    const statusText = dom.consoleStatus.querySelector('span, .lif-status-text');
    if (statusText) statusText.textContent = 'Initializing pipeline...';
    dom.consoleElapsed.textContent = '0.0s';
    dom.consoleWaveBadge.classList.add('hidden'); dom.consoleStopBtn.classList.add('hidden'); dom.consoleWaveNum.textContent = '0';
    const label = document.getElementById('lifCorrLabel');
    if (label) label.textContent = '';
    // Reset pipeline state
    state.pipelineStages = []; state.currentStageIndex = -1;
    state.totalEnginesInPipeline = 0; state.completedEnginesInPipeline = 0;
    state.discoveries = [];
    if (dom.pipelineFlow) dom.pipelineFlow.innerHTML = '';
    if (dom.discoveryFeed) dom.discoveryFeed.innerHTML = '';
    if (dom.discoveryCount) dom.discoveryCount.textContent = '0';
    if (dom.stageProgressLabel) dom.stageProgressLabel.textContent = '';
    resetLiveStats();
    initLogFilters();
    const st = Date.now();
    consoleTimer = setInterval(() => { dom.consoleElapsed.textContent = `${((Date.now() - st) / 1000).toFixed(1)}s`; }, 100);
  }

  function hideConsole() { dom.liveConsole.classList.add('hidden'); stopConsoleTimer(); }
  function stopConsoleTimer() { if (consoleTimer) { clearInterval(consoleTimer); consoleTimer = null; } }
  function consoleLog(level, msg) {
    const now = new Date();
    const ts = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`;
    const el = document.createElement('div');
    // Detect phase marker messages
    const isPhaseMarker = level === 'system' && (msg.includes('▶ Phase') || msg.includes('✓ Phase'));
    el.className = `console-line ${level}${isPhaseMarker ? ' phase-marker' : ''}`;
    el.setAttribute('data-level', level);
    el.innerHTML = `<span class="console-timestamp">[${ts}]</span><span class="console-text">${escHtml(msg)}</span>`;
    dom.consoleBody.appendChild(el);
    const body = dom.consoleBody;
    const isAtBottom = body.scrollHeight - body.scrollTop - body.clientHeight < 80;
    if (isAtBottom) body.scrollTop = body.scrollHeight;
  }

  function initLogFilters() {
    const filters = document.querySelectorAll('.lif-filter-btn, .log-filter-btn');
    filters.forEach(btn => {
      btn.onclick = () => {
        filters.forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        const filter = btn.dataset.filter;
        document.querySelectorAll('#consoleBody .console-line').forEach(line => {
          if (filter === 'all') { line.style.display = ''; return; }
          const lineLevel = line.getAttribute('data-level') || '';
          line.style.display = lineLevel.includes(filter) ? '' : 'none';
        });
      };
    });
  }
  function renderEngineTracker() {
    const tracker = dom.consoleEngineTracker;
    if (!tracker) return;
    const el = document.getElementById('lifLeftTitle');
    if (el) el.textContent = 'Engines (' + engineList.length + ')';
    tracker.innerHTML = '<div class="lif-engine-grid">' +
      engineList.map(n => {
        const sid = n.replace(/[^a-zA-Z0-9_-]/g, '_');
        return `<div class="lif-engine-node pending" id="tracker-${sid}" data-engine="${n}">
          <span class="lif-node-icon">◷</span>
          <span class="lif-node-name">${n}</span>
          <span class="lif-node-meta" id="tracker-meta-${sid}"></span>
        </div>`;
      }).join('') +
      '</div>';
  }

  function updateEngineTracker(name, status, meta) {
    const sid = name.replace(/[^a-zA-Z0-9_-]/g, '_');
    const node = document.getElementById('tracker-' + sid) || document.getElementById('tracker-' + CSS.escape(name));
    if (!node) return;
    const icons = { running: '', done: '✅', error: '❌', pending: '◷' };
    node.className = `lif-engine-node ${status}`;
    const iconEl = node.querySelector('.lif-node-icon');
    if (iconEl) iconEl.textContent = status !== 'running' ? (icons[status] || '◷') : '';
    if (meta) {
      const metaEl = document.getElementById('tracker-meta-' + sid);
      if (metaEl) metaEl.textContent = meta;
    }
  }

  function deduplicateResults(results) {
    const seen = new Set();
    const KEY_FIELDS = ['domain', 'ip', 'subdomain', 'email', 'url', 'path', 'breachName', 'cveId', 'port'];
    return results.filter(r => {
      const keyData = {};
      KEY_FIELDS.forEach(f => { if (r.data && r.data[f] !== undefined && r.data[f] !== null) keyData[f] = r.data[f]; });
      const sortedKeys = Object.keys(keyData).sort();
      const sorted = {};
      sortedKeys.forEach(k => { sorted[k] = keyData[k]; });
      const compositeKey = `${r.source || ''}:${r.type || ''}:${JSON.stringify(sorted)}`;
      if (seen.has(compositeKey)) return false;
      seen.add(compositeKey);
      return true;
    });
  }

  function showResults(session) {
    session.results = deduplicateResults(session.results);
    dom.searchSection.classList.add('hidden');
    dom.resultsSection.classList.remove('hidden');
    dom.resultsQuery.textContent = session.query;
    const dur = session.endTime && session.startTime ? ((new Date(session.endTime) - new Date(session.startTime)) / 1000).toFixed(1) : '?';
    const engineCount = Object.keys(session.engineStatus || {}).length || 24;
    dom.resultsMeta.textContent = `${session.queryType.toUpperCase()} · ${session.results.length} results · ${dur}s · ${engineCount} engines`;

    const allResults = session.results || [];
    const confidentResults = allResults.filter(r => r.confidence > 0 && r.type !== 'engine_error');

    animateNumber(dom.statTotal, confidentResults.length || session.summary.totalResults || 0);

    const breachCount = allResults.filter(r =>
      r.confidence > 0 && (
        r.type === 'confirmed_breach' || r.type === 'credential_leak' ||
        r.type === 'infostealer_log' || r.type === 'leak_detail' ||
        r.type === 'comb_exposure' || r.type === 'hibp_breaches' ||
        r.type === 'dehashed_found' || r.type === 'xposed_check' ||
        r.type === 'databreach_found' || r.type === 'leak_download_found' ||
        r.type === 'claude_breach_intel' || r.type === 'claude_related_leak' || r.type === 'claude_download_intel' ||
        r.type.includes('breach') || r.type.includes('leakcheck') ||
        r.type.includes('xposed') || r.type.includes('dehashed')
      )
    ).length + (session.summary.breaches || []).length;
    animateNumber(dom.statBreaches, breachCount || (session.summary.breaches || []).length);

    animateNumber(dom.statEmails, (session.summary.emails || []).length);

    const bfSubCount = allResults.filter(r => r.type === 'subdomain_bruteforce').reduce((a, r) => a + (r.data?.totalFound || 0), 0);
    animateNumber(dom.statSubdomains, Math.max((session.summary.subdomains || []).length, bfSubCount));

    const socialCount = allResults.filter(r =>
      r.confidence > 0 && (
        r.type === 'username_match' || r.type === 'social_profile' ||
        r.type === 'linkedin_profile' || r.type === 'employee_profile' ||
        r.type === 'gravatar_profile' || r.type === 'email_social_hit' ||
        r.type === 'phone_social_hit'
      )
    ).length;
    animateNumber(dom.statSocial, Math.max(socialCount, (session.summary.socialProfiles || []).length));

    const cveDirectCount = allResults.filter(r =>
      r.confidence > 0 && (r.type === 'cve_findings' || r.type === 'cve_summary' || r.type === 'internetdb_scan')
    ).reduce((a, r) => {
      if (r.type === 'cve_summary') return a + (r.data?.totalVulnerabilities || 0);
      if (r.type === 'internetdb_scan') return a + (r.data?.cves?.length || r.data?.totalVulns || 0);
      if (r.type === 'cve_findings') return a + (r.data?.cves?.length || 0);
      return a;
    }, 0);
    const cveSummaryCount = (session.summary.vulnerabilities || []).length;
    animateNumber(dom.statCVEs, Math.max(cveDirectCount, cveSummaryCount));

    // Pastes: from summary, non-overlapping with breaches
    const pasteCount = (session.summary.pastes || []).length + allResults.filter(r =>
      r.confidence > 0 && (r.type === 'paste_found' || r.type === 'paste_exposure')
    ).length;
    animateNumber(dom.statPastes, pasteCount || (session.summary.pastes || []).length);

    animateNumber(dom.statPhones, (session.summary.phones || []).length);

    const vulnCount = allResults.filter(r => r.confidence > 0 && (
      r.source === 'WebSecurityScanner' || r.source === 'Nikto' || r.source === 'Nuclei' ||
      r.source === 'ZAPScan' || r.source === 'SQLMap' ||
      r.type === 'ai_vuln_assessment' || r.type === 'kev_alert'
    )).length;
    const statVulnsEl = document.getElementById('statVulns');
    if (statVulnsEl) animateNumber(statVulnsEl, vulnCount);

    if (session.threatScore) renderThreatGauge(session.threatScore);
    renderEngineStatus(session.engineStatus);
    populateSourceFilter(session);
    updateTabBadges(session);

    const _renderedTabs = new Set(['dashboard']);
    const _tabRenderers = {
      dashboard: renderDashboardTab,
      attack: renderAttackSurfaceTab,
      intelligence: renderIntelligenceTab,
      vulns: renderVulnsTab,
      testing: renderTestingTab,
      social: renderSocialTab,
      enumeration: renderEnumerationTab,
      timeline: renderTimelineTab,
      pipeline: renderPipelineTab,
      raw: renderRawTab,
      diff: renderDiffTab,
    };
    function _safeRender(tabId) {
      if (_renderedTabs.has(tabId)) return;
      _renderedTabs.add(tabId);
      const fn = _tabRenderers[tabId];
      if (!fn) return;
      try { fn(session); } catch(e) {
        console.error(`render ${tabId} error:`, e);
        const p = document.getElementById('pane-' + tabId);
        if (p) p.innerHTML = '<div style="color:#ef4444;padding:20px">Render error: ' + e.message + '</div>';
      }
    }
    try { renderDashboardTab(session); } catch(e) { console.error('renderDashboardTab error:', e); const p = document.getElementById('pane-dashboard'); if (p) p.innerHTML = '<div style="color:#ef4444;padding:20px">Render error: ' + e.message + '</div>'; }
    document.querySelectorAll('.tab').forEach(t => {
      t.addEventListener('click', () => _safeRender(t.dataset.tab));
    });
    try { showAIChatFab(session); } catch(e) { console.error('showAIChatFab error:', e); }

    try {
      const _r = session.results || [];
      const enumTab = document.getElementById('tab-enumeration');
      if (enumTab) {
        const enumCheck = r =>
          r.source === 'BruteForce' || r.source === 'Subfinder' || r.source === 'SubdomainEnum' ||
          r.source === 'HTTPX' || r.source === 'Katana' || r.source === 'PassiveDNS' ||
          r.source === 'SecretScanner' ||
          r.source === 'WebScraper' || r.source === 'MetaExtractor' || r.source === 'URLScan' ||
          r.source === 'WebScreenshot' || r.source === 'Wayback' || r.source === 'CertTransparency';
        const hasEnum = _r.some(enumCheck);
        enumTab.style.display = hasEnum ? '' : 'none';
        const enumBadge = enumTab.querySelector('.tab-badge');
        if (enumBadge && hasEnum) enumBadge.textContent = _r.filter(enumCheck).length;
      }
      const testTab = document.getElementById('tab-testing');
      if (testTab) {
        const testSources = new Set(['SQLMap','WebSecurityScanner','ZAPScan','ZapScan','Nikto','CVEValidator','AIVulnValidator']);
        const testTypes = new Set(['sql_injection_found','sql_injection_tested','sqli_forms_tested','xss_found','xss_tested','command_injection','lfi_found','authentication_test','brute_force_login','session_vuln','exposed_sensitive_file','admin_panel_found','security_misconfiguration','cve_validation_summary','ai_vuln_validation_summary','missing_security_header','no_https_redirect','web_security_issue','nikto_summary','zap_summary']);
        const hasValidatedCVEs = _r.some(r => r.data?.aiValidation);
        const hasTesting = _r.some(r => testTypes.has(r.type) || testSources.has(r.source)) || hasValidatedCVEs;
        testTab.style.display = hasTesting ? '' : 'none';
        const testBadge = testTab.querySelector('.tab-badge');
        if (testBadge && hasTesting) {
          const validated = _r.filter(r => r.data?.aiValidation);
          const scanner = _r.filter(r => testSources.has(r.source) || testTypes.has(r.type));
          testBadge.textContent = new Set([...validated, ...scanner]).size;
        }
      }
    } catch(e) { console.error('Tab visibility check error:', e); }

    const diffTab = document.getElementById('tab-diff');
    if (diffTab && session._diff) diffTab.style.display = '';
    const diffBadge = document.getElementById('badge-diff');
    if (diffBadge && session._diff) diffBadge.textContent = session._diff.added?.length || '';

    const tlBadge = document.getElementById('badge-timeline');
    if (tlBadge && session.timeline) tlBadge.textContent = session.timeline.totalEvents || '';

    document.querySelectorAll('.tab').forEach(t => {
      t.addEventListener('click', (e) => {
        const tab = e.currentTarget.dataset.tab;
        if (tab === 'graph' && state.currentSession) {
          const s = typeof state.currentSession === 'object' ? state.currentSession : state.sessions[state.currentSession];
          if (s) renderGraphTab(s);
        }
      });
    });
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
    const dashTab = document.getElementById('tab-dashboard');
    const dashPane = document.getElementById('pane-dashboard');
    if (dashTab) dashTab.classList.add('active');
    if (dashPane) dashPane.classList.add('active');
  }

  function updateTabBadges(session) {
    const r = session.results || [];
    const conf = x => x.confidence > 0;

    const counts = {
      dashboard: r.filter(x => conf(x)).length,
      attack: r.filter(x => conf(x) && (
        x.type === 'host_scan' || x.type === 'exposed_host' || x.type === 'port_scan' ||
        x.type === 'waf_detection' || x.type === 'cloud_bucket_public' || x.type === 'cloud_bucket_private' ||
        x.type === 'subdomain_found' || x.type === 'subdomain_bruteforce' || x.type === 'live_host' ||
        x.source === 'Shodan' || x.source === 'Censys' || x.source === 'NmapScan' || x.source === 'WAFDetect' ||
        x.source === 'CloudEnum' || x.source === 'SubdomainEnum' || x.source === 'Subfinder' ||
        x.source === 'HTTPX' || x.source === 'TechDetect' || x.source === 'SSLAnalyzer'
      )).length,
      intelligence: r.filter(x => conf(x) && (
        x.type === 'confirmed_breach' || x.type === 'infostealer_log' || x.type === 'comb_exposure' ||
        x.type === 'dehashed_found' || x.type.includes('breach') || x.type.includes('leak') ||
        x.type.includes('xposed') || x.type.includes('hibp') || x.source === 'BreachDetector' ||
        x.source === 'ThreatFeed' || x.source === 'AbuseCH' || x.source === 'GreyNoise' ||
        x.source === 'AbuseIPDB' || x.source === 'VTDeep' || x.source === 'EmailHunter' ||
        x.type === 'threat_intel' || x.type === 'malware_feed' || x.type === 'ransomware_victim' ||
        x.type === 'email_found' || x.type === 'email_verification'
      )).length,
      vulns: r.filter(x => conf(x) && (
        x.source === 'Nuclei' ||
        ((x.source === 'CVEMap' || x.type === 'cve_findings' || x.type === 'kev_alert' || x.type === 'poc_available') && !x.data?.aiValidation) ||
        (x.source === 'ShodanCVEDB' && x.type === 'shodancvedb_cve' && !x.data?.aiValidation) ||
        x.type === 'ai_vuln_assessment' || x.type === 'correlation_insight'
      )).length,
      social: r.filter(x => conf(x) && (
        x.type === 'username_match' || x.type === 'social_profile' ||
        x.type === 'linkedin_profile' || x.type === 'employee_profile' || x.type === 'gravatar_profile'
      )).length,
      enumeration: r.filter(x => conf(x) && (
        x.source === 'BruteForce' || x.source === 'Subfinder' || x.source === 'SubdomainEnum' ||
        x.source === 'CertTransparency' || x.source === 'HTTPX' || x.source === 'Katana' ||
        x.source === 'PassiveDNS' || x.source === 'SecretScanner' ||
        x.source === 'Wayback' ||
        x.source === 'WebScraper' || x.source === 'MetaExtractor' || x.source === 'URLScan' || x.source === 'WebScreenshot'
      )).length,
      pipeline: session.pipeline ? (session.pipeline.stages || []).length : 0,
      testing: (() => {
        const testingTypes = new Set(['sql_injection_found', 'sql_injection_tested', 'sqli_forms_tested', 'exposed_sensitive_file', 'admin_panel_found', 'security_misconfiguration', 'cve_validation_summary', 'ai_vuln_validation_summary', 'missing_security_header', 'no_https_redirect', 'web_security_issue', 'nikto_summary', 'zap_summary']);
        const testingSources = new Set(['SQLMap', 'WebSecurityScanner', 'ZAPScan', 'ZapScan', 'Nikto', 'CVEValidator', 'AIVulnValidator']);
        const scannerCount = r.filter(x => testingTypes.has(x.type) || testingSources.has(x.source)).length;
        const validatedCount = r.filter(x => x.data?.aiValidation).length;
        return new Set([...r.filter(x => testingTypes.has(x.type) || testingSources.has(x.source)), ...r.filter(x => x.data?.aiValidation)]).size;
      })(),
    };

    for (const [tab, count] of Object.entries(counts)) {
      const badge = document.getElementById(`badge-${tab}`);
      if (badge) badge.textContent = count > 0 ? count : '';
    }

    if (r.some(x => x.confidence > 0 && x.data?.severity === 'CRITICAL')) {
      const vBadge = document.getElementById('badge-vulns');
      if (vBadge && vBadge.textContent) vBadge.style.background = 'rgba(239,68,68,0.9)';
    }
    if (r.some(x => x.confidence > 0 && x.type === 'confirmed_breach')) {
      const iBadge = document.getElementById('badge-intelligence');
      if (iBadge && iBadge.textContent) iBadge.style.background = 'rgba(239,68,68,0.9)';
    }
  }

  function renderThreatGauge(ts) {
    const off = 157 - (157 * ts.score / 100);
    dom.gaugeArc.style.transition = 'stroke-dashoffset 1.2s cubic-bezier(0.16, 1, 0.3, 1)';
    setTimeout(() => dom.gaugeArc.setAttribute('stroke-dashoffset', off), 100);
    animateNumber(dom.gaugeValue, ts.score);
    dom.threatLevel.textContent = ts.riskLevel;
    dom.threatLevel.className = 'threat-level ' + ts.riskLevel.toLowerCase();
  }

  function renderEngineStatus(es) {
    if (!es) return;
    dom.engineStatusBar.innerHTML = Object.entries(es)
      .map(([n, s]) => `<div class="engine-badge ${s}"><div class="engine-badge-dot"></div>${n}</div>`).join('');
  }

  const OVERVIEW_EXCLUDE_TYPES = new Set([
    'ai_executive_summary', 'engine_error',
  ]);
  const AI_RESULT_TYPES = new Set([
    'ai_correlation', 'ai_attack_path', 'ai_vuln_assessment', 'ai_correlation_insight',
  ]);

  let _collSectionId = 0;
  function _collapsibleSection(title, count, innerHtml, openByDefault) {
    const id = '_cs' + (++_collSectionId);
    return `<div class="dashboard-card full-width">
      <button onclick="(function(b){var t=document.getElementById('${id}');if(!t)return;var open=t.style.display!=='none';t.style.display=open?'none':'';b.querySelector('.coll-arrow').textContent=open?'\\u25B6':'\\u25BC'})(this)" style="display:flex;align-items:center;gap:8px;width:100%;background:none;border:none;cursor:pointer;padding:0;text-align:left">
        <span class="coll-arrow" style="font-size:10px;color:var(--text-muted)">${openByDefault ? '\u25BC' : '\u25B6'}</span>
        <span class="dashboard-card-title" style="margin:0;flex:1">${escHtml(title)}</span>
        <span style="font-size:11px;font-weight:700;color:var(--accent-cyan);font-family:var(--font-mono)">${count}</span>
      </button>
      <div id="${id}" style="margin-top:12px;${openByDefault ? '' : 'display:none;'}">${innerHtml}</div>
    </div>`;
  }

  function renderDashboardTab(session) {
    const pane = document.getElementById('pane-dashboard');
    if (!pane) return;
    const allResults = session.results || [];
    const ts = session.threatScore || { score: 0, riskLevel: 'LOW', factors: [], recommendations: [] };
    const scoreColor = ts.score >= 70 ? '#ef4444' : ts.score >= 40 ? '#f97316' : ts.score >= 20 ? '#eab308' : '#22c55e';
    const circumference = 2 * Math.PI * 54;
    const offset = circumference - (circumference * ts.score / 100);

    let html = '<div class="dashboard-grid">';

    html += `<div class="dashboard-card" style="display:flex;justify-content:center">
      <div class="threat-gauge">
        <div class="threat-gauge-ring">
          <svg viewBox="0 0 120 120">
            <circle class="threat-gauge-bg" cx="60" cy="60" r="54"/>
            <circle class="threat-gauge-fill" cx="60" cy="60" r="54"
              stroke="${scoreColor}" stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"/>
          </svg>
          <div class="threat-gauge-value" style="color:${scoreColor}">${ts.score}</div>
        </div>
        <div class="threat-gauge-label" style="color:${scoreColor}">${ts.riskLevel}</div>
      </div>
    </div>`;

    const riskCategories = [
      { label: 'Data Exposure', key: 'dataExposure', color: 'critical' },
      { label: 'Credential Risk', key: 'credentialRisk', color: 'high' },
      { label: 'Attack Surface', key: 'attackSurface', color: 'medium' },
      { label: 'Vuln Exposure', key: 'vulnExposure', color: 'low' },
    ];
    const factors = ts.factors || [];
    const riskHtml = riskCategories.map(cat => {
      const pct = Math.min(100, factors.filter(f => (f.category || '').toLowerCase().includes(cat.key.toLowerCase().substring(0, 4))).reduce((a, f) => a + (f.points || 5), 0));
      return `<div class="risk-bar-group">
        <div class="risk-bar-label"><span>${cat.label}</span><span>${pct}%</span></div>
        <div class="risk-bar-track"><div class="risk-bar-fill ${cat.color}" style="width:${pct}%"></div></div>
      </div>`;
    }).join('');
    html += `<div class="dashboard-card">
      <div class="dashboard-card-title">Risk Breakdown</div>
      ${riskHtml}
    </div>`;

    const aiSummary = allResults.find(r => r.type === 'ai_executive_summary');
    if (aiSummary) {
      const ad = aiSummary.data || {};
      html += `<div class="dashboard-card full-width">
        <div class="dashboard-card-title" style="display:flex;align-items:center;gap:8px">AI Executive Summary
          ${ad.riskLevel ? `<span class="severity-badge ${(ad.riskLevel || 'info').toLowerCase()}" style="font-size:9px">${escHtml(ad.riskLevel)}</span>` : ''}
        </div>
        <div style="font-size:13px;color:var(--text-secondary);line-height:1.7;margin-top:8px">${escHtml(ad.summary || ad.title || '')}</div>
        ${(ad.topThreats || []).length ? `<div style="margin-top:10px;display:flex;flex-wrap:wrap;gap:6px">${ad.topThreats.slice(0, 6).map(t => `<span class="chip-tag" style="font-size:11px;color:#f87171;border-color:rgba(248,113,113,0.3)">${escHtml(t)}</span>`).join('')}</div>` : ''}
        ${(ad.recommendedActions || []).length ? `<div style="margin-top:10px;padding:8px 10px;border-radius:6px;background:rgba(234,179,8,0.07);border-left:2px solid rgba(234,179,8,0.4)"><div style="font-size:11px;font-weight:700;color:#eab308;margin-bottom:4px">RECOMMENDED ACTIONS</div>${ad.recommendedActions.map(a => `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:2px">&#8226; ${escHtml(a)}</div>`).join('')}</div>` : ''}
      </div>`;
    }

    const mitre = session.mitre;
    if (mitre && mitre.totalTechniques > 0 && mitre.tactics) {
      const tacticEntries = Object.entries(mitre.tactics);
      const maxCount = Math.max(1, ...tacticEntries.map(([, techs]) => (techs || []).length));
      let mitreInner = '';
      if (mitre.riskAssessment) {
        mitreInner += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px;line-height:1.5">${escHtml(mitre.riskAssessment)}</div>`;
      }
      mitreInner += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:8px">`;
      tacticEntries.forEach(([tactic, techniques]) => {
        const techList = techniques || [];
        const intensity = Math.min(1, techList.length / maxCount);
        const bg = `rgba(139,92,246,${(0.08 + intensity * 0.25).toFixed(2)})`;
        const border = `rgba(139,92,246,${(0.15 + intensity * 0.35).toFixed(2)})`;
        mitreInner += `<div style="background:${bg};border:1px solid ${border};border-radius:8px;padding:10px 12px">
          <div style="font-size:11px;font-weight:700;color:#a78bfa;margin-bottom:6px;text-transform:uppercase;letter-spacing:0.03em">${escHtml(tactic)}</div>
          <div style="font-size:20px;font-weight:800;color:var(--text-primary)">${techList.length}</div>
          <div style="font-size:10px;color:var(--text-muted);margin-top:2px">${techList.length === 1 ? 'technique' : 'techniques'}</div>
          ${techList.slice(0, 4).map(t => `<div style="font-size:10px;color:var(--text-secondary);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis"><span style="color:var(--text-muted);font-family:var(--font-mono)">${escHtml(t.id || '')}</span> ${escHtml(t.name || t)}</div>`).join('')}
          ${techList.length > 4 ? `<div style="font-size:10px;color:var(--text-muted);margin-top:2px">+${techList.length - 4} more</div>` : ''}
        </div>`;
      });
      mitreInner += `</div>`;
      html += _collapsibleSection('MITRE ATT&CK Heatmap', `${mitre.totalTechniques} techniques / ${mitre.coveredTactics || tacticEntries.length} tactics`, mitreInner, true);
    }

    const recs = ts.recommendations || [];
    if (recs.length > 0) {
      const recInner = recs.map((r, i) => {
        const prioColor = i < 2 ? '#ef4444' : i < 5 ? '#f97316' : '#eab308';
        return `<div style="display:flex;align-items:flex-start;gap:10px;padding:10px 12px;background:var(--bg-secondary);border:1px solid var(--border-color);border-left:3px solid ${prioColor};border-radius:6px;margin-bottom:6px">
          <span style="font-size:10px;font-weight:800;color:${prioColor};min-width:16px;padding-top:2px">${i + 1}</span>
          <div style="font-size:12px;color:var(--text-secondary);line-height:1.5">${escHtml(r)}</div>
        </div>`;
      }).join('');
      html += _collapsibleSection('Recommendations', recs.length, recInner, true);
    }

    const attackPathResult = allResults.find(r => r.type === 'ai_attack_path' && r.confidence > 0);
    const ap = session.attackPath || (attackPathResult ? attackPathResult.data : null);
    if (ap) {
      let apInner = '';
      if (ap.attackFeasibility) {
        const feasColor = (ap.attackFeasibility === 'TRIVIAL' || ap.attackFeasibility === 'EASY') ? '#ef4444' : ap.attackFeasibility === 'MODERATE' ? '#f97316' : '#64748b';
        apInner += `<div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">
          <div style="font-size:11px;font-weight:700;color:var(--text-muted)">Feasibility</div>
          <span class="severity-badge" style="background:${feasColor}22;color:${feasColor};border:1px solid ${feasColor}44">${escHtml(ap.attackFeasibility)}</span>
          ${ap.estimatedTime ? `<span style="font-size:11px;color:var(--text-muted)">Est. time: <strong>${escHtml(ap.estimatedTime)}</strong></span>` : ''}
        </div>`;
      }
      if (ap.impactAssessment) {
        apInner += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:10px;line-height:1.6">${escHtml(ap.impactAssessment)}</div>`;
      }
      const steps = ap.attackPath || [];
      if (steps.length) {
        apInner += `<div style="display:flex;flex-direction:column;gap:4px">`;
        steps.forEach((s, idx) => {
          const stepColor = s.severity === 'CRITICAL' ? '#ef4444' : s.severity === 'HIGH' ? '#f97316' : s.severity === 'MEDIUM' ? '#eab308' : '#64748b';
          apInner += `<div style="display:flex;align-items:center;gap:8px;padding:6px 10px;border-radius:6px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06)">
            <span style="font-size:10px;font-weight:700;color:var(--text-muted);min-width:20px">${idx + 1}.</span>
            <span style="font-size:11px;font-weight:700;color:${stepColor};text-transform:uppercase;min-width:80px">${escHtml(s.phase || '')}</span>
            ${s.tool ? `<span class="chip-tag" style="font-family:var(--font-mono);font-size:10px">${escHtml(s.tool)}</span>` : ''}
            <span style="font-size:12px;color:var(--text-secondary);flex:1">${escHtml(s.action || '')}</span>
          </div>`;
          if (idx < steps.length - 1) {
            apInner += `<div style="margin-left:24px;color:rgba(255,255,255,0.15);font-size:10px">&#9660;</div>`;
          }
        });
        apInner += `</div>`;
      }
      if (ap.urgentActions && ap.urgentActions.length) {
        apInner += `<div style="margin-top:10px;padding:8px 10px;border-radius:6px;background:rgba(239,68,68,0.07);border-left:2px solid rgba(239,68,68,0.4)">
          <div style="font-size:11px;font-weight:700;color:#ef4444;margin-bottom:4px">URGENT DEFENSIVE ACTIONS</div>
          ${ap.urgentActions.map(u => `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:2px">&#8226; ${escHtml(u)}</div>`).join('')}
        </div>`;
      }
      html += _collapsibleSection('Attack Path Analysis', steps.length + ' steps', apInner, true);
    }

    const iocData = session.iocs;
    if (iocData && iocData.summary && iocData.summary.totalIOCs > 0) {
      const iocSummary = iocData.summary;
      const byType = iocSummary.byType || {};
      const bySev = iocSummary.bySeverity || {};
      let iocInner = `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(110px,1fr));gap:8px;margin-bottom:12px">`;
      [
        { key: 'ips', label: 'IPs', ic: '#22d3ee' }, { key: 'domains', label: 'Domains', ic: '#a78bfa' },
        { key: 'urls', label: 'URLs', ic: '#fb923c' }, { key: 'hashes', label: 'Hashes', ic: '#f87171' },
        { key: 'emails', label: 'Emails', ic: '#34d399' }, { key: 'cves', label: 'CVEs', ic: '#fbbf24' },
        { key: 'asns', label: 'ASNs', ic: '#94a3b8' }, { key: 'usernames', label: 'Users', ic: '#818cf8' },
      ].forEach(it => {
        const c = byType[it.key] || 0;
        if (c > 0) {
          iocInner += `<div style="background:rgba(255,255,255,0.03);border:1px solid var(--border-color);border-radius:8px;padding:10px 12px;text-align:center">
            <div style="font-size:22px;font-weight:800;color:${it.ic}">${c}</div>
            <div style="font-size:10px;color:var(--text-muted);margin-top:2px;text-transform:uppercase;letter-spacing:0.04em">${it.label}</div>
          </div>`;
        }
      });
      iocInner += `</div>`;
      const sevEntries = Object.entries(bySev).filter(([, v]) => v > 0);
      if (sevEntries.length) {
        iocInner += `<div style="display:flex;gap:10px;flex-wrap:wrap">`;
        sevEntries.forEach(([sev, count]) => {
          const sc = sev === 'CRITICAL' ? '#ef4444' : sev === 'HIGH' ? '#f97316' : sev === 'MEDIUM' ? '#eab308' : sev === 'LOW' ? '#22c55e' : '#94a3b8';
          iocInner += `<span style="font-size:11px;font-weight:600;color:${sc}">${sev}: ${count}</span>`;
        });
        iocInner += `</div>`;
      }
      html += _collapsibleSection('Indicators of Compromise', iocSummary.totalIOCs, iocInner, false);
    }

    const critFindings = allResults
      .filter(r => r.confidence > 0 && r.data?.severity && ['CRITICAL','HIGH'].includes(r.data.severity))
      .sort((a, b) => { const o = { CRITICAL: 0, HIGH: 1 }; return (o[a.data.severity] || 2) - (o[b.data.severity] || 2); })
      .slice(0, 8);
    if (critFindings.length > 0) {
      html += _collapsibleSection('Top Critical Findings', critFindings.length, critFindings.map(f => renderResultCard(f)).join(''), true);
    } else {
      html += `<div class="dashboard-card full-width">
        <div class="dashboard-card-title">Top Critical Findings</div>
        <div style="color:var(--text-muted);font-size:12px">No critical findings detected</div>
      </div>`;
    }

    const pm = session.pipeline;
    if (pm && pm.stages && pm.stages.length > 0) {
      const totalDuration = pm.stages.reduce((a, s) => a + (s.timing?.duration || 0), 0);
      const totalResults = pm.stages.reduce((a, s) => a + (s.resultCount || 0), 0);
      let pipInner = `<div style="font-size:11px;color:var(--text-muted);margin-bottom:12px">Total: ${totalResults} results in ${(totalDuration / 1000).toFixed(1)}s across ${pm.stages.length} stages</div>`;
      pipInner += `<div style="display:flex;gap:4px;align-items:center;flex-wrap:wrap">`;
      pm.stages.forEach((s, i) => {
        const dur = s.timing?.duration || 0;
        const disc = s.discoveries || {};
        const dp = [];
        if (disc.subdomains) dp.push(`${disc.subdomains} subs`);
        if (disc.ips) dp.push(`${disc.ips} IPs`);
        if (disc.emails) dp.push(`${disc.emails} emails`);
        if (disc.liveUrls) dp.push(`${disc.liveUrls} URLs`);
        if (disc.technologies) dp.push(`${disc.technologies} techs`);
        if (disc.ports) dp.push(`${disc.ports} ports`);
        pipInner += `<div style="background:rgba(34,211,238,0.06);border:1px solid rgba(34,211,238,0.15);border-radius:8px;padding:8px 12px;font-size:11px;min-width:100px">
          <div style="font-weight:700;color:var(--accent-cyan);margin-bottom:3px">${escHtml(s.id)}</div>
          <div style="color:var(--text-muted)">${s.resultCount || 0} results</div>
          <div style="color:var(--text-muted)">${(dur / 1000).toFixed(1)}s</div>
          ${dp.length ? `<div style="color:var(--text-secondary);margin-top:3px;font-size:10px">${dp.join(', ')}</div>` : ''}
        </div>`;
        if (i < pm.stages.length - 1) {
          pipInner += `<svg width="16" height="16" viewBox="0 0 16 16" style="flex-shrink:0"><path d="M4 8h8M9 5l3 3-3 3" stroke="rgba(34,211,238,0.4)" stroke-width="1.5" fill="none"/></svg>`;
        }
      });
      pipInner += `</div>`;
      html += _collapsibleSection('Pipeline Summary', pm.stages.length + ' stages', pipInner, false);
    }

    html += '</div>';
    pane.innerHTML = html;
  }

  function renderAttackSurfaceTab(session) {
    const pane = document.getElementById('pane-attack');
    if (!pane) return;
    const r = session.results || [];
    const conf = x => x.confidence > 0;
    let html = '<div class="dashboard-grid">';

    const subs = [...new Set([...(session.summary?.subdomains || []), ...r.filter(x => x.type === 'subdomain_found' || x.type === 'cert_domain').map(x => x.data?.subdomain || x.data?.domain || '').filter(Boolean)])];
    const httpxResults = r.filter(x => conf(x) && (x.source === 'HTTPX' || x.type === 'live_url'));
    const liveHosts = new Set();
    httpxResults.forEach(x => {
      const h = x.data?.host || x.data?.domain || x.data?.url || '';
      if (h) { try { liveHosts.add(new URL(h.startsWith('http') ? h : 'https://' + h).hostname); } catch(e) { liveHosts.add(h.toLowerCase()); } }
    });
    if (subs.length > 0) {
      let subInner = `<div style="max-height:350px;overflow-y:auto">`;
      subs.slice(0, 150).forEach(s => {
        const isLive = liveHosts.has(s.toLowerCase());
        const dotColor = isLive ? '#4ade80' : liveHosts.size > 0 ? '#64748b' : 'rgba(255,255,255,0.15)';
        const label = isLive ? 'LIVE' : liveHosts.size > 0 ? 'N/A' : '';
        subInner += `<div style="display:flex;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.03)">
          <span style="width:8px;height:8px;border-radius:50%;background:${dotColor};flex-shrink:0"></span>
          <span style="font-size:12px;font-family:var(--font-mono);color:var(--accent-cyan);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(s)}</span>
          ${label ? `<span style="font-size:9px;font-weight:700;color:${dotColor};text-transform:uppercase">${label}</span>` : ''}
        </div>`;
      });
      if (subs.length > 150) subInner += `<div style="font-size:11px;color:var(--text-muted);padding:6px 0">+${subs.length - 150} more</div>`;
      subInner += `</div>`;
      html += _collapsibleSection('Subdomains', subs.length, subInner, true);
    }

    const dnsTypes = new Set(['dns_records', 'dns_resolution', 'dns_a', 'dns_aaaa', 'dns_mx', 'dns_txt', 'dns_ns', 'dns_soa', 'mx_records', 'ns_records', 'spf_record', 'dmarc_record', 'dkim_record', 'soa_record']);
    const dnsResults = r.filter(x => conf(x) && dnsTypes.has(x.type));
    if (dnsResults.length > 0) {
      html += _collapsibleSection('DNS Records', dnsResults.length, dnsResults.map(x => renderResultCard(x)).join(''), false);
    }

    const whoisResults = r.filter(x => conf(x) && (x.type === 'domain_registration' || x.type === 'whois_raw' || x.type === 'ip_whois'));
    if (whoisResults.length > 0) {
      html += _collapsibleSection('WHOIS / Domain Registration', whoisResults.length, whoisResults.map(x => renderResultCard(x)).join(''), false);
    }

    const techs = [...new Set([...(session.summary?.technologies || []), ...r.filter(x => x.type === 'technology_detected').map(x => x.data?.name || x.data?.technology || '').filter(Boolean)])];
    const techResults = r.filter(x => conf(x) && (x.source === 'TechDetect' || x.source === 'HTTPX' || x.type === 'technology_detected'));
    if (techs.length > 0 || techResults.length > 0) {
      let techInner = '';
      if (techs.length > 0) {
        const techCats = {};
        r.filter(x => x.type === 'technology_detected' && x.data).forEach(x => {
          const cat = x.data.category || 'Other';
          const name = x.data.name || x.data.technology || '';
          const ver = x.data.version || '';
          if (name) {
            if (!techCats[cat]) techCats[cat] = [];
            techCats[cat].push({ name, version: ver });
          }
        });
        const catEntries = Object.entries(techCats);
        if (catEntries.length > 0) {
          catEntries.forEach(([cat, items]) => {
            techInner += `<div style="margin-bottom:10px"><div style="font-size:10px;font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.04em;margin-bottom:6px">${escHtml(cat)}</div>`;
            techInner += `<div style="display:flex;flex-wrap:wrap;gap:6px">${items.map(t =>
              `<span style="background:rgba(251,146,60,0.1);border:1px solid rgba(251,146,60,0.2);border-radius:4px;padding:3px 8px;font-size:11px;color:#fb923c">${escHtml(t.name)}${t.version ? ` <span style="color:var(--text-muted)">${escHtml(t.version)}</span>` : ''}</span>`
            ).join('')}</div></div>`;
          });
        } else {
          techInner += `<div style="display:flex;flex-wrap:wrap;gap:6px">${techs.map(t =>
            `<span style="background:rgba(251,146,60,0.1);border:1px solid rgba(251,146,60,0.2);border-radius:4px;padding:3px 8px;font-size:11px;color:#fb923c">${escHtml(t)}</span>`
          ).join('')}</div>`;
        }
      }
      if (techResults.length > 0) {
        techInner += techResults.map(x => renderResultCard(x)).join('');
      }
      html += _collapsibleSection('Technology Stack', techs.length || techResults.length, techInner, true);
    }

    const sslResults = r.filter(x => conf(x) && (x.source === 'SSLAnalyzer' || x.type === 'ssl_certificate' || x.type === 'ssl_analysis'));
    if (sslResults.length > 0) {
      html += _collapsibleSection('SSL / TLS', sslResults.length, sslResults.map(x => renderResultCard(x)).join(''), false);
    }

    const wafResults = r.filter(x => conf(x) && (x.type === 'waf_detection' || x.type === 'waf_summary'));
    if (wafResults.length > 0) {
      html += _collapsibleSection('WAF Detection', wafResults.length, wafResults.map(x => renderResultCard(x)).join(''), false);
    }

    const cloudResults = r.filter(x => conf(x) && (x.type === 'cloud_bucket_public' || x.type === 'cloud_bucket_private' || x.type === 'cloud_enum_summary' || x.source === 'CloudEnum'));
    if (cloudResults.length > 0) {
      html += _collapsibleSection('Cloud Exposure', cloudResults.length, cloudResults.map(x => renderResultCard(x)).join(''), true);
    }

    const portResults = r.filter(x => conf(x) && (x.type === 'port_scan' || x.type === 'port_scan_summary' || x.type === 'service_detection' || x.type === 'host_scan' || x.type === 'exposed_host' || x.source === 'NmapScan'));
    if (portResults.length > 0) {
      html += _collapsibleSection('Ports & Services', portResults.length, portResults.map(x => renderResultCard(x)).join(''), true);
    }

    const geoResults = r.filter(x => conf(x) && (x.type === 'geolocation' || x.type === 'ip_details' || x.type === 'ip_info'));
    if (geoResults.length > 0) {
      html += _collapsibleSection('IP Geolocation', geoResults.length, geoResults.map(x => renderResultCard(x)).join(''), false);
    }

    const shodanCensys = r.filter(x => conf(x) && (x.source === 'Shodan' || x.source === 'Censys') && !portResults.includes(x));
    if (shodanCensys.length > 0) {
      html += _collapsibleSection('Shodan / Censys', shodanCensys.length, shodanCensys.map(x => renderResultCard(x)).join(''), false);
    }

    const takeoverResults = r.filter(x => conf(x) && (x.type === 'subdomain_takeover_vulnerable' || x.type === 'subdomain_takeover_summary'));
    if (takeoverResults.length > 0) {
      html += _collapsibleSection('Subdomain Takeover', takeoverResults.length, takeoverResults.map(x => renderResultCard(x)).join(''), true);
    }

    if (html === '<div class="dashboard-grid">') {
      html += '<div class="dashboard-card full-width"><div style="color:var(--text-muted);font-size:12px;text-align:center;padding:20px">No attack surface data found</div></div>';
    }
    html += '</div>';
    pane.innerHTML = html;
  }

  function renderIntelligenceTab(session) {
    const pane = document.getElementById('pane-intelligence');
    if (!pane) return;
    const r = session.results || [];
    const conf = x => x.confidence > 0;
    let html = '<div class="dashboard-grid">';

    const breachResults = r.filter(x => conf(x) && (
      x.type === 'confirmed_breach' || x.type === 'credential_leak' || x.type === 'infostealer_log' ||
      x.type === 'leak_detail' || x.type === 'comb_exposure' || x.type === 'hibp_breaches' ||
      x.type === 'dehashed_found' || x.type.includes('breach') || x.type.includes('leak') ||
      x.type.includes('xposed') || x.type.includes('hibp') || x.source === 'BreachDetector'
    ));
    if (breachResults.length > 0) {
      // Sort: confirmed first, then severity
      const bOrder = ['confirmed_breach', 'infostealer_log', 'comb_exposure', 'credential_leak', 'leak_detail'];
      breachResults.sort((a, b) => {
        const ai = bOrder.indexOf(a.type); const bi = bOrder.indexOf(b.type);
        return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
      });
      html += _collapsibleSection('Breaches & Leaks', breachResults.length, breachResults.slice(0, 50).map(x => renderResultCard(x)).join(''), true);
    }

    const claudeBreachResults = r.filter(x => conf(x) && (
      x.type === 'claude_breach_intel' || x.type === 'claude_download_intel' ||
      x.type === 'claude_related_leak' || x.type === 'claude_leak_risk' ||
      x.type === 'claude_leak_intel'
    ));
    if (claudeBreachResults.length > 0) {
      html += _collapsibleSection('Claude Breach Intelligence', claudeBreachResults.length, claudeBreachResults.map(x => renderResultCard(x)).join(''), true);
    }

    const emails = session.summary?.emails || [];
    const emailRepResults = r.filter(x => conf(x) && (x.type === 'email_reputation' || x.source === 'EmailRep'));
    const emailRepMap = {};
    emailRepResults.forEach(x => { if (x.data?.email) emailRepMap[x.data.email.toLowerCase()] = x; });
    if (emails.length > 0 || emailRepResults.length > 0) {
      let emailInner = '';
      if (emails.length > 0) {
        emailInner += `<div style="max-height:300px;overflow-y:auto;margin-bottom:10px">`;
        emails.forEach(e => {
          const rep = emailRepMap[e.toLowerCase()];
          const repColor = rep ? (rep.data?.reputation === 'high' ? '#22c55e' : rep.data?.reputation === 'medium' ? '#eab308' : rep.data?.reputation === 'low' ? '#f97316' : '#64748b') : '';
          const flags = [];
          if (rep?.data?.suspicious) flags.push('Suspicious');
          if (rep?.data?.blacklisted) flags.push('Blacklisted');
          if (rep?.data?.credentialsLeaked) flags.push('Leaked');
          if (rep?.data?.disposable) flags.push('Disposable');
          emailInner += `<div style="display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid rgba(255,255,255,0.03)">
            <span style="font-size:12px;font-family:var(--font-mono);color:#a78bfa;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(e)}</span>
            ${repColor ? `<span style="font-size:9px;font-weight:700;color:${repColor};text-transform:uppercase">${escHtml(rep.data?.reputation || '')}</span>` : ''}
            ${flags.length ? `<div style="display:flex;gap:3px">${flags.map(f => `<span style="font-size:8px;padding:1px 5px;border-radius:3px;background:rgba(248,113,113,0.1);color:#f87171;font-weight:600">${f}</span>`).join('')}</div>` : ''}
          </div>`;
        });
        emailInner += `</div>`;
      }
      // Render detailed email reputation cards
      if (emailRepResults.length > 0) {
        emailInner += emailRepResults.map(x => renderResultCard(x)).join('');
      }
      html += _collapsibleSection('Emails & Reputation', emails.length || emailRepResults.length, emailInner, true);
    }

    const emailIntelResults = r.filter(x => conf(x) && (
      x.type === 'email_found' || x.type === 'email_verification' || x.source === 'EmailHunter' || x.source === 'EmailProbe'
    ));
    if (emailIntelResults.length > 0) {
      html += _collapsibleSection('Email Intelligence', emailIntelResults.length, emailIntelResults.map(x => renderResultCard(x)).join(''), false);
    }

    const darkWebResults = r.filter(x => conf(x) && (
      x.source === 'DarkWeb' || x.source === 'Telegram' || x.type === 'dark_web_mention' ||
      x.type === 'telegram_mention' || x.type === 'dark_web_exposure'
    ));
    if (darkWebResults.length > 0) {
      html += _collapsibleSection('Dark Web & Telegram', darkWebResults.length, darkWebResults.map(x => renderResultCard(x)).join(''), true);
    }

    const ransomResults = r.filter(x => conf(x) && (
      x.source === 'RansomLook' || x.type === 'ransomware_victim' || x.type === 'ransomware_post'
    ));
    if (ransomResults.length > 0) {
      html += _collapsibleSection('Ransomware Intelligence', ransomResults.length, ransomResults.map(x => renderResultCard(x)).join(''), true);
    }

    const pasteResults = r.filter(x => conf(x) && (
      x.type.includes('paste') || x.type === 'github_exposure' || x.type === 'code_exposure'
    ));
    if (pasteResults.length > 0) {
      html += _collapsibleSection('Paste & Code Exposures', pasteResults.length, pasteResults.map(x => renderResultCard(x)).join(''), false);
    }

    const threatFeedResults = r.filter(x => conf(x) && (
      x.source === 'ThreatFeed' || x.source === 'AbuseCH' || x.source === 'GreyNoise' ||
      x.source === 'AbuseIPDB' || x.source === 'VTDeep' || x.source === 'PhishTank' ||
      x.type === 'threat_intel' || x.type === 'malware_feed' || x.type === 'ip_abuse_report' ||
      x.type === 'phishing_url'
    ));
    if (threatFeedResults.length > 0) {
      html += _collapsibleSection('Threat Feeds', threatFeedResults.length, threatFeedResults.map(x => renderResultCard(x)).join(''), false);
    }

    const combResults = r.filter(x => conf(x) && (
      x.source === 'ProxyNovaCOMB' || x.type === 'comb_summary' || x.type === 'comb_credential' || x.type === 'comb_exposure'
    ));
    if (combResults.length > 0) {
      const combOrder = ['comb_summary', 'comb_exposure', 'comb_credential'];
      combResults.sort((a, b) => (combOrder.indexOf(a.type) === -1 ? 99 : combOrder.indexOf(a.type)) - (combOrder.indexOf(b.type) === -1 ? 99 : combOrder.indexOf(b.type)));
      html += _collapsibleSection('COMB Credential Leaks', combResults.length, combResults.map(x => renderResultCard(x)).join(''), true);
    }

    const dataBrokerResults = r.filter(x => conf(x) && (x.type === 'data_broker_sold' || x.type.includes('data_broker')));
    if (dataBrokerResults.length > 0) {
      html += _collapsibleSection('Data Broker Exposure', dataBrokerResults.length, dataBrokerResults.map(x => renderResultCard(x)).join(''), false);
    }

    if (html === '<div class="dashboard-grid">') {
      html += '<div class="dashboard-card full-width"><div style="color:var(--text-muted);font-size:12px;text-align:center;padding:20px">No intelligence data found</div></div>';
    }
    html += '</div>';
    pane.innerHTML = html;
  }

  function renderPipelineTab(session) {
    const pane = document.getElementById('pane-pipeline');
    if (!pane) return;
    const pm = session.pipeline;
    if (!pm || !pm.stages || pm.stages.length === 0) {
      pane.innerHTML = '<div style="color:var(--text-muted);padding:20px;text-align:center">No pipeline metadata available for this scan.</div>';
      return;
    }

    const es = session.engineStatus || {};
    const totalDuration = pm.stages.reduce((a, s) => a + (s.timing?.duration || 0), 0);
    const totalResults = pm.stages.reduce((a, s) => a + (s.resultCount || 0), 0);
    const totalEngines = Object.keys(es).length;
    const doneEngines = Object.values(es).filter(s => s === 'done').length;
    const errorEngines = Object.values(es).filter(s => s === 'error').length;

    let html = `<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:16px;padding:12px 16px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:var(--radius-md)">
      <div style="text-align:center"><div style="font-size:22px;font-weight:800;color:var(--accent-cyan)">${pm.stages.length}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Stages</div></div>
      <div style="text-align:center"><div style="font-size:22px;font-weight:800;color:var(--text-primary)">${totalEngines}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Engines</div></div>
      <div style="text-align:center"><div style="font-size:22px;font-weight:800;color:#4ade80">${doneEngines}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Done</div></div>
      ${errorEngines > 0 ? `<div style="text-align:center"><div style="font-size:22px;font-weight:800;color:#f87171">${errorEngines}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Errors</div></div>` : ''}
      <div style="text-align:center"><div style="font-size:22px;font-weight:800;color:#fb923c">${totalResults}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Results</div></div>
      <div style="text-align:center"><div style="font-size:22px;font-weight:800;color:var(--text-secondary)">${(totalDuration / 1000).toFixed(1)}s</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase">Total Time</div></div>
    </div>`;

    html += `<div style="display:flex;align-items:center;gap:2px;overflow-x:auto;padding:8px 4px;margin-bottom:20px">`;
    pm.stages.forEach((stage, i) => {
      const dur = stage.timing?.duration || 0;
      const pct = totalDuration > 0 ? Math.max(5, (dur / totalDuration) * 100) : (100 / pm.stages.length);
      html += `<div style="flex:0 0 auto;min-width:80px;max-width:180px;width:${pct}%;background:rgba(34,211,238,0.08);border:1px solid rgba(34,211,238,0.2);border-radius:6px;padding:6px 10px;text-align:center">
        <div style="font-size:10px;font-weight:700;color:var(--accent-cyan);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(stage.id)}</div>
        <div style="font-size:18px;font-weight:800;color:var(--text-primary)">${stage.resultCount || 0}</div>
        <div style="font-size:9px;color:var(--text-muted)">${(dur / 1000).toFixed(1)}s</div>
      </div>`;
      if (i < pm.stages.length - 1) {
        html += `<svg width="20" height="16" viewBox="0 0 20 16" style="flex-shrink:0"><path d="M2 8h16M14 4l4 4-4 4" stroke="rgba(34,211,238,0.35)" stroke-width="1.5" fill="none"/></svg>`;
      }
    });
    html += `</div>`;

    // Use the state.pipelineStages from SSE init if available, else derive from engine names
    const initStages = state.pipelineStages || [];
    const stageEngineMap = {};
    initStages.forEach(s => { stageEngineMap[s.id] = s.engines || []; });

    pm.stages.forEach((stage, idx) => {
      const timing = stage.timing || {};
      const disc = stage.discoveries || {};
      const discParts = [];
      if (disc.subdomains) discParts.push(`${disc.subdomains} subdomains`);
      if (disc.ips) discParts.push(`${disc.ips} IPs`);
      if (disc.emails) discParts.push(`${disc.emails} emails`);
      if (disc.liveUrls) discParts.push(`${disc.liveUrls} live URLs`);
      if (disc.technologies) discParts.push(`${disc.technologies} techs`);
      if (disc.ports) discParts.push(`${disc.ports} ports`);

      const bodyId = '_pipe_body_' + idx;
      html += `<div class="pipeline-tab-stage">
        <div class="pipeline-tab-stage-header" onclick="(function(){var b=document.getElementById('${bodyId}');if(b)b.style.display=b.style.display==='none'?'':'none'})()">
          <div class="pipeline-tab-stage-title">
            <span style="color:var(--accent-cyan)">Stage ${idx + 1}:</span> ${escHtml(stage.id)}
          </div>
          <div class="pipeline-tab-stage-meta">${stage.resultCount || 0} results &middot; ${(timing.duration || 0) >= 1000 ? ((timing.duration || 0) / 1000).toFixed(1) + 's' : (timing.duration || 0) + 'ms'}</div>
        </div>
        <div class="pipeline-tab-stage-body" id="${bodyId}">`;

      const stageEngines = stageEngineMap[stage.id] || [];
      if (stageEngines.length > 0) {
        stageEngines.forEach(eName => {
          const status = es[eName] || 'skipped';
          const statusClass = status === 'done' ? 'done' : status === 'error' ? 'error' : 'skipped';
          const statusLabel = status === 'done' ? 'Done' : status === 'error' ? 'Error' : status === 'running' ? 'Running' : 'Skipped';
          html += `<div class="pipeline-tab-engine-row">
            <span class="pipeline-tab-engine-status ${statusClass}"></span>
            <span class="pipeline-tab-engine-name">${escHtml(eName)}</span>
            <span class="pipeline-tab-engine-results" style="color:${status === 'error' ? '#f87171' : 'var(--text-muted)'}">${statusLabel}</span>
          </div>`;
        });
      } else {
        html += `<div style="font-size:11px;color:var(--text-muted);padding:4px 0">Engine details not available</div>`;
      }

      if (discParts.length > 0) {
        html += `<div class="pipeline-tab-discoveries">${discParts.map(p =>
          `<span class="pipeline-tab-disc-badge">${p}</span>`
        ).join('')}</div>`;
      }

      html += `</div></div>`;
    });

    const ctxStats = pm.contextStats;
    if (ctxStats) {
      let ctxInner = `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(100px,1fr));gap:8px">`;
      const ctxFields = [
        { key: 'subdomains', label: 'Subdomains', color: '#22d3ee' },
        { key: 'ips', label: 'IPs', color: '#a78bfa' },
        { key: 'emails', label: 'Emails', color: '#34d399' },
        { key: 'technologies', label: 'Technologies', color: '#fb923c' },
        { key: 'usernames', label: 'Usernames', color: '#818cf8' },
        { key: 'liveUrls', label: 'Live URLs', color: '#fbbf24' },
      ];
      ctxFields.forEach(f => {
        const val = ctxStats[f.key] || 0;
        if (val > 0) {
          ctxInner += `<div style="background:rgba(255,255,255,0.03);border:1px solid var(--border-color);border-radius:6px;padding:8px;text-align:center">
            <div style="font-size:18px;font-weight:800;color:${f.color}">${val}</div>
            <div style="font-size:9px;color:var(--text-muted);text-transform:uppercase">${f.label}</div>
          </div>`;
        }
      });
      ctxInner += `</div>`;
      html += `<div style="margin-top:16px">`;
      html += _collapsibleSection('Final Context Snapshot', '', ctxInner, false);
      html += `</div>`;
    }

    const dLog = pm.discoveryLog;
    if (dLog && dLog.length > 0) {
      // Show a sample of provenance chains grouped by type
      const byType = {};
      dLog.forEach(d => {
        const t = d.type || 'unknown';
        if (!byType[t]) byType[t] = { count: 0, firstSource: d.source || 'unknown', firstStage: d.stage || 'unknown' };
        byType[t].count++;
      });
      const typeEntries = Object.entries(byType).sort((a, b) => b[1].count - a[1].count).slice(0, 20);
      let provInner = `<div style="font-size:11px;color:var(--text-muted);margin-bottom:8px">${dLog.length} discovery events recorded</div>`;
      provInner += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:6px">`;
      typeEntries.forEach(([type, info]) => {
        provInner += `<div style="display:flex;align-items:center;gap:8px;padding:6px 10px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.05);border-radius:4px">
          <span style="font-size:13px;font-weight:700;color:var(--accent-cyan);min-width:28px">${info.count}</span>
          <div style="flex:1;overflow:hidden">
            <div style="font-size:11px;color:var(--text-secondary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(type.replace(/_/g, ' '))}</div>
            <div style="font-size:9px;color:var(--text-muted)">${escHtml(info.firstSource)} @ ${escHtml(info.firstStage)}</div>
          </div>
        </div>`;
      });
      provInner += `</div>`;
      html += `<div style="margin-top:8px">`;
      html += _collapsibleSection('Discovery Provenance', dLog.length + ' events', provInner, false);
      html += `</div>`;
    }

    pane.innerHTML = html;
  }

  function renderResultCards(results) {
    if (!results || results.length === 0) return '<div style="color:var(--text-muted);font-size:12px;padding:8px 0">No results</div>';
    return results.map(r => {
      const sev = (r.data?.severity || 'info').toLowerCase();
      const title = r.data?.title || r.data?.description || r.data?.name || r.type || 'Result';
      const detail = r.data?.detail || r.data?.description || r.data?.value || '';
      const source = r.source || 'Unknown';
      return `<div class="finding-card ${sev}" style="border-left-width:2px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
          <span style="font-size:12px;font-weight:600;color:var(--text-primary)">${escHtml(String(title).substring(0, 100))}</span>
          <span style="font-size:9px;color:var(--text-muted);font-family:var(--font-mono)">${escHtml(source)}</span>
        </div>
        <div style="font-size:11px;color:var(--text-muted)">${escHtml(String(detail).substring(0, 200))}</div>
      </div>`;
    }).join('');
  }

  // Keep original renderOverviewTab for backward compat with history sessions
  function renderOverviewTab(session) {
    const pane = document.getElementById('pane-overview') || document.getElementById('pane-dashboard');

    let topSectionHtml = '';
    const aiSummary = session.results.find(r => r.type === 'ai_executive_summary');
    if (aiSummary) {
      const d = aiSummary.data;
      const riskColor = d.riskLevel === 'CRITICAL' ? '#ef4444' : d.riskLevel === 'HIGH' ? '#f97316' : d.riskLevel === 'MEDIUM' ? '#eab308' : '#22c55e';
      const riskClass = (d.riskLevel || 'info').toLowerCase();
      topSectionHtml = `<div style="margin-bottom:18px;padding:16px 18px;border-radius:12px;border:1px solid ${riskColor}44;background:linear-gradient(135deg,rgba(0,0,0,0.3) 0%,${riskColor}0d 100%)">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:10px;gap:12px">
          <div style="display:flex;align-items:center;gap:10px">
            <div style="width:34px;height:34px;border-radius:8px;background:linear-gradient(135deg,#7c3aed,#4f46e5);display:flex;align-items:center;justify-content:center;font-size:16px;flex-shrink:0">🤖</div>
            <div>
              <div style="font-size:14px;font-weight:700;color:var(--text-primary)">${esc(d.title || 'AI Executive Summary')}</div>
              <div style="font-size:11px;color:var(--text-muted);margin-top:1px">Generated by AI analysis</div>
            </div>
          </div>
          <span class="severity-badge ${riskClass}" style="flex-shrink:0">${d.riskLevel || 'INFO'}</span>
        </div>
        <div style="font-size:13px;line-height:1.7;color:var(--text-secondary)">${esc(d.summary || '')}</div>
        ${(d.topThreats||[]).length ? `<div style="margin-top:10px;display:flex;flex-wrap:wrap;gap:6px">${d.topThreats.slice(0,4).map(t => `<span class="chip-tag" style="font-size:11px">${esc(t)}</span>`).join('')}</div>` : ''}
      </div>`;
    }

    const aiInsights = session.results.filter(r => r.confidence > 0 && AI_RESULT_TYPES.has(r.type));
    let aiSection = '';
    if (aiInsights.length) {
      aiSection = `<div style="margin-bottom:18px">
        <div style="font-size:11px;font-weight:700;color:rgba(139,92,246,0.8);text-transform:uppercase;letter-spacing:.08em;margin-bottom:8px;padding-left:2px">🤖 AI Intelligence</div>`;
      aiInsights.forEach(r => { aiSection += renderResultCard(r); });
      aiSection += `</div>`;
    }

    const results = session.results.filter(r =>
      r.confidence > 0 &&
      !OVERVIEW_EXCLUDE_TYPES.has(r.type) &&
      !AI_RESULT_TYPES.has(r.type)
    );
    if (!results.length) { pane.innerHTML = topSectionHtml + aiSection + emptyState('No detailed results found'); return; }

    const bySource = {};
    results.forEach(r => { if (!bySource[r.source]) bySource[r.source] = []; bySource[r.source].push(r); });
    const sources = Object.keys(bySource);
    if (!sources.length) { pane.innerHTML = topSectionHtml + aiSection + emptyState('No results'); return; }

    const safeId = s => 'et_' + s.replace(/[^a-zA-Z0-9]/g, '_');
    const safeClass = s => s.toLowerCase().replace(/[^a-z0-9-]/g, '');
    const firstId = safeId(sources[0]);

    let html = topSectionHtml + aiSection + `<div class="engine-sub-tabs" id="engineSubTabs">
      ${sources.map((src, i) => `<button class="engine-sub-tab${i === 0 ? ' active' : ''}" onclick="window.switchEngineTab('${safeId(src)}')" id="${safeId(src)}_btn"><span class="source-badge ${safeClass(src)}" style="background:transparent;border:none;padding:0;margin-right:6px">${esc(src)}</span> <span class="engine-tab-count">${bySource[src].length}</span></button>`).join('')}
    </div>
    <div class="engine-tab-content">`;

    sources.forEach((src, i) => {
      html += `<div class="engine-tab-pane${i === 0 ? ' active' : ''}" id="${safeId(src)}">`;
      bySource[src].forEach(r => { html += renderResultCard(r); });
      html += `</div>`;
    });
    html += `</div>`;
    pane.innerHTML = html;
  }

  window.switchEngineTab = function(id) {
    document.querySelectorAll('.engine-sub-tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.engine-tab-pane').forEach(p => p.classList.remove('active'));
    const btn = document.getElementById(id + '_btn');
    const panel = document.getElementById(id);
    if (btn) btn.classList.add('active');
    if (panel) panel.classList.add('active');
  };

  function parseWhoisText(raw) {
    if (!raw || typeof raw !== 'string') return [];
    return raw.split('\n')
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('%') && !l.startsWith('#') && !l.startsWith('>'))
      .map(line => { const c = line.indexOf(':'); return c > 0 ? [line.slice(0, c).trim(), line.slice(c + 1).trim()] : null; })
      .filter(pair => pair && pair[0] && pair[1]);
  }

  function renderResultCard(r) {
    if (!r || !r.data) return '<div class="result-card error-card"><div class="result-body" style="color:var(--text-muted);font-size:12px">No data available</div></div>';
    const sev = (r.data.severity || 'info').toLowerCase();
    const link = r.data.link || r.data.url || '';
    const linkHtml = link ? `<a href="${esc(link)}" target="_blank" rel="noopener" class="breach-link" style="margin-top:10px;display:inline-block">🔗 View Source</a>` : '';
    const confClass = r.confidence >= 0.7 ? 'high' : r.confidence >= 0.4 ? 'medium' : 'low';
    const typeLbl = r.type.replace(/_/g, ' ');
    const safeSrcClass = (r.source || '').toLowerCase().replace(/[^a-z0-9-]/g, '');
    const sevBadge = r.data.severity ? `<span class="severity-badge ${sev}">${r.data.severity}</span>` : '';
    const confBar = `<div class="confidence-bar"><div class="confidence-track"><div class="confidence-fill ${confClass}" style="width:${r.confidence * 100}%"></div></div><span class="confidence-label">${(r.confidence * 100).toFixed(0)}%</span></div>`;

    function wrap(body) {
      return `<div class="result-card">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge ${safeSrcClass}">${esc(r.source)}</span> <span class="result-type" style="margin-left:8px">${typeLbl}</span>${sevBadge}</div>
          ${confBar}
        </div>
        <div class="result-body">${body}</div>
        ${linkHtml}
      </div>`;
    }

    const d = r.data;
    const SEV_COLOR = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e', INFO: '#94a3b8' };

    if (r.type === 'port_scan' || r.type === 'service_detection') {
      const ports = d.openPorts || [];
      let body = '';
      if (d.ip) body += kv('Target IP', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.ip)}</span>`);
      if (d.scanMethod) body += kv('Method', `<span class="chip-tag">${esc(d.scanMethod)}</span>`);
      if (d.os && (d.os.name || typeof d.os === 'string')) body += kv('OS Detected', `<span class="chip-tag">${esc(d.os.name || d.os)}</span>`);
      if (!ports.length) {
        body += `<div style="color:var(--text-muted);font-size:13px;padding:12px 0">No open ports found</div>`;
      } else {
        const grouped = {};
        ports.forEach(p => { const s = p.severity || 'INFO'; if (!grouped[s]) grouped[s] = []; grouped[s].push(p); });
        ['CRITICAL','HIGH','MEDIUM','LOW','INFO'].forEach(sv => {
          const ps = grouped[sv]; if (!ps || !ps.length) return;
          const c = SEV_COLOR[sv] || '#94a3b8';
          body += `<div style="margin-top:14px"><div style="font-size:11px;font-weight:700;color:${c};text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">${sv} — ${ps.length} port(s)</div>
            <div class="port-scan-grid">${ps.map(p => `<div class="port-card" style="border-left:3px solid ${c}">
              <div class="port-card-header"><span class="port-number" style="color:${c}">${p.port}</span><span class="port-service">${esc(p.service || 'unknown')}</span></div>
              ${p.version ? `<div class="port-version">${esc(p.version)}</div>` : ''}
              ${p.risk ? `<div style="font-size:10px;color:${c};margin-top:3px">${esc(p.risk)}</div>` : ''}
              ${p.banner ? `<div class="port-banner">${esc(String(p.banner).substring(0, 120))}</div>` : ''}
              ${p.httpTitle ? `<div style="font-size:11px;color:var(--text-secondary);margin-top:4px">📄 ${esc(p.httpTitle)}</div>` : ''}
            </div>`).join('')}</div></div>`;
        });
      }
      return wrap(body);
    }

    if (r.type === 'port_scan_summary') {
      let body = '';
      if (d.ip) body += kv('Target', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.ip)}</span>`);
      if (d.totalOpenPorts !== undefined) body += kv('Open Ports', `<span class="chip-tag" style="color:#f97316;font-weight:700">${d.totalOpenPorts}</span>`);
      if (d.riskScore !== undefined) body += kv('Risk Score', `<span class="chip-tag">${d.riskScore}/100</span>`);
      if (d.scanMethod) body += kv('Method', `<span class="chip-tag">${esc(d.scanMethod)}</span>`);
      if (d.scanDurationMs) body += kv('Duration', `<span class="chip-tag">${(d.scanDurationMs / 1000).toFixed(1)}s</span>`);
      if (d.headlines && d.headlines.length) {
        body += `<div style="margin-top:12px;border-top:1px solid var(--border-color);padding-top:12px">
          ${d.headlines.map(h => `<div style="font-size:12px;color:var(--text-secondary);padding:3px 0;border-bottom:1px solid rgba(255,255,255,0.04)">▸ ${esc(h)}</div>`).join('')}
        </div>`;
      }
      return wrap(body);
    }

    if (r.type === 'cve_findings' && r.source === 'CVEMap') {
      const cves = d.cves || [];
      let body = '';
      if (d.technology) body += `<div style="font-weight:700;font-size:14px;color:var(--accent);margin-bottom:10px">🔧 ${esc(d.technology)}</div>`;
      if (d.description) body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px;line-height:1.5">${esc(d.description)}</div>`;
      if (cves.length) {
        body += `<div style="display:flex;flex-direction:column;gap:6px">`;
        cves.forEach(cve => {
          const cvssColor = (cve.cvss || 0) >= 9 ? '#ef4444' : (cve.cvss || 0) >= 7 ? '#f97316' : (cve.cvss || 0) >= 4 ? '#eab308' : '#22c55e';
          const sevLbl = cve.severity || (cve.cvss >= 9 ? 'CRITICAL' : cve.cvss >= 7 ? 'HIGH' : cve.cvss >= 4 ? 'MEDIUM' : 'LOW');
          body += `<div style="background:rgba(0,0,0,0.2);border:1px solid var(--border);border-left:3px solid ${cvssColor};border-radius:8px;padding:10px 12px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <a href="${esc(cve.link || 'https://nvd.nist.gov/vuln/detail/' + cve.id)}" target="_blank" rel="noopener" style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:#818cf8;text-decoration:none">${esc(cve.id)}</a>
              <div style="display:flex;gap:6px;align-items:center">
                <span style="font-size:12px;font-weight:700;color:${cvssColor}">CVSS ${cve.cvss || 'N/A'}</span>
                <span class="severity-badge ${sevLbl.toLowerCase()}" style="font-size:10px">${sevLbl}</span>
              </div>
            </div>
            <div style="font-size:11px;color:var(--text-secondary);line-height:1.5">${esc((cve.description || '').substring(0, 250))}${(cve.description || '').length > 250 ? '...' : ''}</div>
            ${cve.epss ? `<div style="font-size:10px;color:var(--text-muted);margin-top:4px">EPSS: ${(cve.epss * 100).toFixed(1)}% exploitation probability</div>` : ''}
            ${cve.published ? `<div style="font-size:10px;color:var(--text-muted);margin-top:2px">Published: ${esc(cve.published.substring(0, 10))}</div>` : ''}
          </div>`;
        });
        body += `</div>`;
      }
      return wrap(body);
    }

    if (r.type === 'cve_summary' && r.source === 'CVEMap') {
      const sevColors = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e' };
      let body = `<div style="font-weight:700;font-size:14px;color:var(--accent);margin-bottom:12px">📊 Vulnerability Summary</div>`;
      // Severity grid
      body += `<div style="display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:12px">
        <div style="text-align:center;padding:10px;background:rgba(255,255,255,0.04);border-radius:8px">
          <div style="font-size:20px;font-weight:700;color:var(--text-primary)">${d.totalVulnerabilities || 0}</div>
          <div style="font-size:9px;color:var(--text-muted);font-weight:600;letter-spacing:.06em;margin-top:2px">TOTAL</div>
        </div>
        <div style="text-align:center;padding:10px;background:rgba(239,68,68,0.08);border-radius:8px;border:1px solid rgba(239,68,68,0.2)">
          <div style="font-size:20px;font-weight:700;color:#ef4444">${d.critical || 0}</div>
          <div style="font-size:9px;color:#ef4444;font-weight:600;letter-spacing:.06em;margin-top:2px">CRITICAL</div>
        </div>
        <div style="text-align:center;padding:10px;background:rgba(249,115,22,0.08);border-radius:8px;border:1px solid rgba(249,115,22,0.2)">
          <div style="font-size:20px;font-weight:700;color:#f97316">${d.high || 0}</div>
          <div style="font-size:9px;color:#f97316;font-weight:600;letter-spacing:.06em;margin-top:2px">HIGH</div>
        </div>
        <div style="text-align:center;padding:10px;background:rgba(234,179,8,0.08);border-radius:8px;border:1px solid rgba(234,179,8,0.2)">
          <div style="font-size:20px;font-weight:700;color:#eab308">${d.medium || 0}</div>
          <div style="font-size:9px;color:#eab308;font-weight:600;letter-spacing:.06em;margin-top:2px">MEDIUM</div>
        </div>
        <div style="text-align:center;padding:10px;background:rgba(34,197,94,0.08);border-radius:8px;border:1px solid rgba(34,197,94,0.2)">
          <div style="font-size:20px;font-weight:700;color:#22c55e">${d.low || 0}</div>
          <div style="font-size:9px;color:#22c55e;font-weight:600;letter-spacing:.06em;margin-top:2px">LOW</div>
        </div>
      </div>`;
      // Extra stats row (PoC, KEV, high EPSS)
      if (d.pocAvailable > 0 || d.activelyExploited > 0 || d.highEPSS > 0) {
        body += `<div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">`;
        if (d.activelyExploited > 0) body += `<span style="padding:4px 10px;background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.3);border-radius:6px;font-size:11px;font-weight:700;color:#ef4444">🚨 ${d.activelyExploited} Actively Exploited (CISA KEV)</span>`;
        if (d.pocAvailable > 0) body += `<span style="padding:4px 10px;background:rgba(249,115,22,0.12);border:1px solid rgba(249,115,22,0.3);border-radius:6px;font-size:11px;font-weight:700;color:#f97316">💣 ${d.pocAvailable} PoC Available</span>`;
        if (d.highEPSS > 0) body += `<span style="padding:4px 10px;background:rgba(234,179,8,0.12);border:1px solid rgba(234,179,8,0.3);border-radius:6px;font-size:11px;font-weight:700;color:#eab308">📈 ${d.highEPSS} High EPSS (&gt;50%)</span>`;
        body += `</div>`;
      }
      // Technology breakdown
      if (d.techCVEBreakdown && d.techCVEBreakdown.length > 0) {
        body += `<div style="font-weight:600;font-size:12px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Technology → CVE Breakdown</div>`;
        body += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:6px;margin-bottom:12px">`;
        d.techCVEBreakdown.slice(0, 8).forEach(t => {
          const critBadge = t.critical > 0 ? `<span style="color:#ef4444;font-weight:700">${t.critical} CRIT</span>` : '';
          const highBadge = t.high > 0 ? `<span style="color:#f97316;font-weight:700">${t.high} HIGH</span>` : '';
          body += `<div style="padding:8px 10px;background:rgba(255,255,255,0.03);border-radius:6px;border:1px solid var(--border-color)">
            <div style="font-size:12px;font-weight:600;color:var(--text-primary)">${esc(t.technology)}</div>
            <div style="font-size:11px;color:var(--text-muted);margin-top:2px">${t.total} CVEs — ${critBadge} ${highBadge}</div>
          </div>`;
        });
        body += `</div>`;
      }
      // Technologies scanned
      if (d.technologies && d.technologies.length) body += kv('Technologies Scanned', d.technologies.map(t => `<span class="chip-tag">${esc(t)}</span>`).join(' '));
      // Individual CVE list
      if (d.topCVEs && d.topCVEs.length > 0) {
        body += `<div style="font-weight:600;font-size:12px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin:12px 0 6px">Top CVEs (${d.topCVEs.length}${d.totalVulnerabilities > d.topCVEs.length ? ' of ' + d.totalVulnerabilities : ''})</div>`;
        body += `<div style="display:flex;flex-direction:column;gap:4px;max-height:400px;overflow-y:auto">`;
        d.topCVEs.forEach(c => {
          const sColor = sevColors[c.severity] || '#64748b';
          body += `<div style="display:flex;align-items:center;gap:8px;padding:6px 10px;background:rgba(255,255,255,0.02);border-left:3px solid ${sColor};border-radius:0 6px 6px 0">
            <a href="${c.link || 'https://nvd.nist.gov/vuln/detail/' + c.id}" target="_blank" style="color:#60a5fa;font-family:var(--font-mono);font-size:12px;font-weight:600;text-decoration:none;min-width:140px">${esc(c.id)}</a>
            <span style="font-size:11px;font-weight:700;color:${sColor};min-width:70px">${c.cvss ? 'CVSS ' + c.cvss : ''} <span style="font-size:9px;padding:1px 5px;background:${sColor}22;border:1px solid ${sColor}44;border-radius:3px">${c.severity}</span></span>
            ${c.technology ? `<span style="font-size:10px;color:var(--text-muted);background:rgba(255,255,255,0.05);padding:1px 6px;border-radius:3px">${esc(c.technology)}</span>` : ''}
            ${c.isKEV ? '<span style="font-size:9px;background:rgba(239,68,68,0.15);color:#f87171;padding:1px 4px;border-radius:3px;font-weight:700">KEV</span>' : ''}
            ${c.hasPOC ? '<span style="font-size:9px;background:rgba(249,115,22,0.15);color:#fb923c;padding:1px 4px;border-radius:3px;font-weight:700">PoC</span>' : ''}
            <span style="font-size:10px;color:var(--text-secondary);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc((c.description || '').substring(0, 120))}</span>
          </div>`;
        });
        body += `</div>`;
      }
      if (d.dataSource) body += `<div style="margin-top:8px;font-size:10px;color:var(--text-muted)">Source: ${esc(d.dataSource)}</div>`;
      return wrap(body);
    }

    if (r.type === 'kev_alert') {
      const vulns = d.vulnerabilities || [];
      let body = `<div style="font-weight:700;font-size:14px;color:#ef4444;margin-bottom:8px">🚨 CISA Known Exploited Vulnerabilities</div>`;
      if (d.message) body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px;line-height:1.5">${esc(d.message)}</div>`;
      if (vulns.length) {
        body += `<div style="display:flex;flex-direction:column;gap:6px">`;
        vulns.forEach(v => {
          body += `<div style="background:rgba(239,68,68,0.06);border:1px solid rgba(239,68,68,0.2);border-left:3px solid #ef4444;border-radius:8px;padding:10px 12px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <a href="https://nvd.nist.gov/vuln/detail/${esc(v.cveId || '')}" target="_blank" rel="noopener" style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:#ef4444;text-decoration:none">${esc(v.cveId || 'Unknown CVE')}</a>
              <span class="severity-badge critical" style="font-size:10px">ACTIVELY EXPLOITED</span>
            </div>
            ${v.name ? `<div style="font-size:12px;font-weight:600;color:var(--text-primary);margin-bottom:3px">${esc(v.name)}</div>` : ''}
            ${v.shortDescription ? `<div style="font-size:11px;color:var(--text-secondary);line-height:1.5">${esc(v.shortDescription.substring(0, 250))}</div>` : ''}
            ${v.dateAdded ? `<div style="font-size:10px;color:var(--text-muted);margin-top:4px">Added to KEV: ${esc(v.dateAdded)}</div>` : ''}
          </div>`;
        });
        body += `</div>`;
      }
      return wrap(body);
    }

    if (r.type === 'poc_available') {
      const vulns = d.vulnerabilities || d.cves || [];
      let body = `<div style="font-weight:700;font-size:14px;color:#f97316;margin-bottom:8px">💥 Public Exploit Available</div>`;
      if (d.message) body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px;line-height:1.5">${esc(d.message)}</div>`;
      if (d.technology) body += kv('Technology', `<span class="chip-tag">${esc(d.technology)}</span>`);
      if (vulns.length) {
        body += `<div style="display:flex;flex-direction:column;gap:6px">`;
        vulns.forEach(v => {
          const cvssColor = (v.cvss || 0) >= 9 ? '#ef4444' : (v.cvss || 0) >= 7 ? '#f97316' : (v.cvss || 0) >= 4 ? '#eab308' : '#22c55e';
          body += `<div style="background:rgba(249,115,22,0.06);border:1px solid rgba(249,115,22,0.2);border-left:3px solid #f97316;border-radius:8px;padding:10px 12px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-family:var(--font-mono);font-size:13px;font-weight:700;color:#f97316">${esc(v.cveId || v.id || 'CVE')}</span>
              <div style="display:flex;gap:6px;align-items:center">
                ${v.cvss ? `<span style="font-size:12px;font-weight:700;color:${cvssColor}">CVSS ${v.cvss}</span>` : ''}
                <span style="background:rgba(249,115,22,0.15);color:#f97316;font-size:10px;padding:2px 7px;border-radius:10px;font-weight:600">PoC EXISTS</span>
              </div>
            </div>
            ${v.description || v.shortDescription ? `<div style="font-size:11px;color:var(--text-secondary);line-height:1.5">${esc((v.description || v.shortDescription || '').substring(0, 250))}</div>` : ''}
            ${v.pocUrl ? `<a href="${esc(v.pocUrl)}" target="_blank" rel="noopener" style="font-size:11px;color:#818cf8;text-decoration:none;margin-top:4px;display:inline-block">🔗 View Exploit</a>` : ''}
          </div>`;
        });
        body += `</div>`;
      }
      return wrap(body);
    }

    if (r.type === 'waf_detection' || r.type === 'waf_summary') {
      let body = '';
      if (d.wafDetected) {
        body += `<div class="waf-card"><div class="waf-card-header"><span class="waf-name">${esc(d.wafName || 'Unknown WAF')}</span>${d.wafType ? `<span class="waf-type-badge">${esc(d.wafType)}</span>` : ''}</div>`;
        if (d.confidence !== undefined) body += kv('Confidence', `<span class="chip-tag">${Math.round((d.confidence || 0) * 100)}%</span>`);
        if (d.vendor) body += kv('Vendor', esc(d.vendor));
        if (d.detectionMethod) body += kv('Detection', (Array.isArray(d.detectionMethod) ? d.detectionMethod : [d.detectionMethod]).map(m => `<span class="chip-tag">${esc(m)}</span>`).join(' '));
        if (d.headersFound && d.headersFound.length) body += kv('Headers', `<div class="chip-list">${d.headersFound.map(h => `<span class="chip-tag">${esc(h)}</span>`).join('')}</div>`);
        if (d.blockingBehavior) {
          const bb = d.blockingBehavior;
          body += kv('Blocking', bb.blocked ? '<span class="severity-badge critical">Active — WAF is blocking probes</span>' : '<span class="chip-tag success-chip">No active blocking</span>');
          if (bb.normalStatus) body += kv('HTTP Status', `<span class="chip-tag">${bb.normalStatus}</span>`);
        }
        if (d.bypassDifficulty) body += kv('Bypass Difficulty', esc(d.bypassDifficulty));
        body += `</div>`;
      } else {
        body += `<div class="waf-not-detected">✅ No WAF/CDN detected — direct origin server connection</div>`;
      }
      return wrap(body);
    }

    if (r.type === 'whois_raw' || r.type === 'ip_info' || r.type === 'ip_whois') {
      const raw = typeof d.rawText === 'string' ? d.rawText : typeof d.rawWhois === 'string' ? d.rawWhois : '';
      if (raw) {
        const pairs = parseWhoisText(raw);
        const body = `<div class="whois-table">${pairs.slice(0, 50).map(([k, v]) => `<div class="whois-row"><span class="whois-key">${esc(k)}</span><span class="whois-val">${esc(v)}</span></div>`).join('')}</div>`;
        return wrap(body);
      }
    }

    if (r.type === 'domain_registration') {
      let body = '';
      if (d.domain) body += kv('Domain', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.domain)}</span>`);
      if (d.registrar && d.registrar !== 'N/A') body += kv('Registrar', esc(d.registrar));
      if (d.creationDate && d.creationDate !== 'N/A') body += kv('Created', esc(d.creationDate));
      if (d.expirationDate && d.expirationDate !== 'N/A') body += kv('Expires', esc(d.expirationDate));
      if (d.updatedDate && d.updatedDate !== 'N/A') body += kv('Updated', esc(d.updatedDate));
      if (d.nameServers) { const ns = Array.isArray(d.nameServers) ? d.nameServers : [d.nameServers]; body += kv('Nameservers', `<div class="chip-list">${ns.filter(Boolean).map(n => `<span class="chip-tag">${esc(n)}</span>`).join('')}</div>`); }
      if (d.status) { const st = Array.isArray(d.status) ? d.status : (d.status || '').split(/\s+/); body += kv('Status', `<div class="chip-list">${st.slice(0,6).map(s => `<span class="chip-tag">${esc(s)}</span>`).join('')}</div>`); }
      if (d.dnssec && d.dnssec !== 'N/A') body += kv('DNSSEC', esc(d.dnssec));
      return wrap(body);
    }

    if (r.type === 'geolocation' || r.type === 'ip_details') {
      let body = '';
      if (d.ip) body += kv('IP', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.ip)}</span>`);
      if (d.country) body += kv('Country', esc(d.country) + (d.countryCode ? ` (${d.countryCode})` : ''));
      if (d.city) body += kv('City', esc(d.city) + (d.region ? `, ${d.region}` : ''));
      if (d.isp || d.organization) body += kv('ISP / Org', esc(d.isp || d.organization || ''));
      if (d.asn) body += kv('ASN', esc(d.asn));
      if (d.timezone) body += kv('Timezone', esc(d.timezone));
      if (d.riskIndicators && d.riskIndicators.length) body += kv('Risk Flags', `<div class="chip-list">${d.riskIndicators.map(ri => `<span class="chip-tag" style="color:#f87171">${esc(ri)}</span>`).join('')}</div>`);
      return wrap(body);
    }

    const dnsRenderTypes = new Set(['dns_records', 'dns_resolution', 'dns_a', 'dns_aaaa', 'dns_mx', 'dns_txt', 'dns_ns', 'dns_soa', 'mx_records', 'ns_records', 'spf_record', 'dmarc_record', 'dkim_record', 'soa_record']);
    if (dnsRenderTypes.has(r.type)) {
      const fmtRec = (rec) => {
        if (typeof rec === 'object') {
          if ('exchange' in rec || 'host' in rec) {
            const mx = rec.exchange || rec.host || '';
            return mx ? (rec.priority != null ? `${mx} (priority: ${rec.priority})` : mx) : '(null MX — no mail server)';
          }
          if (rec.name && rec.port != null) return `${rec.name}:${rec.port}` + (rec.priority != null ? ` (pri: ${rec.priority})` : '');
          return rec.address || rec.value || rec.record || JSON.stringify(rec);
        }
        return String(rec);
      };
      let body = '';
      if (d.records) {
        if (Array.isArray(d.records)) {
          // Flat array: [{host, priority}] or strings
          const label = r.type.replace('dns_', '').replace('_records', '').replace('_record', '').toUpperCase();
          const vals = d.records.map(rec => `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(fmtRec(rec))}</span>`).join('');
          body += kv(label || 'Records', `<div class="chip-list">${vals}</div>`);
        } else {
          // Keyed object: { MX: [...], A: [...] }
          Object.entries(d.records).forEach(([type, recs]) => {
            if (!recs) return;
            if (!Array.isArray(recs)) { body += kv(type, `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(String(recs))}</span>`); return; }
            if (!recs.length) return;
            const vals = recs.map(rec => `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(fmtRec(rec))}</span>`).join('');
            body += kv(type, `<div class="chip-list">${vals}</div>`);
          });
        }
      }
      // Also show key fields for DNSSecurity types
      if (d.record && !body) body += kv('Record', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(typeof d.record === 'string' ? d.record : JSON.stringify(d.record))}</span>`);
      if (d.primaryMX !== undefined && !body.includes('MX')) body += kv('Primary MX', esc(d.primaryMX || '(none)'));
      if (d.emailProvider && d.emailProvider !== 'unknown') body += kv('Email Provider', esc(d.emailProvider));
      return wrap(body || renderFields(d));
    }

    if (r.type === 'ip_abuse_report') {
      const scoreColor = d.abuseScore >= 80 ? '#ef4444' : d.abuseScore >= 50 ? '#f97316' : d.abuseScore >= 20 ? '#eab308' : '#22c55e';
      let body = '';
      body += kv('IP Address', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.ip)}</span>`);
      body += kv('Abuse Score', `<span style="font-weight:700;color:${scoreColor}">${d.abuseScore}%</span>`);
      body += kv('Total Reports', `${d.totalReports} from ${d.numDistinctUsers} distinct users`);
      if (d.countryName) body += kv('Country', esc(d.countryName));
      if (d.isp) body += kv('ISP', esc(d.isp));
      if (d.usageType) body += kv('Usage Type', esc(d.usageType));
      if (d.lastReportedAt) body += kv('Last Reported', esc(d.lastReportedAt.substring(0, 10)));
      if (d.isTor) body += kv('Tor Exit Node', '<span class="severity-badge high">YES</span>');
      if (d.isWhitelisted) body += kv('Whitelisted', '<span class="severity-badge info">YES</span>');
      return wrap(body);
    }

    if (r.type === 'nikto_finding') {
      const c = SEV_COLOR[sev] || '#94a3b8';
      let body = '';
      body += `<div style="font-size:13px;font-weight:600;color:${c};margin-bottom:8px;line-height:1.5">${esc(d.description || d.title || '')}</div>`;
      if (d.path) body += kv('Path', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.path)}</span>`);
      if (d.method) body += kv('Method', `<span class="chip-tag">${esc(d.method)}</span>`);
      if (d.references) body += kv('Reference', `<a href="${esc(d.references)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px;word-break:break-all">${esc(d.references)}</a>`);
      return `<div class="result-card" style="border-left:3px solid ${c}">
        <div class="result-card-header">
          <div class="result-source"><span class="result-type">nikto finding</span><span class="severity-badge ${sev.toLowerCase()}">${sev}</span></div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'nikto_summary') {
      let body = '';
      if (d.targetUrl) body += kv('Target', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.targetUrl)}</span>`);
      body += kv('Findings', `<span style="font-weight:700;color:${d.totalFindings > 0 ? '#f97316' : '#22c55e'}">${d.totalFindings}</span>`);
      if (d.critical) body += kv('Critical', `<span style="color:#ef4444;font-weight:700">${d.critical}</span>`);
      if (d.high) body += kv('High', `<span style="color:#f97316;font-weight:700">${d.high}</span>`);
      if (d.medium) body += kv('Medium', `<span style="color:#eab308;font-weight:700">${d.medium}</span>`);
      if (d.low) body += kv('Low', `<span style="color:#22c55e">${d.low}</span>`);
      if (d.serverBanner) body += kv('Server Banner', esc(d.serverBanner));
      if (d.scanDuration) body += kv('Duration', esc(d.scanDuration));
      return wrap(body);
    }

    if (r.type === 'nuclei_finding') {
      const c = SEV_COLOR[sev] || '#94a3b8';
      let body = '';
      body += `<div style="font-size:13px;font-weight:600;color:${c};margin-bottom:8px">${esc(d.name || d.templateId || '')}</div>`;
      if (d.templateId) body += kv('Template', `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(d.templateId)}</span>`);
      if (d.host) body += kv('Host', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.host)}</span>`);
      if (d.matched && d.matched !== d.host) body += kv('Matched At', `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(d.matched)}</span>`);
      if (d.description) body += kv('Description', esc(d.description));
      if (d.cve) body += kv('CVE', `<span class="chip-tag cve-chip" style="color:#f87171;border-color:rgba(248,113,113,.3)">${esc(d.cve)}</span>`);
      if (d.cvss) body += kv('CVSS', `<span class="chip-tag">${d.cvss}</span>`);
      const tags = Array.isArray(d.tags) ? d.tags : (d.tags || '').split ? (d.tags || '').split(',').filter(Boolean) : [];
      if (tags.length) body += kv('Tags', `<div class="chip-list">${tags.map(t => `<span class="chip-tag">${esc(String(t).trim())}</span>`).join('')}</div>`);
      if (d.reference && d.reference.length) {
        const refs = Array.isArray(d.reference) ? d.reference : [d.reference];
        body += kv('Reference', refs.slice(0, 2).map(ref => `<a href="${esc(ref)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px;display:block;word-break:break-all">${esc(ref)}</a>`).join(''));
      }
      if (d.extractedResults && d.extractedResults.length) body += kv('Extracted', `<div class="chip-list">${d.extractedResults.slice(0, 5).map(e => `<span class="chip-tag" style="font-family:var(--font-mono);font-size:10px">${esc(String(e))}</span>`).join('')}</div>`);
      return `<div class="result-card" style="border-left:3px solid ${c}">
        <div class="result-card-header">
          <div class="result-source"><span class="result-type">nuclei finding</span><span class="severity-badge ${sev.toLowerCase()}">${sev}</span></div>
          <span class="chip-tag" style="font-size:10px">${Math.round((r.confidence || 0.9) * 100)}% confidence</span>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'nuclei_summary') {
      let body = '';
      body += kv('Total Findings', `<span style="font-weight:700;color:#f97316">${d.totalFindings}</span>`);
      if (d.targetsScanned) body += kv('Targets Scanned', `${d.targetsScanned}`);
      if (d.bySeverity) {
        ['CRITICAL','HIGH','MEDIUM','LOW'].forEach(sv => {
          if (d.bySeverity[sv]) body += kv(sv, `<span style="color:${SEV_COLOR[sv]};font-weight:700">${d.bySeverity[sv]}</span>`);
        });
      }
      return wrap(body);
    }

    if (r.type === 'correlation_insight') {
      const sev = (d.severity || 'INFO').toUpperCase();
      const SEV_COLOR = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e', INFO: '#94a3b8' };
      const c = SEV_COLOR[sev] || '#94a3b8';
      let body = '';
      body += `<div style="font-size:14px;font-weight:600;color:${c};margin-bottom:10px;line-height:1.4">${esc(d.title || '')}</div>`;
      if (d.description) body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:12px;line-height:1.6">${esc(d.description)}</div>`;
      if (d.chain && d.chain.length) {
        body += `<div style="margin-bottom:10px">`;
        body += `<div style="font-size:10px;font-weight:700;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Evidence Chain</div>`;
        body += d.chain.map((step, i) => `<div style="display:flex;align-items:flex-start;gap:8px;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.04)"><span style="font-size:10px;min-width:18px;color:var(--text-muted);font-family:var(--font-mono)">${i + 1}.</span><span style="font-size:12px;color:var(--text-secondary)">${esc(step)}</span></div>`).join('');
        body += `</div>`;
      }
      if (d.tools && d.tools.length) body += kv('Tools', `<div class="chip-list">${d.tools.map(t => `<span class="chip-tag">${esc(t)}</span>`).join('')}</div>`);
      if (d.entities && d.entities.length) body += kv('Entities', `<div class="chip-list">${d.entities.slice(0, 8).map(e => `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(e)}</span>`).join('')}${d.entities.length > 8 ? `<span class="chip-tag" style="opacity:.6">+${d.entities.length - 8} more</span>` : ''}</div>`);
      if (d.cves && d.cves.length) body += kv('CVEs', `<div class="chip-list">${d.cves.map(cv => `<span class="chip-tag cve-chip" style="color:#f87171;border-color:rgba(248,113,113,.3)">${esc(cv)}</span>`).join('')}</div>`);
      if (d.remediation) body += `<div style="margin-top:12px;padding:10px;background:rgba(6,182,212,.05);border:1px solid rgba(6,182,212,.15);border-radius:8px"><span style="font-size:10px;font-weight:700;color:var(--accent-cyan);letter-spacing:.5px;text-transform:uppercase">Remediation</span><div style="font-size:12px;color:var(--text-secondary);margin-top:4px;line-height:1.6">${esc(d.remediation)}</div></div>`;
      return `<div class="result-card" style="border-left:3px solid ${c}">
        <div class="result-card-header">
          <div class="result-source"><span class="result-type">correlation insight</span><span class="severity-badge ${sev.toLowerCase()}">${sev}</span></div>
          <div style="display:flex;align-items:center;gap:6px"><span style="font-size:10px;color:var(--text-muted)">AutoCorrelator</span><span class="chip-tag" style="font-size:10px">${Math.round((r.confidence || 0.92) * 100)}% confidence</span></div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'ai_correlation_insight') {
      const sevColor = d.riskLevel === 'CRITICAL' ? '#ef4444' : d.riskLevel === 'HIGH' ? '#f97316' : d.riskLevel === 'MEDIUM' ? '#eab308' : '#64748b';
      let body = '';
      body += `<div style="font-size:13px;color:${sevColor};margin-bottom:10px;line-height:1.5">💡 ${esc(d.insight || '')}</div>`;
      if (d.summary) body += `<div style="font-size:12px;color:var(--text-secondary);padding:8px 10px;background:rgba(139,92,246,0.06);border-radius:6px;border-left:2px solid rgba(139,92,246,0.3);line-height:1.6">${esc(d.summary)}</div>`;
      if (d.wave) body += kv('Wave', `<span class="chip-tag">${d.wave}</span>`);
      return `<div class="result-card" style="border-left:3px solid rgba(139,92,246,0.6)">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(139,92,246,0.15);color:#a855f7;border-color:rgba(139,92,246,0.3)">AI-Orchestrator</span><span class="result-type" style="margin-left:8px">correlation insight</span>${d.riskLevel ? `<span class="severity-badge ${(d.riskLevel || '').toLowerCase()}" style="margin-left:6px">${d.riskLevel}</span>` : ''}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'cloud_bucket_public' || r.type === 'cloud_bucket_private') {
      const isPublic = r.type === 'cloud_bucket_public';
      const sevColor = isPublic ? '#ef4444' : '#64748b';
      const provIcon = d.provider === 'AWS S3' ? '🔶' : d.provider === 'Azure Blob' ? '🔷' : '🟩';
      let body = '';
      body += kv('Provider', `${provIcon} <strong>${esc(d.provider)}</strong>`);
      body += kv('Bucket', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.bucket)}</span>`);
      body += kv('URL', `<a href="${esc(d.url)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px;word-break:break-all">${esc(d.url)}</a>`);
      if (d.warning) body += `<div style="margin-top:10px;padding:8px 10px;border-radius:6px;font-size:12px;color:${sevColor};background:${sevColor}11;border:1px solid ${sevColor}33">${esc(d.warning)}</div>`;
      return `<div class="result-card" style="border-left:3px solid ${sevColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge cloudenum">CloudEnum</span><span class="result-type" style="margin-left:8px">${isPublic ? 'open bucket' : 'private bucket'}</span>${isPublic ? '<span class="severity-badge critical" style="margin-left:6px">CRITICAL</span>' : '<span class="severity-badge info" style="margin-left:6px">INFO</span>'}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.source === 'BruteForce' && r.type !== 'bruteforce_summary') {
      const modeLabels = { directory_bruteforce: '📁 Directory Recursive Scanner', api_bruteforce: '🔌 API Endpoint Mapper', file_bruteforce: '📄 File Discovery', backup_bruteforce: '💾 Backup & Archive Hunter', hidden_route_bruteforce: '🕵️ Hidden Route Finder', subdomain_bruteforce: '🌐 Subdomain DNS Brute-Force', vhost_bruteforce: '🏭 VHost Discovery', numeric_id_bruteforce: '🔢 Numeric ID Enumerator', tech_specific_bruteforce: '🔧 Technology Fingerprint Scanner' };
      const modeLabel = modeLabels[r.type] || r.type.replace(/_/g, ' ');
      const bfSevColor = d.severity === 'CRITICAL' ? '#ef4444' : d.severity === 'HIGH' ? '#f97316' : d.severity === 'MEDIUM' ? '#eab308' : '#64748b';
      let body = '';
      if (d.domain) body += kv('Target', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.domain)}</span>`);
      body += kv('Findings', `<span style="font-weight:700;color:${d.totalFound > 0 ? '#f97316' : 'var(--text-muted)'}">${d.totalFound || 0}</span>`);
      if (d.criticalPaths > 0) body += kv('Critical Paths', `<span style="color:#ef4444;font-weight:700">${d.criticalPaths}</span>`);
      if (d.byStatusCode) {
        const parts = Object.entries(d.byStatusCode).filter(([, v]) => {
          const count = typeof v === 'object' ? (v.findings?.length || 0) : (v || 0);
          return count > 0;
        }).map(([k, v]) => {
          const count = typeof v === 'object' ? (v.findings?.length || 0) : v;
          return `<span class="chip-tag">${k}: ${count}</span>`;
        }).join('');
        if (parts) body += kv('By Status', `<div class="chip-list">${parts}</div>`);
      }
      body += `<div style="margin-top:8px;font-size:11px;color:var(--text-muted)">See Enumeration tab for detailed findings →</div>`;
      return `<div class="result-card" style="border-left:3px solid ${bfSevColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge bruteforce">BruteForce</span><span class="result-type" style="margin-left:8px">${modeLabel}</span>${d.severity ? `<span class="severity-badge ${(d.severity || '').toLowerCase()}" style="margin-left:6px">${d.severity}</span>` : ''}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'ai_correlation') {
      const sev = (d.severity || d.data?.severity || 'MEDIUM').toUpperCase();
      const sevColor = sev === 'CRITICAL' ? '#ef4444' : sev === 'HIGH' ? '#f97316' : sev === 'MEDIUM' ? '#eab308' : '#64748b';
      const cat = d.category || d.data?.category || '';
      let body = '';
      body += `<div style="font-size:13px;color:${sevColor};margin-bottom:10px;line-height:1.5">💡 ${esc(d.insight || '')}</div>`;
      if (cat) body += kv('Category', `<span class="chip-tag">${esc(cat)}</span>`);
      const evidence = d.evidence || d.data?.evidence || [];
      if (evidence.length) body += kv('Evidence', `<div class="chip-list">${evidence.map(e => `<span class="chip-tag">${esc(e)}</span>`).join('')}</div>`);
      const rec = d.recommendation || d.data?.recommendation || '';
      if (rec) body += `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;font-size:12px;color:#6ee7b7;background:rgba(110,231,183,0.07);border-left:2px solid rgba(110,231,183,0.3)">🛡 ${esc(rec)}</div>`;
      const conf = typeof r.confidence === 'number' ? Math.round(r.confidence * 100) + '%' : '';
      return `<div class="result-card" style="border-left:3px solid rgba(139,92,246,0.7)">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(139,92,246,0.15);color:#a855f7;border-color:rgba(139,92,246,0.3)">AI-Correlator</span><span class="result-type" style="margin-left:8px">deep correlation</span><span class="severity-badge ${sev.toLowerCase()}" style="margin-left:6px">${sev}</span>${conf ? `<span class="chip-tag" style="margin-left:6px">${conf}</span>` : ''}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'ai_attack_path') {
      const feas = d.attackFeasibility || '';
      const feasColor = feas === 'TRIVIAL' || feas === 'EASY' ? '#ef4444' : feas === 'MODERATE' ? '#f97316' : '#64748b';
      let body = '';
      if (d.impactAssessment) body += `<div style="font-size:13px;color:var(--text-primary);margin-bottom:12px;line-height:1.6">${esc(d.impactAssessment)}</div>`;
      const steps = d.attackPath || [];
      if (steps.length) {
        body += `<div style="margin-bottom:10px">`;
        steps.forEach((s, idx) => {
          const stepColor = s.severity === 'CRITICAL' ? '#ef4444' : s.severity === 'HIGH' ? '#f97316' : s.severity === 'MEDIUM' ? '#eab308' : '#64748b';
          body += `<div style="margin-bottom:6px;padding:6px 10px;border-radius:6px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06)">`;
          body += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:3px">`;
          body += `<span style="font-size:10px;font-weight:700;color:var(--text-muted);min-width:20px">${idx + 1}.</span>`;
          body += `<span style="font-size:11px;font-weight:700;color:${stepColor};text-transform:uppercase">${esc(s.phase || '')}</span>`;
          if (s.tool) body += `<span class="chip-tag" style="font-family:var(--font-mono);font-size:10px">${esc(s.tool)}</span>`;
          body += `</div>`;
          body += `<div style="font-size:12px;color:var(--text-secondary);padding-left:28px">${esc(s.action || '')}</div>`;
          if (s.evidence) body += `<div style="font-size:11px;color:var(--text-muted);padding-left:28px;margin-top:2px;font-style:italic">Evidence: ${esc(s.evidence)}</div>`;
          body += `</div>`;
        });
        body += `</div>`;
      }
      const urgent = d.urgentActions || [];
      if (urgent.length) {
        body += `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(239,68,68,0.07);border-left:2px solid rgba(239,68,68,0.4)">`;
        body += `<div style="font-size:11px;font-weight:700;color:#ef4444;margin-bottom:4px">🚨 URGENT DEFENSIVE ACTIONS</div>`;
        urgent.forEach(u => { body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:2px">• ${esc(u)}</div>`; });
        body += `</div>`;
      }
      if (d.estimatedTime) body += `<div style="margin-top:6px;font-size:11px;color:var(--text-muted)">⏱ Estimated attack time: <strong>${esc(d.estimatedTime)}</strong></div>`;
      return `<div class="result-card" style="border-left:3px solid ${feasColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#ef4444;border-color:rgba(239,68,68,0.3)">AI-AttackPath</span><span class="result-type" style="margin-left:8px">red team playbook</span>${feas ? `<span class="severity-badge ${d.severity ? d.severity.toLowerCase() : 'high'}" style="margin-left:6px">${feas}</span>` : ''}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.source === 'WebSecurityScanner') {
      const sevColor = d.severity === 'CRITICAL' ? '#ef4444' : d.severity === 'HIGH' ? '#f97316' : d.severity === 'MEDIUM' ? '#eab308' : d.severity === 'LOW' ? '#64748b' : '#475569';
      const typeIcons = {
        missing_security_header: '🛡',
        exposed_sensitive_file: '📂',
        admin_panel_found: '🔑',
        security_misconfiguration: '⚙️',
        no_https_redirect: '🔓',
        information_disclosure: 'ℹ️',
        scan_error: '❌',
      };
      const icon = typeIcons[r.type] || '🔍';
      let body = '';
      if (d.description) body += `<div style="font-size:13px;color:var(--text-secondary);margin-bottom:8px;line-height:1.5">${esc(d.description)}</div>`;
      if (d.evidence) body += kv('Evidence', `<span style="font-family:var(--font-mono);font-size:11px;color:#94a3b8">${esc(d.evidence)}</span>`);
      if (d.url) body += kv('URL', `<a href="${esc(d.url)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px">${esc(d.url)}</a>`);
      if (d.statusCode) body += kv('Status', `<span class="chip-tag">${d.statusCode}</span>`);
      if (d.remediation) body += `<div style="margin-top:8px;padding:7px 10px;border-radius:6px;font-size:12px;color:#6ee7b7;background:rgba(110,231,183,0.07);border-left:2px solid rgba(110,231,183,0.3)">🛠 ${esc(d.remediation)}</div>`;
      return `<div class="result-card" style="border-left:3px solid ${sevColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge aivulnscanner">WebSecurityScanner</span><span class="result-type" style="margin-left:8px">${icon} ${r.type.replace(/_/g,' ')}</span><span class="severity-badge ${(d.severity||'info').toLowerCase()}" style="margin-left:6px">${d.severity||'INFO'}</span></div>
          ${d.title ? `<div style="font-size:13px;font-weight:600;color:var(--text-primary)">${esc(d.title)}</div>` : ''}
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'ai_vuln_assessment') {
      const risk = (d.overallRisk || 'MEDIUM').toUpperCase();
      const riskColor = risk === 'CRITICAL' ? '#ef4444' : risk === 'HIGH' ? '#f97316' : risk === 'MEDIUM' ? '#eab308' : '#64748b';
      let body = '';
      if (d.summary) body += `<div style="font-size:13px;color:var(--text-secondary);margin-bottom:12px;line-height:1.7;padding:10px;background:rgba(239,68,68,0.04);border-radius:6px;border-left:2px solid ${riskColor}55">${esc(d.summary)}</div>`;
      const findings = d.criticalFindings || [];
      if (findings.length) {
        body += `<div style="margin-bottom:10px"><div style="font-size:11px;font-weight:700;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px">Critical Findings (${findings.length})</div>`;
        findings.forEach(f => {
          const fc = (f.severity || 'MEDIUM') === 'CRITICAL' ? '#ef4444' : (f.severity || '') === 'HIGH' ? '#f97316' : '#eab308';
          body += `<div style="margin-bottom:6px;padding:8px 10px;border-radius:6px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06)">`;
          body += `<div style="display:flex;align-items:center;gap:6px;margin-bottom:4px"><span style="font-size:11px;font-weight:700;color:${fc}">${esc(f.title||'')}</span><span class="severity-badge ${(f.severity||'medium').toLowerCase()}" style="font-size:10px">${f.severity||''}</span>${f.cvss ? `<span class="chip-tag" style="font-size:10px">CVSS ${f.cvss}</span>` : ''}</div>`;
          body += `<div style="font-size:12px;color:var(--text-secondary)">${esc(f.description||'')}</div>`;
          if (f.remediation) body += `<div style="font-size:11px;color:#6ee7b7;margin-top:4px">🛠 ${esc(f.remediation)}</div>`;
          body += `</div>`;
        });
        body += `</div>`;
      }
      const misconfs = d.misconfigurations || [];
      if (misconfs.length) {
        body += kv('Misconfigurations', `<div class="chip-list">${misconfs.map(m => `<span class="chip-tag">${esc(m)}</span>`).join('')}</div>`);
      }
      const actions = d.immediateActions || [];
      if (actions.length) {
        body += `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(234,179,8,0.07);border-left:2px solid rgba(234,179,8,0.4)">`;
        body += `<div style="font-size:11px;font-weight:700;color:#eab308;margin-bottom:4px">⚡ IMMEDIATE ACTIONS</div>`;
        actions.forEach(a => { body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:2px">• ${esc(a)}</div>`; });
        body += `</div>`;
      }
      return `<div class="result-card" style="border-left:3px solid ${riskColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">AI-VulnAnalysis</span><span class="result-type" style="margin-left:8px">security assessment</span><span class="severity-badge ${risk.toLowerCase()}" style="margin-left:6px">${risk}</span></div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'ai_executive_summary') {
      const risk = (d.riskLevel || 'MEDIUM').toUpperCase();
      const riskColor = risk === 'CRITICAL' ? '#ef4444' : risk === 'HIGH' ? '#f97316' : risk === 'MEDIUM' ? '#eab308' : '#64748b';
      let body = '';
      if (d.title) body += `<div style="font-size:14px;font-weight:700;color:var(--text-primary);margin-bottom:8px">${esc(d.title)}</div>`;
      if (d.summary) body += `<div style="font-size:13px;color:var(--text-secondary);margin-bottom:12px;line-height:1.7;padding:10px;background:rgba(255,255,255,0.03);border-radius:6px">${esc(d.summary)}</div>`;
      const threats = d.topThreats || [];
      if (threats.length) {
        body += `<div style="margin-bottom:8px"><div style="font-size:11px;font-weight:700;color:var(--text-muted);text-transform:uppercase;margin-bottom:4px">Top Threats</div>`;
        threats.forEach(t => { body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:3px;padding-left:10px;border-left:2px solid rgba(239,68,68,0.4)">• ${esc(t)}</div>`; });
        body += `</div>`;
      }
      const actions = d.recommendedActions || [];
      if (actions.length) {
        body += `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(234,179,8,0.07);border-left:2px solid rgba(234,179,8,0.4)">`;
        body += `<div style="font-size:11px;font-weight:700;color:#eab308;margin-bottom:4px">⚡ RECOMMENDED ACTIONS</div>`;
        actions.forEach(a => { body += `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:2px">• ${esc(a)}</div>`; });
        body += `</div>`;
      }
      if (d.confidenceLevel) body += `<div style="margin-top:6px;font-size:11px;color:var(--text-muted)">Confidence: <strong>${esc(d.confidenceLevel)}</strong></div>`;
      return `<div class="result-card" style="border-left:3px solid ${riskColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(99,102,241,0.12);color:#818cf8;border-color:rgba(99,102,241,0.3)">AI-Summary</span><span class="result-type" style="margin-left:8px">executive briefing</span><span class="severity-badge ${risk.toLowerCase()}" style="margin-left:6px">${risk}</span></div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'subdomain_takeover_vulnerable') {
      let body = '';
      body += kv('Subdomain', d.subdomain ? `<span class="chip-tag" style="font-family:var(--font-mono);color:#ef4444">${esc(d.subdomain)}</span>` : '<span style="color:var(--text-muted)">Unknown</span>');
      body += kv('CNAME Target', d.cname ? `<code style="font-family:var(--font-mono);font-size:12px">${esc(d.cname)}</code>` : '<span style="color:var(--text-muted)">N/A</span>');
      body += kv('Vulnerable Service', d.service ? `<span class="severity-badge critical">${esc(d.service)}</span>` : '<span style="color:var(--text-muted)">Unknown</span>');
      if (d.isDangling && d.matchesFingerprint) {
        body += kv('Status', '<span style="color:#ef4444;font-weight:700">VULNERABLE (Fingerprint Match)</span>');
      } else if (d.isDangling) {
        body += kv('Status', '<span style="color:#ef4444;font-weight:700">DANGLING (NXDOMAIN)</span>');
      } else if (d.matchesFingerprint) {
        body += kv('Status', '<span style="color:#f97316;font-weight:700">VULNERABLE (Fingerprint Match)</span>');
      } else {
        body += kv('Status', '<span style="color:#eab308;font-weight:600">Potential Risk</span>');
      }
      if (d.description) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);padding:8px;background:rgba(239,68,68,0.06);border-radius:6px;border-left:2px solid rgba(239,68,68,0.3)">${esc(d.description)}</div>`;
      if (d.remediation) body += `<div style="margin-top:6px;font-size:11px;color:var(--accent-primary);padding:6px 8px;background:rgba(99,102,241,0.06);border-radius:4px"><strong>Remediation:</strong> ${esc(d.remediation)}</div>`;
      const isVerified = d.isDangling && d.matchesFingerprint;
      const validationBadge = isVerified
        ? '<span style="margin-left:6px;font-size:10px;font-weight:600;padding:2px 8px;border-radius:10px;background:rgba(239,68,68,0.15);color:#ef4444;letter-spacing:.03em">VERIFIED</span>'
        : '<span style="margin-left:6px;font-size:10px;font-weight:600;padding:2px 8px;border-radius:10px;background:rgba(234,179,8,0.15);color:#eab308;letter-spacing:.03em">UNVERIFIED</span>';
      return `<div class="result-card" style="border-left:3px solid ${isVerified ? '#ef4444' : '#eab308'}">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">Takeover</span><span class="result-type" style="margin-left:8px">subdomain takeover</span><span class="severity-badge critical" style="margin-left:6px">CRITICAL</span>${validationBadge}</div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'subdomain_takeover_summary') {
      let body = kv('Subdomains Checked', String(d.totalChecked || 0));
      body += kv('Vulnerable', d.totalVulnerable > 0 ? `<span style="color:#ef4444;font-weight:700">${d.totalVulnerable} VULNERABLE</span>` : '<span style="color:#22c55e">None found</span>');
      return wrap(body);
    }

    if (r.type === 'shodancvedb_cve') {
      const sev = (d.severity || 'INFO').toLowerCase();
      const cvssColor = (d.cvss || 0) >= 9 ? '#ef4444' : (d.cvss || 0) >= 7 ? '#f97316' : (d.cvss || 0) >= 4 ? '#eab308' : '#64748b';
      let body = '';
      if (d.cveId) body += kv('CVE ID', `<a href="https://nvd.nist.gov/vuln/detail/${esc(d.cveId)}" target="_blank" rel="noopener" style="color:#818cf8;text-decoration:none;font-family:var(--font-mono)">${esc(d.cveId)}</a>`);
      if (d.cvss) body += kv('CVSS Score', `<span style="color:${cvssColor};font-weight:700;font-size:14px">${d.cvss}</span>`);
      if (d.product) body += kv('Affected Product', esc(d.product) + (d.version ? ` ${esc(d.version)}` : ''));
      if (d.kev) body += kv('CISA KEV', '<span class="severity-badge critical">ACTIVELY EXPLOITED</span>');
      if (d.epss) body += kv('EPSS Score', `${(d.epss * 100).toFixed(1)}% probability of exploitation`);
      if (d.summary) body += `<div style="margin-top:6px;font-size:12px;color:var(--text-secondary);line-height:1.6">${esc(d.summary.slice(0, 300))}</div>`;
      return `<div class="result-card" style="border-left:3px solid ${cvssColor}">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(99,102,241,0.12);color:#818cf8;border-color:rgba(99,102,241,0.3)">ShodanCVEDB</span><span class="result-type" style="margin-left:8px">vulnerability</span><span class="severity-badge ${sev}" style="margin-left:6px">${(d.severity||'INFO').toUpperCase()}</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'email_reputation') {
      const repColor = d.reputation === 'high' ? '#22c55e' : d.reputation === 'medium' ? '#eab308' : d.reputation === 'low' ? '#f97316' : '#64748b';
      let body = '';
      if (d.email) body += kv('Email', `<span style="font-family:var(--font-mono)">${esc(d.email)}</span>`);
      body += kv('Reputation', `<span style="color:${repColor};font-weight:700;text-transform:uppercase">${esc(d.reputation || 'none')}</span>`);
      if (d.suspicious) body += kv('Suspicious', '<span class="severity-badge high">YES — FLAGGED</span>');
      if (d.blacklisted) body += kv('Blacklisted', '<span class="severity-badge critical">YES</span>');
      if (d.credentialsLeaked) body += kv('Credentials Leaked', `<span style="color:#ef4444;font-weight:600">YES — ${d.breachCount || 0} breach(es)</span>`);
      if (d.credentialsLeakedRecent) body += kv('Recent Leak', '<span class="severity-badge high">RECENT EXPOSURE</span>');
      if (d.disposable) body += kv('Disposable Email', '<span style="color:#f97316;font-weight:600">YES</span>');
      if (d.spoofable) body += kv('Spoofable', '<span style="color:#f97316">YES — Domain can be spoofed</span>');
      if (d.dmarcEnforced !== undefined) body += kv('DMARC', d.dmarcEnforced ? '<span style="color:#22c55e">Enforced</span>' : '<span style="color:#f97316">Not enforced</span>');
      if (d.profiles?.length) body += kv('Known Profiles', d.profiles.map(p => `<span class="chip-tag">${esc(p)}</span>`).join(' '));
      if (d.summary) body += `<div style="margin-top:6px;font-size:11px;color:var(--text-muted);padding:4px 8px;background:rgba(255,255,255,0.03);border-radius:4px">${esc(d.summary)}</div>`;
      return `<div class="result-card" style="border-left:3px solid ${repColor}">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(99,102,241,0.12);color:#818cf8;border-color:rgba(99,102,241,0.3)">EmailRep</span><span class="result-type" style="margin-left:8px">email reputation</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'ransomware_victim') {
      let body = '';
      if (d.victim) body += kv('Victim', `<span style="font-weight:700;color:#ef4444">${esc(d.victim)}</span>`);
      if (d.group) body += kv('Ransomware Group', `<span class="severity-badge critical">${esc(d.group)}</span>`);
      if (d.date) body += kv('Date Listed', esc(d.date));
      if (d.sector) body += kv('Sector', esc(d.sector));
      if (d.country) body += kv('Country', esc(d.country));
      if (d.description) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);padding:8px;background:rgba(239,68,68,0.06);border-radius:6px">${esc(d.description)}</div>`;
      return `<div class="result-card" style="border-left:3px solid #ef4444">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">RansomLook</span><span class="result-type" style="margin-left:8px">ransomware victim</span><span class="severity-badge critical" style="margin-left:6px">CRITICAL</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'ransomware_post') {
      let body = '';
      if (d.victim) body += kv('Target', esc(d.victim));
      if (d.group) body += kv('Group', `<span class="severity-badge high">${esc(d.group)}</span>`);
      if (d.date) body += kv('Date', esc(d.date));
      return `<div class="result-card" style="border-left:3px solid #f97316">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(249,115,22,0.12);color:#fb923c;border-color:rgba(249,115,22,0.3)">RansomLook</span><span class="result-type" style="margin-left:8px">group post</span><span class="severity-badge high" style="margin-left:6px">HIGH</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'cloud_enum_summary') {
      let body = kv('Buckets Checked', String(d.totalChecked || 0));
      body += kv('Public Buckets', d.publicBuckets > 0 ? `<span style="color:#ef4444;font-weight:700">${d.publicBuckets} EXPOSED</span>` : '<span style="color:#22c55e">0</span>');
      body += kv('Private Buckets', String(d.privateBuckets || 0));
      if (d.providers?.length) body += kv('Providers', d.providers.map(p => `<span class="chip-tag">${esc(p)}</span>`).join(' '));
      return wrap(body);
    }

    if (r.source === 'SQLMap') {
      let body = '';
      if (d.title) body += `<div style="font-weight:600;font-size:14px;margin-bottom:10px;color:var(--text-primary)">${esc(d.title)}</div>`;
      if (d.severity) {
        const sevLower = d.severity.toLowerCase();
        body += `<div style="margin-bottom:10px"><span class="severity-badge ${sevLower}">${esc(d.severity)}</span></div>`;
      }
      if (d.parameter) body += kv('Vulnerable Parameter', `<span class="chip-tag" style="color:#ef4444;font-weight:700;font-family:var(--font-mono)">${esc(d.parameter)}</span>`);
      if (d.targetUrl) body += kv('Target URL', `<a href="${esc(d.targetUrl)}" target="_blank" rel="noopener" class="chip-link" style="font-family:var(--font-mono);font-size:12px">${esc(d.targetUrl.replace(/^https?:\/\//, '').substring(0, 80))}</a>`);
      if (d.dbType) body += kv('Database Type', `<span class="chip-tag">${esc(d.dbType)}</span>`);
      if (d.injectable !== undefined) body += kv('Injectable', d.injectable ? '<span class="severity-badge critical">YES - VULNERABLE</span>' : '<span class="chip-tag success-chip">No injection found</span>');
      if (d.injectableParams?.length) body += kv('Injectable Params', `<div class="chip-list">${d.injectableParams.map(p => `<span class="chip-tag" style="color:#ef4444;border-color:rgba(239,68,68,0.3);font-family:var(--font-mono)">${esc(p)}</span>`).join('')}</div>`);
      if (d.payloads?.length) {
        body += `<div style="margin-top:10px"><span class="field-label">Payloads Used</span></div>`;
        body += d.payloads.slice(0, 5).map(p => `<div style="background:rgba(239,68,68,0.06);border:1px solid rgba(239,68,68,0.15);border-radius:6px;padding:6px 10px;margin:4px 0;font-family:var(--font-mono);font-size:11px;word-break:break-all;color:var(--text-secondary)">${esc(typeof p === 'string' ? p : JSON.stringify(p))}</div>`).join('');
      }
      if (d.payloadCount !== undefined) body += kv('Payloads Tested', `<span class="chip-tag">${d.payloadCount}</span>`);
      if (d.formsTested !== undefined) body += kv('Forms Tested', `<span class="chip-tag">${d.formsTested}</span>`);
      if (d.scanDurationMs) body += kv('Scan Duration', `<span class="chip-tag">${(d.scanDurationMs / 1000).toFixed(1)}s</span>`);
      if (d.sqlmapVersion) body += kv('SQLMap Version', `<span class="chip-tag">${esc(d.sqlmapVersion)}</span>`);
      if (d.description) body += `<div style="margin-top:10px;font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(d.description)}</div>`;
      if (d.remediation) body += `<div style="margin-top:8px;font-size:12px;color:var(--accent-primary);font-style:italic;background:rgba(16,185,129,0.06);padding:8px 12px;border-radius:6px;border-left:3px solid var(--accent-primary)">${esc(d.remediation)}</div>`;
      return wrap(body);
    }

    if (r.type === 'ssl_certificate' || r.type === 'ssl_analysis') {
      const isExpired = d.isExpired || (d.validTo && new Date(d.validTo) < new Date());
      const daysLeft = d.daysUntilExpiry || (d.validTo ? Math.floor((new Date(d.validTo) - new Date()) / 86400000) : null);
      const gradeColor = d.grade === 'A' || d.grade === 'A+' ? '#22c55e' : d.grade === 'B' ? '#eab308' : d.grade === 'C' ? '#f97316' : d.grade ? '#ef4444' : '#64748b';
      let body = '';
      if (d.grade) body += kv('Grade', `<span style="font-size:18px;font-weight:800;color:${gradeColor}">${esc(d.grade)}</span>`);
      if (d.subject || d.commonName) body += kv('Subject', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.subject || d.commonName)}</span>`);
      if (d.issuer) body += kv('Issuer', esc(d.issuer));
      if (d.validFrom) body += kv('Valid From', esc(d.validFrom));
      if (d.validTo) body += kv('Valid To', `<span style="color:${isExpired ? '#ef4444' : 'var(--text-secondary)'};font-weight:${isExpired ? '700' : '400'}">${esc(d.validTo)}${isExpired ? ' (EXPIRED)' : ''}</span>`);
      if (daysLeft !== null) body += kv('Days Until Expiry', `<span style="color:${daysLeft < 30 ? '#ef4444' : daysLeft < 90 ? '#f97316' : '#22c55e'};font-weight:700">${daysLeft}</span>`);
      if (d.protocol || d.tlsVersion) body += kv('Protocol', `<span class="chip-tag">${esc(d.protocol || d.tlsVersion)}</span>`);
      if (d.keySize || d.keyLength) body += kv('Key Size', `<span class="chip-tag">${d.keySize || d.keyLength} bits</span>`);
      if (d.signatureAlgorithm) body += kv('Signature', esc(d.signatureAlgorithm));
      if (d.sans && d.sans.length) body += kv('SANs', `<div class="chip-list">${d.sans.slice(0, 10).map(s => `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(s)}</span>`).join('')}${d.sans.length > 10 ? `<span class="chip-tag" style="opacity:.5">+${d.sans.length - 10} more</span>` : ''}</div>`);
      if (d.weaknesses && d.weaknesses.length) body += kv('Weaknesses', `<div class="chip-list">${d.weaknesses.map(w => `<span class="chip-tag" style="color:#ef4444;border-color:rgba(239,68,68,0.3)">${esc(w)}</span>`).join('')}</div>`);
      if (d.selfSigned) body += kv('Self-Signed', '<span class="severity-badge high">YES</span>');
      return wrap(body);
    }

    if (r.type === 'technology_detected' || r.type === 'web_technology') {
      let body = '';
      if (d.name || d.technology) body += kv('Technology', `<span class="chip-tag" style="color:#fb923c;border-color:rgba(251,146,60,0.3)">${esc(d.name || d.technology)}</span>`);
      if (d.version) body += kv('Version', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.version)}</span>`);
      if (d.category) body += kv('Category', esc(d.category));
      if (d.confidence !== undefined) body += kv('Confidence', `${Math.round((typeof d.confidence === 'number' && d.confidence <= 1 ? d.confidence * 100 : d.confidence) || 0)}%`);
      if (d.website) body += kv('Website', `<a href="${esc(d.website)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px">${esc(d.website)}</a>`);
      if (d.cpe) body += kv('CPE', `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(d.cpe)}</span>`);
      if (d.detectedBy) body += kv('Detected By', esc(d.detectedBy));
      return wrap(body);
    }

    if (r.type === 'username_match' || r.type === 'social_profile') {
      let body = '';
      if (d.platform) body += kv('Platform', `<span class="chip-tag">${esc(d.platform)}</span>`);
      if (d.username) body += kv('Username', `<span class="chip-tag" style="font-family:var(--font-mono)">@${esc(d.username)}</span>`);
      if (d.category) body += kv('Category', esc(d.category));
      if (d.url) body += kv('Profile URL', `<a href="${esc(d.url)}" target="_blank" rel="noopener" class="breach-link" style="font-size:11px;word-break:break-all">${esc(d.url)}</a>`);
      if (d.displayName) body += kv('Display Name', esc(d.displayName));
      if (d.bio) body += kv('Bio', esc(String(d.bio).substring(0, 200)));
      if (d.followers !== undefined) body += kv('Followers', String(d.followers));
      return wrap(body);
    }

    if (r.type === 'dark_web_mention') {
      const sevColor = d.severity === 'CRITICAL' ? '#ef4444' : d.severity === 'HIGH' ? '#f97316' : d.severity === 'MEDIUM' ? '#eab308' : '#64748b';
      let body = '';
      if (d.title) body += `<div style="font-size:13px;font-weight:600;color:${sevColor};margin-bottom:8px">${esc(d.title)}</div>`;
      if (d.source) body += kv('Source', `<span class="chip-tag">${esc(d.source)}</span>`);
      if (d.date || d.dateFound) body += kv('Date', esc(d.date || d.dateFound));
      if (d.description || d.snippet) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);line-height:1.6;padding:8px;background:rgba(239,68,68,0.04);border-radius:6px;border-left:2px solid rgba(239,68,68,0.3)">${esc(String(d.description || d.snippet).substring(0, 400))}</div>`;
      if (d.tags && d.tags.length) body += kv('Tags', `<div class="chip-list">${(Array.isArray(d.tags) ? d.tags : [d.tags]).map(t => `<span class="chip-tag">${esc(t)}</span>`).join('')}</div>`);
      return `<div class="result-card" style="border-left:3px solid ${sevColor}">
        <div class="result-card-header">
          <div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">${esc(r.source || 'DarkWeb')}</span><span class="result-type" style="margin-left:8px">dark web mention</span>${d.severity ? `<span class="severity-badge ${(d.severity || '').toLowerCase()}" style="margin-left:6px">${d.severity}</span>` : ''}</div>
        </div>
        <div class="result-body">${body}</div>
      </div>`;
    }

    if (r.type === 'certificate' || r.type === 'cert_domain') {
      let body = '';
      if (d.domain || d.commonName) body += kv('Domain', `<span class="chip-tag" style="font-family:var(--font-mono)">${esc(d.domain || d.commonName)}</span>`);
      if (d.issuer) body += kv('Issuer', esc(d.issuer));
      if (d.validFrom || d.notBefore) body += kv('Valid From', esc(d.validFrom || d.notBefore));
      if (d.validTo || d.notAfter) body += kv('Valid To', esc(d.validTo || d.notAfter));
      if (d.sans && d.sans.length) body += kv('SANs', `<div class="chip-list">${d.sans.slice(0, 8).map(s => `<span class="chip-tag" style="font-family:var(--font-mono);font-size:11px">${esc(s)}</span>`).join('')}${d.sans.length > 8 ? `<span class="chip-tag" style="opacity:.5">+${d.sans.length - 8} more</span>` : ''}</div>`);
      if (d.source) body += kv('Source', esc(d.source));
      return wrap(body);
    }

    if (r.type === 'infostealer_log') {
      const hasMachineDetail = d.computer_name && d.computer_name !== 'N/A';
      const hasSummaryData = d.employees_compromised || d.users_compromised || d.total_records;
      const sevLbl = (d.severity || 'CRITICAL').toUpperCase();
      const sevClass = sevLbl === 'CRITICAL' ? 'critical' : sevLbl === 'HIGH' ? 'high' : 'medium';
      const link = d.hudsonRockUrl || d.link || '';

      let body = '';
      if (hasMachineDetail) {
        body += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><span style="font-size:15px;font-weight:700;color:#f87171">🦠 Infostealer — Compromised Machine</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div>`;
        body += kv('Computer', `<span style="font-family:var(--font-mono)">${esc(d.computer_name)}</span>`);
        if (d.operating_system && d.operating_system !== 'N/A') body += kv('OS', esc(d.operating_system));
        if (d.stealer_family && d.stealer_family !== 'Unknown') body += kv('Malware Family', `<span style="color:#f87171;font-weight:600">${esc(d.stealer_family)}</span>`);
        if (d.date_compromised && d.date_compromised !== 'N/A') body += kv('Date Compromised', esc(d.date_compromised));
        if (d.date_uploaded && d.date_uploaded !== 'N/A') body += kv('Date Uploaded', esc(d.date_uploaded));
        if (d.ip && d.ip !== 'N/A') body += kv('Victim IP', `<span style="font-family:var(--font-mono)">${esc(d.ip)}</span>`);
        if (d.malware_path && d.malware_path !== 'N/A') body += kv('Malware Path', `<span style="color:#f87171;font-family:var(--font-mono);font-size:11px;word-break:break-all">${esc(d.malware_path)}</span>`);
        if (d.employee_at && d.employee_at !== 'N/A') body += kv('Employee At', esc(d.employee_at));
        if (d.client_at && d.client_at !== 'N/A') body += kv('Client Services', `<span style="font-size:11px">${esc(d.client_at)}</span>`);
        if (d.credentials_count > 0) body += kv('Credentials Stolen', `<span style="color:#f87171;font-weight:600">🔑 ${d.credentials_count} credential(s)</span>`);
        if (d.credentials_summary && d.credentials_summary !== 'N/A') body += kv('Affected Services', `<span style="font-size:11px">${esc(d.credentials_summary)}</span>`);
        if (d.top_logins) body += kv('Stolen Logins', esc(d.top_logins));
        if (d.passwords_count > 0) body += kv('Passwords Stolen', `<span style="color:#f87171">🔑 ${d.passwords_count} passwords</span>`);
        if (d.antiviruses && d.antiviruses !== 'N/A') body += kv('Antivirus', esc(d.antiviruses));
      } else if (hasSummaryData) {
        body += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><span style="font-size:15px;font-weight:700;color:#f87171">🦠 Infostealer Intelligence</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div>`;
        // Stats row
        body += `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px;margin-bottom:12px">`;
        if (d.total_records) body += `<div style="text-align:center;padding:10px;background:rgba(239,68,68,0.08);border-radius:8px;border:1px solid rgba(239,68,68,0.2)"><div style="font-size:22px;font-weight:800;color:#ef4444">${d.total_records.toLocaleString()}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Total Records</div></div>`;
        if (d.employees_compromised > 0) body += `<div style="text-align:center;padding:10px;background:rgba(248,113,113,0.08);border-radius:8px;border:1px solid rgba(248,113,113,0.2)"><div style="font-size:22px;font-weight:800;color:#f87171">${d.employees_compromised.toLocaleString()}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Employees</div></div>`;
        if (d.users_compromised > 0) body += `<div style="text-align:center;padding:10px;background:rgba(249,115,22,0.08);border-radius:8px;border:1px solid rgba(249,115,22,0.2)"><div style="font-size:22px;font-weight:800;color:#f97316">${d.users_compromised.toLocaleString()}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Users</div></div>`;
        if (d.third_parties_compromised > 0) body += `<div style="text-align:center;padding:10px;background:rgba(234,179,8,0.08);border-radius:8px;border:1px solid rgba(234,179,8,0.2)"><div style="font-size:22px;font-weight:800;color:#eab308">${d.third_parties_compromised}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Third Parties</div></div>`;
        body += `</div>`;
        if (d.total_corporate_services > 0) body += kv('Corporate Services', `${d.total_corporate_services} service(s) affected`);
        if (d.last_employee_compromised && d.last_employee_compromised !== 'N/A') body += kv('Last Employee Breach', `<span style="color:#f87171">${esc(d.last_employee_compromised)}</span>`);
        if (d.last_user_compromised && d.last_user_compromised !== 'N/A') body += kv('Last User Breach', `<span style="color:#f97316">${esc(d.last_user_compromised)}</span>`);
        if (d.compromised_urls && d.compromised_urls !== 'N/A') {
          const urls = String(d.compromised_urls).split('\n').filter(Boolean);
          if (urls.length) {
            body += `<div style="margin-top:10px"><div style="font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">Compromised URLs (${d.compromised_urls_count || urls.length})</div>`;
            body += `<div style="display:flex;flex-direction:column;gap:3px">`;
            urls.forEach(u => {
              body += `<div style="font-size:11px;font-family:var(--font-mono);color:#f87171;padding:4px 8px;background:rgba(239,68,68,0.06);border-radius:4px;word-break:break-all">${esc(u)}</div>`;
            });
            body += `</div></div>`;
          }
        }
        if (d.recency_info) body += `<div style="margin-top:8px;padding:8px 12px;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.2);border-radius:6px;font-size:11px;color:#f87171;line-height:1.5">${esc(d.recency_info)}</div>`;
        if (d.note) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(d.note)}</div>`;
      } else {
        body += `<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><span style="font-size:15px;font-weight:700;color:#f87171">🦠 Infostealer Detection</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div>`;
        if (d.note) body += `<div style="font-size:13px;color:var(--text-secondary);padding:8px 0">${esc(d.note)}</div>`;
      }
      // Source & link footer
      body += `<div style="margin-top:8px;display:flex;gap:8px;align-items:center">`;
      if (d.checkedVia) body += `<span style="font-size:10px;color:var(--text-muted);background:rgba(255,255,255,0.05);padding:2px 8px;border-radius:4px">${esc(d.checkedVia)}</span>`;
      if (link) body += `<a href="${link}" target="_blank" style="font-size:11px;color:#818cf8;text-decoration:none">🔗 View on HudsonRock</a>`;
      body += `</div>`;

      return `<div class="result-card" style="border-left:3px solid #ef4444">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">${esc(r.source || 'BreachDetector')}</span><span class="result-type" style="margin-left:8px">infostealer log</span><span class="severity-badge ${sevClass}" style="margin-left:6px">${sevLbl}</span></div>
          <div class="confidence-bar"><div class="confidence-track"><div class="confidence-fill ${sevClass}" style="width:${r.confidence || 88}%"></div></div><span class="confidence-label">${r.confidence || 88}%</span></div>
        </div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'comb_summary') {
      let body = `<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><span style="font-size:15px;font-weight:700;color:#ef4444">🔓 COMB Credential Exposure</span><span class="severity-badge ${sev}">${(d.severity || 'HIGH').toUpperCase()}</span></div>`;
      // Stats grid
      body += `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin-bottom:12px">`;
      body += `<div style="text-align:center;padding:10px;background:rgba(239,68,68,0.08);border-radius:8px;border:1px solid rgba(239,68,68,0.2)"><div style="font-size:22px;font-weight:800;color:#ef4444">${(d.totalRecords || 0).toLocaleString()}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px">Total Records</div></div>`;
      if (d.uniqueCredentials > 0) body += `<div style="text-align:center;padding:10px;background:rgba(248,113,113,0.08);border-radius:8px;border:1px solid rgba(248,113,113,0.2)"><div style="font-size:22px;font-weight:800;color:#f87171">${d.uniqueCredentials}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px">Unique Creds</div></div>`;
      if (d.plaintextPasswords > 0) body += `<div style="text-align:center;padding:10px;background:rgba(239,68,68,0.12);border-radius:8px;border:1px solid rgba(239,68,68,0.3)"><div style="font-size:22px;font-weight:800;color:#ef4444">${d.plaintextPasswords}</div><div style="font-size:10px;color:#ef4444;text-transform:uppercase;letter-spacing:.5px;font-weight:700">PLAINTEXT!</div></div>`;
      if (d.hashedPasswords > 0) body += `<div style="text-align:center;padding:10px;background:rgba(249,115,22,0.08);border-radius:8px;border:1px solid rgba(249,115,22,0.2)"><div style="font-size:22px;font-weight:800;color:#f97316">${d.hashedPasswords}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px">Hashed</div></div>`;
      if (d.emailsExposed > 0) body += `<div style="text-align:center;padding:10px;background:rgba(167,139,250,0.08);border-radius:8px;border:1px solid rgba(167,139,250,0.2)"><div style="font-size:22px;font-weight:800;color:#a78bfa">${d.emailsExposed}</div><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px">Emails</div></div>`;
      body += `</div>`;
      // Sample credentials
      if (d.sampleCredentials && d.sampleCredentials.length > 0) {
        body += `<div style="font-weight:600;font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Exposed Credentials (${d.uniqueCredentials} unique)</div>`;
        body += `<div style="display:flex;flex-direction:column;gap:3px;max-height:200px;overflow-y:auto">`;
        d.sampleCredentials.forEach(c => {
          const typeTag = c.is_hash ? `<span style="font-size:9px;background:rgba(249,115,22,0.15);color:#fb923c;padding:1px 5px;border-radius:3px">${esc(c.hash_type || 'HASH')}</span>` : `<span style="font-size:9px;background:rgba(239,68,68,0.15);color:#f87171;padding:1px 5px;border-radius:3px;font-weight:700">PLAINTEXT</span>`;
          body += `<div style="display:flex;align-items:center;gap:8px;padding:4px 8px;background:rgba(239,68,68,0.04);border-radius:4px;font-size:11px;font-family:var(--font-mono)">
            <span style="color:#a78bfa;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.email)}</span>
            <span style="color:#f87171">${esc(c.password_masked)}</span>
            <span style="color:var(--text-muted)">(${c.password_length} chars)</span>
            ${typeTag}
          </div>`;
        });
        body += `</div>`;
      }
      // Top exposed emails
      if (d.topEmails && d.topEmails.length > 0) {
        body += `<div style="margin-top:8px"><span class="field-label" style="display:block;margin-bottom:4px">Exposed Emails (${d.emailsExposed})</span><div class="chip-list">${d.topEmails.map(e => `<span class="chip-tag" style="font-family:var(--font-mono);font-size:10px;color:#a78bfa">${esc(e)}</span>`).join('')}</div></div>`;
      }
      if (d.note) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(d.note)}</div>`;
      body += `<div style="margin-top:8px;display:flex;gap:8px;align-items:center"><span style="font-size:10px;color:var(--text-muted);background:rgba(255,255,255,0.05);padding:2px 8px;border-radius:4px">${esc(d.checkedVia || 'ProxyNova COMB')}</span>${d.link ? `<a href="${d.link}" target="_blank" style="font-size:11px;color:#818cf8;text-decoration:none">🔗 Search on ProxyNova</a>` : ''}</div>`;
      return `<div class="result-card" style="border-left:3px solid #ef4444">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">ProxyNovaCOMB</span><span class="result-type" style="margin-left:8px">COMB exposure</span><span class="severity-badge ${sev}" style="margin-left:6px">${(d.severity || 'HIGH').toUpperCase()}</span></div>
          <div class="confidence-bar"><div class="confidence-track"><div class="confidence-fill ${sev}" style="width:${r.confidence * 100 || 95}%"></div></div><span class="confidence-label">${Math.round(r.confidence * 100 || 95)}%</span></div>
        </div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'comb_credential') {
      const typeTag = d.is_hash ? `<span style="font-size:9px;background:rgba(249,115,22,0.15);color:#fb923c;padding:2px 6px;border-radius:3px">${esc(d.hash_type || 'HASH')}</span>` : `<span style="font-size:9px;background:rgba(239,68,68,0.15);color:#f87171;padding:2px 6px;border-radius:3px;font-weight:700">PLAINTEXT</span>`;
      let body = `<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
        <span style="font-family:var(--font-mono);font-size:12px;color:#a78bfa">${esc(d.email)}</span>
        <span style="font-family:var(--font-mono);font-size:12px;color:#f87171">${esc(d.password_masked)}</span>
        <span style="font-size:11px;color:var(--text-muted)">(${d.password_length} chars)</span>
        ${typeTag}
      </div>`;
      if (d.note) body += `<div style="margin-top:6px;font-size:11px;color:var(--text-secondary)">${esc(d.note)}</div>`;
      return `<div class="result-card" style="border-left:3px solid ${d.is_hash ? '#f97316' : '#ef4444'}">
        <div class="result-card-header"><div class="result-source"><span class="source-badge" style="background:rgba(239,68,68,0.12);color:#f87171;border-color:rgba(239,68,68,0.3)">ProxyNovaCOMB</span><span class="result-type" style="margin-left:8px">leaked credential</span><span class="severity-badge ${d.is_hash ? 'high' : 'critical'}" style="margin-left:6px">${d.is_hash ? 'HIGH' : 'CRITICAL'}</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    if (r.type === 'comb_exposure') {
      let body = `<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><span style="font-size:15px;font-weight:700;color:#ef4444">🔓 COMB Credential Leak</span><span class="severity-badge ${sev}">${(d.severity || 'HIGH').toUpperCase()}</span></div>`;
      body += kv('Records Found', `<span style="color:#ef4444;font-weight:700;font-size:16px">${(d.recordCount || 0).toLocaleString()}</span>`);
      if (d.uniquePasswords > 0) body += kv('Unique Passwords', `${d.uniquePasswords} — ${d.hasPlaintextPasswords ? '<span style="color:#ef4444;font-weight:700">PLAINTEXT DETECTED</span>' : '<span style="color:#f97316">Hashed only</span>'}`);
      if (d.credentials && d.credentials.length > 0) {
        body += `<div style="margin-top:8px;font-weight:600;font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:4px">Exposed Credentials</div>`;
        body += `<div style="display:flex;flex-direction:column;gap:2px;max-height:180px;overflow-y:auto">`;
        d.credentials.slice(0, 15).forEach(c => {
          body += `<div style="display:flex;gap:8px;padding:3px 8px;background:rgba(239,68,68,0.04);border-radius:4px;font-size:11px;font-family:var(--font-mono)"><span style="color:#a78bfa">${esc(c.username)}</span><span style="color:#f87171">${esc(c.password_masked)}</span><span style="color:var(--text-muted)">(${c.password_length}ch${c.is_hash ? ', hash' : ''})</span></div>`;
        });
        body += `</div>`;
      }
      if (d.note) body += `<div style="margin-top:6px;font-size:11px;color:var(--text-secondary)">${esc(d.note)}</div>`;
      body += `<div style="margin-top:6px;font-size:10px;color:var(--text-muted)">${esc(d.checkedVia || 'ProxyNova COMB')}</div>`;
      return `<div class="result-card" style="border-left:3px solid #ef4444">
        <div class="result-card-header"><div class="result-source"><span class="source-badge breachdetector">BreachDetector</span><span class="result-type" style="margin-left:8px">COMB exposure</span><span class="severity-badge ${sev}" style="margin-left:6px">${(d.severity || 'HIGH').toUpperCase()}</span></div></div>
        <div class="result-body">${body}</div></div>`;
    }

    return wrap(renderFields(d));
  }

  function kv(label, valHtml) {
    return `<div class="result-field"><span class="field-label">${esc(label)}</span><div class="field-value">${valHtml}</div></div>`;
  }

  function renderBreachesTab(session) {
    const pane = document.getElementById('pane-breaches');
    const breaches = session.results.filter(r =>
      r.source === 'BreachDetector' || r.source === 'ClaudeLeakSearch' || r.source === 'DuckDuckGo' || r.source === 'Telegram' || r.source === 'DarkWeb' ||
      r.type.includes('breach') || r.type.includes('paste') || r.type.includes('github_exposure') ||
      r.type.includes('wayback') || r.type.includes('dehashed') || r.type.includes('dark') ||
      r.type.includes('ransomware') || r.type.includes('stealer') || r.type.includes('telegram') ||
      r.type.includes('leak') || r.type.includes('infostealer') || r.type.includes('email_reputation') ||
      r.type.includes('xposed') || r.type.includes('leakcheck') || r.type.includes('leakpeek') ||
      r.type.includes('intelx') || r.type.includes('data_broker')
    ).filter(r => r.confidence > 0);
    if (!breaches.length) { pane.innerHTML = emptyState('No breaches or leaks detected'); return; }

    // Sort: confirmed breaches first, then leak details, then everything else
    const order = ['confirmed_breach', 'infostealer_log', 'comb_exposure', 'databreach_found', 'leak_download_found', 'claude_download_intel', 'claude_breach_intel', 'claude_related_leak', 'claude_leak_risk', 'credential_leak', 'leak_detail', 'email_reputation', 'xposed_check', 'leakcheck_found', 'leakpeek_found', 'intelx_exposure', 'data_broker_sold', 'claude_leak_intel', 'hibp_check'];
    breaches.sort((a, b) => {
      const ai = order.indexOf(a.type); const bi = order.indexOf(b.type);
      return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
    });

    let html = `<div class="section-intro"><strong>${breaches.length}</strong> breach-related finding(s) from <strong>${new Set(breaches.map(b => b.data.checkedVia || b.source)).size}</strong> sources</div>`;
    breaches.forEach(r => { html += renderBreachCard(r); });
    pane.innerHTML = html;
  }

  function renderBreachCard(r) {
    const sev = (r.data.severity || 'INFO').toLowerCase();
    const link = r.data.link || r.data.url || '';
    const via = r.data.checkedVia ? `<div class="breach-via">via ${esc(r.data.checkedVia)}</div>` : '';

    if (r.type === 'confirmed_breach') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🔓 ${esc(r.data.breachTitle || r.data.breachName)}</span><span class="severity-badge ${sev}">${r.data.severity}</span></div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Domain</span><span class="field-value">${esc(r.data.breachDomain || 'N/A')}</span></div>
          <div class="result-field"><span class="field-label">Date</span><span class="field-value">${esc(r.data.breachDate || 'N/A')}</span></div>
          <div class="result-field"><span class="field-label">Records</span><span class="field-value">${r.data.pwnCount ? r.data.pwnCount.toLocaleString() : r.data.recordsFound || 'N/A'}</span></div>
          <div class="result-field"><span class="field-label">Verified</span><span class="field-value">${r.data.isVerified ? '✅ Yes' : '❌ No'}</span></div>
          ${r.data.leakedFields ? `<div class="result-field"><span class="field-label">Leaked Fields</span><span class="field-value">${(Array.isArray(r.data.leakedFields) ? r.data.leakedFields : []).join(', ')}</span></div>` : ''}
          ${r.data.sampleFields ? `<div class="result-field"><span class="field-label">Data Types</span><span class="field-value">${esc(r.data.sampleFields)}</span></div>` : ''}
        </div>
        ${r.data.dataClasses ? `<div class="data-classes">${r.data.dataClasses.map(c => `<span class="data-class-tag">${esc(c)}</span>`).join('')}</div>` : ''}
        ${r.data.description ? `<div class="breach-description">${esc(r.data.description).substring(0, 500)}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View Breach Details</a>` : ''}
      </div>`;
    }

    if (r.type === 'leak_detail') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🔍 Leak Analysis: ${esc(r.data.breachName)}</span><span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span></div>
        <div class="breach-details">
          ${r.data.estimatedRecords ? `<div class="result-field"><span class="field-label">Records Compromised</span><span class="field-value">${esc(r.data.estimatedRecords)}</span></div>` : ''}
          ${r.data.breachDate ? `<div class="result-field"><span class="field-label">Breach Date</span><span class="field-value">${esc(r.data.breachDate)}</span></div>` : ''}
        </div>
        ${r.data.leakedDataTypes && r.data.leakedDataTypes.length ? `<div class="leak-data-types"><strong style="font-size:12px;color:var(--text-secondary)">Leaked Data Types:</strong><div class="data-classes" style="margin-top:6px">${r.data.leakedDataTypes.map(t => `<span class="data-class-tag severity-tag">${esc(t)}</span>`).join('')}</div></div>` : ''}
        ${r.data.damageAssessment ? `<div class="breach-description" style="font-weight:600;margin-top:10px">${esc(r.data.damageAssessment)}</div>` : ''}
        ${r.data.leakSummary ? `<div class="breach-description">${esc(r.data.leakSummary)}</div>` : ''}
        ${r.data.sourceArticles ? r.data.sourceArticles.map(a => `<a href="${a.url}" target="_blank" class="breach-link" style="display:block;margin-top:4px">📰 ${esc(a.title)}</a>`).join('') : ''}
        ${via}
      </div>`;
    }

    if (r.type === 'infostealer_log') {
      const dd = r.data;
      const hasMachineDetail = dd.computer_name && dd.computer_name !== 'N/A';
      const hasSummaryData = dd.employees_compromised || dd.users_compromised || dd.total_records;
      const sevLbl = (dd.severity || 'CRITICAL').toUpperCase();
      const sevClass = sevLbl === 'CRITICAL' ? 'critical' : sevLbl === 'HIGH' ? 'high' : 'medium';

      let body = '';
      if (hasMachineDetail) {
        body += `<div class="breach-card-header"><span class="breach-name">🦠 Infostealer — Compromised Machine</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div><div class="breach-details">`;
        body += `<div class="result-field"><span class="field-label">Computer</span><span class="field-value" style="font-family:var(--font-mono)">${esc(dd.computer_name)}</span></div>`;
        if (dd.operating_system && dd.operating_system !== 'N/A') body += `<div class="result-field"><span class="field-label">OS</span><span class="field-value">${esc(dd.operating_system)}</span></div>`;
        if (dd.stealer_family && dd.stealer_family !== 'Unknown') body += `<div class="result-field"><span class="field-label">Malware Family</span><span class="field-value" style="color:#f87171;font-weight:600">${esc(dd.stealer_family)}</span></div>`;
        if (dd.date_compromised && dd.date_compromised !== 'N/A') body += `<div class="result-field"><span class="field-label">Date Compromised</span><span class="field-value">${esc(dd.date_compromised)}</span></div>`;
        if (dd.date_uploaded && dd.date_uploaded !== 'N/A') body += `<div class="result-field"><span class="field-label">Date Uploaded</span><span class="field-value">${esc(dd.date_uploaded)}</span></div>`;
        if (dd.ip && dd.ip !== 'N/A') body += `<div class="result-field"><span class="field-label">Victim IP</span><span class="field-value" style="font-family:var(--font-mono)">${esc(dd.ip)}</span></div>`;
        if (dd.malware_path && dd.malware_path !== 'N/A') body += `<div class="result-field"><span class="field-label">Malware Path</span><span class="field-value" style="color:#f87171;font-family:var(--font-mono);font-size:11px;word-break:break-all">${esc(dd.malware_path)}</span></div>`;
        if (dd.employee_at && dd.employee_at !== 'N/A') body += `<div class="result-field"><span class="field-label">Employee At</span><span class="field-value">${esc(dd.employee_at)}</span></div>`;
        if (dd.client_at && dd.client_at !== 'N/A') body += `<div class="result-field"><span class="field-label">Client Services</span><span class="field-value" style="font-size:11px">${esc(dd.client_at)}</span></div>`;
        if (dd.credentials_count > 0) body += `<div class="result-field"><span class="field-label">Credentials Stolen</span><span class="field-value" style="color:#f87171;font-weight:600">🔑 ${dd.credentials_count} credential(s)</span></div>`;
        if (dd.credentials_summary && dd.credentials_summary !== 'N/A') body += `<div class="result-field"><span class="field-label">Affected Services</span><span class="field-value" style="font-size:11px">${esc(dd.credentials_summary)}</span></div>`;
        if (dd.top_logins) body += `<div class="result-field"><span class="field-label">Stolen Logins</span><span class="field-value">${esc(dd.top_logins)}</span></div>`;
        if (dd.passwords_count > 0) body += `<div class="result-field"><span class="field-label">Passwords Stolen</span><span class="field-value" style="color:#f87171">🔑 ${dd.passwords_count} passwords</span></div>`;
        if (dd.antiviruses && dd.antiviruses !== 'N/A') body += `<div class="result-field"><span class="field-label">Antivirus</span><span class="field-value">${esc(dd.antiviruses)}</span></div>`;
        body += `</div>`;
      } else if (hasSummaryData) {
        body += `<div class="breach-card-header"><span class="breach-name">🦠 Infostealer Intelligence — ${esc(dd.query || '')}</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div><div class="breach-details">`;
        if (dd.total_records) body += `<div class="result-field"><span class="field-label">Total Compromised Records</span><span class="field-value" style="color:#ef4444;font-weight:700;font-size:16px">${dd.total_records.toLocaleString()}</span></div>`;
        if (dd.employees_compromised > 0) body += `<div class="result-field"><span class="field-label">Employees Compromised</span><span class="field-value" style="color:#f87171;font-weight:600">${dd.employees_compromised.toLocaleString()} employee credential(s)</span></div>`;
        if (dd.users_compromised > 0) body += `<div class="result-field"><span class="field-label">Users Compromised</span><span class="field-value" style="color:#f97316;font-weight:600">${dd.users_compromised.toLocaleString()} user credential(s)</span></div>`;
        if (dd.third_parties_compromised > 0) body += `<div class="result-field"><span class="field-label">Third-Party Exposure</span><span class="field-value" style="color:#eab308;font-weight:600">${dd.third_parties_compromised} third-party service(s)</span></div>`;
        if (dd.total_corporate_services > 0) body += `<div class="result-field"><span class="field-label">Corporate Services</span><span class="field-value">${dd.total_corporate_services} service(s) affected</span></div>`;
        if (dd.last_employee_compromised && dd.last_employee_compromised !== 'N/A') body += `<div class="result-field"><span class="field-label">Last Employee Breach</span><span class="field-value">${esc(dd.last_employee_compromised)}</span></div>`;
        if (dd.last_user_compromised && dd.last_user_compromised !== 'N/A') body += `<div class="result-field"><span class="field-label">Last User Breach</span><span class="field-value">${esc(dd.last_user_compromised)}</span></div>`;
        if (dd.compromised_urls && dd.compromised_urls !== 'N/A') {
          const urls = dd.compromised_urls.split('\n').filter(Boolean);
          if (urls.length) {
            body += `<div style="margin-top:10px"><span class="field-label" style="display:block;margin-bottom:6px">Compromised URLs (${dd.compromised_urls_count || urls.length})</span>`;
            body += `<div style="display:flex;flex-direction:column;gap:3px">`;
            urls.forEach(u => {
              body += `<div style="font-size:11px;font-family:var(--font-mono);color:#f87171;padding:4px 8px;background:rgba(239,68,68,0.06);border-radius:4px;word-break:break-all">${esc(u)}</div>`;
            });
            body += `</div></div>`;
          }
        }
        if (dd.recency_info) body += `<div style="margin-top:8px;padding:8px 12px;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.2);border-radius:6px;font-size:11px;color:#f87171;line-height:1.5">${esc(dd.recency_info)}</div>`;
        if (dd.note) body += `<div style="margin-top:8px;font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(dd.note)}</div>`;
        body += `</div>`;
      } else {
        body += `<div class="breach-card-header"><span class="breach-name">🦠 Infostealer Detection</span><span class="severity-badge ${sevClass}">${sevLbl}</span></div>`;
        body += `<div class="breach-details">`;
        if (dd.note) body += `<div style="font-size:13px;color:var(--text-secondary);padding:8px 0">${esc(dd.note)}</div>`;
        body += `</div>`;
      }

      return `<div class="breach-card severity-${sevClass}">
        ${body}
        <div style="margin-top:8px;display:flex;gap:8px;align-items:center">
          ${dd.checkedVia ? `<span style="font-size:10px;color:var(--text-muted);background:rgba(255,255,255,0.05);padding:2px 8px;border-radius:4px">${esc(dd.checkedVia)}</span>` : ''}
          ${link ? `<a href="${link}" target="_blank" class="breach-link" style="font-size:11px">🔗 View on HudsonRock</a>` : ''}
        </div>
      </div>`;
    }

    if (r.type === 'website_analysis') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">📸 URLScan.io Snapshot</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div style="display:flex;gap:12px;margin:12px 0;align-items:flex-start">
          <img src="${r.data.screenshot}" style="max-width:200px;border-radius:4px;border:1px solid var(--border-color);box-shadow:0 2px 4px rgba(0,0,0,0.1)" />
          <div class="breach-details" style="flex:1">
            <div class="result-field"><span class="field-label">Scanned URL</span><span class="field-value"><a href="${r.data.scannedUrl}" target="_blank" class="breach-link">${esc(r.data.scannedUrl)}</a></span></div>
            <div class="result-field"><span class="field-label">Server IP</span><span class="field-value" style="font-family:monospace">${esc(r.data.serverIP)}</span></div>
            <div class="result-field"><span class="field-label">Location</span><span class="field-value">${esc(r.data.country || 'Unknown')}</span></div>
            <div class="result-field"><span class="field-label">ASN</span><span class="field-value">${esc(r.data.serverAsn || 'Unknown')}</span></div>
            <div class="result-field"><span class="field-label">Date</span><span class="field-value">${esc(r.data.scanDate?.substring(0, 10) || 'Unknown')}</span></div>
          </div>
        </div>
        ${via}${r.data.reportLink ? `<a href="${r.data.reportLink}" target="_blank" class="breach-link">🔗 View Full URLScan Report</a>` : ''}
      </div>`;
    }

    if (r.type === 'bgp_asn_details') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🌐 BGPView: ${esc(r.data.asn)} Profile</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div class="breach-description">${esc(r.data.description || r.data.name || '')}</div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Country</span><span class="field-value">${esc(r.data.country || 'Unknown')}</span></div>
          <div class="result-field"><span class="field-label">IPv4 Prefixes</span><span class="field-value">${r.data.totalIpv4Prefixes || 0}</span></div>
          <div class="result-field"><span class="field-label">IPv6 Prefixes</span><span class="field-value">${r.data.totalIpv6Prefixes || 0}</span></div>
        </div>
        ${r.data.email ? `<div class="result-field"><span class="field-label">Contacts</span><span class="field-value">${esc(r.data.email)}</span></div>` : ''}
        ${via}${r.data.website ? `<a href="${r.data.website}" target="_blank" class="breach-link">🔗 ASN Website</a>` : ''}
      </div>`;
    }

    if (r.type === 'analysis_summary') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🛡️ VirusTotal Deep Scan</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Malicious</span><span class="field-value" style="color:#ef4444">${r.data.malicious}</span></div>
          <div class="result-field"><span class="field-label">Suspicious</span><span class="field-value" style="color:#f97316">${r.data.suspicious}</span></div>
          <div class="result-field"><span class="field-label">Undetected</span><span class="field-value">${r.data.undetected}</span></div>
          <div class="result-field"><span class="field-label">Harmless</span><span class="field-value" style="color:#22c55e">${r.data.harmless}</span></div>
        </div>
      </div>`;
    }

    if (r.type === 'domain_infrastructure' || r.type === 'ip_infrastructure') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🕸️ Spyse Asset Profile</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        ${r.data.technologies && r.data.technologies.length ? `<div class="data-classes" style="margin:10px 0">${r.data.technologies.map(t => `<span class="data-class-tag">${esc(t.name)}</span>`).join('')}</div>` : ''}
        ${r.data.vulnerabilities && r.data.vulnerabilities.length ? `<div class="breach-description" style="color:#ef4444"><strong>Vulnerabilities:</strong> ${r.data.vulnerabilities.join(', ')}</div>` : ''}
      </div>`;
    }

    if (r.type === 'credential_leak') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🔓 Credential Leak (${r.source})</span><span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span></div>
        <div class="breach-description">Found <strong>${r.data.totalFound}</strong> exposed records.</div>
        ${r.data.accounts && r.data.accounts.length ? r.data.accounts.map(a => `<div class="result-field"><span class="field-label">${esc(a.email)}</span><span class="field-value">Passwords: ${a.passwordsFound} | Hashes: ${a.hashesFound}</span></div>`).join('') : ''}
        ${r.data.sources && r.data.sources.length ? `<div class="data-classes" style="margin:10px 0">${r.data.sources.map(s => `<span class="data-class-tag">${esc(s)}</span>`).join('')}</div>` : ''}
      </div>`;
    }

    if (r.type === 'attack_surface_profile' || r.type === 'attack_surface_recon') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">📡 Attack Surface Map (${r.source})</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div class="breach-details">
          ${r.data.hostnames ? `<div class="result-field"><span class="field-label">Exposed Hosts</span><span class="field-value">${r.data.hostnames.length}</span></div>` : ''}
          ${r.data.totalResponses ? `<div class="result-field"><span class="field-label">Network Hits</span><span class="field-value">${r.data.totalResponses}</span></div>` : ''}
          ${r.data.isCloud ? `<div class="result-field"><span class="field-label">Cloud</span><span class="field-value">${esc(r.data.cloudProvider || 'Yes')}</span></div>` : ''}
        </div>
      </div>`;
    }

    if (r.type === 'domain_emails') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🎯 Hunter.io Exposed Emails</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div class="breach-description">Total Emails Discovered: <strong>${r.data.totalFound}</strong></div>
        ${r.data.pattern ? `<div class="result-field"><span class="field-label">Domain Pattern</span><span class="field-value">${esc(r.data.pattern)}</span></div>` : ''}
      </div>`;
    }

    if (r.type === 'email_reputation') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">📧 Email Reputation: ${esc(r.data.email)}</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Reputation</span><span class="field-value">${esc(r.data.reputation)}</span></div>
          <div class="result-field"><span class="field-label">Breaches</span><span class="field-value">${r.data.breachCount}</span></div>
          <div class="result-field"><span class="field-label">Credentials Leaked</span><span class="field-value">${r.data.credentialsLeaked ? '🔴 Yes' : '🟢 No'}</span></div>
          <div class="result-field"><span class="field-label">Malicious Activity</span><span class="field-value">${r.data.maliciousActivity ? '🔴 Yes' : '🟢 No'}</span></div>
          <div class="result-field"><span class="field-label">Spam Sender</span><span class="field-value">${r.data.spamSender ? '🔴 Yes' : '🟢 No'}</span></div>
          <div class="result-field"><span class="field-label">First Seen</span><span class="field-value">${esc(r.data.firstSeen)}</span></div>
          ${r.data.profilesFound && r.data.profilesFound.length ? `<div class="result-field"><span class="field-label">Profiles</span><span class="field-value">${r.data.profilesFound.join(', ')}</span></div>` : ''}
        </div>
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View Full Report</a>` : ''}
      </div>`;
    }

    if (r.type === 'xposed_check') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">⚡ XposedOrNot: ${r.data.breachCount} Breach(es)</span><span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span></div>
        ${r.data.breachNames && r.data.breachNames.length ? `<div class="data-classes" style="margin:12px 0">${r.data.breachNames.map(n => `<span class="data-class-tag">${esc(typeof n === 'string' ? n : n.breach || 'Unknown')}</span>`).join('')}</div>` : ''}
        ${r.data.dataTypes && r.data.dataTypes.length ? `<div class="result-field"><span class="field-label">Data Types Exposed</span><span class="field-value">${r.data.dataTypes.join(', ')}</span></div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View on XposedOrNot</a>` : ''}
      </div>`;
    }

    if (r.type === 'leakcheck_found') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🔎 LeakCheck: ${r.data.breachCount} Source(s)</span><span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span></div>
        ${r.data.breachSources && r.data.breachSources.length ? `<div class="data-classes" style="margin:12px 0">${r.data.breachSources.map(s => `<span class="data-class-tag">${esc(s)}</span>`).join('')}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View on LeakCheck</a>` : ''}
      </div>`;
    }

    if (r.type === 'intelx_exposure') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">🌐 Intelligence X: ${r.data.totalMentions} Mentions</span><span class="severity-badge ${sev}">${r.data.severity || 'MEDIUM'}</span></div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Emails Found</span><span class="field-value">${r.data.emailsFound}</span></div>
          <div class="result-field"><span class="field-label">Domains Found</span><span class="field-value">${r.data.domainsFound}</span></div>
          <div class="result-field"><span class="field-label">URLs Found</span><span class="field-value">${r.data.urlsFound}</span></div>
        </div>
        ${r.data.exposedEmails && r.data.exposedEmails.length ? `<div class="data-classes" style="margin:10px 0">${r.data.exposedEmails.map(e => `<span class="data-class-tag">${esc(e)}</span>`).join('')}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View on IntelX</a>` : ''}
      </div>`;
    }

    if (r.type === 'comb_exposure') {
      const creds = r.data.credentials || [];
      const hasPlaintext = r.data.hasPlaintextPasswords;
      let credHtml = '';
      if (creds.length > 0) {
        credHtml += `<div style="margin:10px 0;font-size:12px">`;
        credHtml += `<div style="font-weight:600;margin-bottom:6px;color:var(--text-primary)">📋 Leaked Credentials (${r.data.uniquePasswords || creds.length} unique):</div>`;
        credHtml += `<div style="max-height:200px;overflow-y:auto;background:rgba(0,0,0,0.3);border-radius:6px;padding:8px;font-family:monospace;font-size:11px">`;
        creds.slice(0, 25).forEach(c => {
          const typeTag = c.is_hash ? '<span style="color:#60a5fa;font-size:9px;margin-left:6px">[HASH]</span>' : '<span style="color:#ef4444;font-size:9px;margin-left:6px">[PLAINTEXT]</span>';
          credHtml += `<div style="padding:2px 0;border-bottom:1px solid rgba(255,255,255,0.05)">${esc(c.username)} : <span style="color:#fbbf24">${esc(c.password_masked)}</span> (${c.password_length} chars)${typeTag}</div>`;
        });
        if (creds.length > 25) credHtml += `<div style="color:var(--text-muted);padding-top:4px">...and ${creds.length - 25} more</div>`;
        credHtml += `</div></div>`;
      }
      // Fallback for old format
      if (!creds.length && r.data.passwordHints && r.data.passwordHints.length) {
        credHtml = `<div class="data-classes" style="margin:8px 0">${r.data.passwordHints.map(h => `<span class="data-class-tag" style="font-family:monospace">${esc(h)}</span>`).join('')}</div>`;
      }
      return `<div class="breach-card severity-critical" style="border-left:4px solid #ef4444">
        <div class="breach-card-header">
          <span class="breach-name">🗃️ COMB: ${r.data.recordCount ? r.data.recordCount.toLocaleString() + ' Records' : 'Found in COMB'}</span>
          <span class="severity-badge critical">CRITICAL</span>
          ${hasPlaintext ? '<span class="severity-badge critical" style="margin-left:4px;background:rgba(239,68,68,0.3)">⚠️ PLAINTEXT</span>' : ''}
        </div>
        <div class="breach-description">${esc(r.data.note || 'Found in the Collection of Many Breaches (3.2 billion credentials)')}</div>
        ${credHtml}
        ${r.data.downloadInfo ? `<div style="margin:8px 0;padding:6px 10px;background:rgba(239,68,68,0.08);border-radius:6px;font-size:11px;color:var(--text-secondary)">📥 ${esc(r.data.downloadInfo)}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View on ProxyNova COMB</a>` : ''}
      </div>`;
    }

    if (r.type === 'databreach_found') {
      const entries = r.data.entries || [];
      let entriesHtml = '';
      if (entries.length > 0) {
        entriesHtml += `<div style="margin:10px 0;font-size:12px">`;
        entriesHtml += `<div style="font-weight:600;margin-bottom:6px;color:var(--text-primary)">📋 Breach Entries (${r.data.totalRecords || entries.length}):</div>`;
        entriesHtml += `<div style="max-height:200px;overflow-y:auto;background:rgba(0,0,0,0.3);border-radius:6px;padding:8px;font-family:monospace;font-size:11px">`;
        entries.forEach(e => {
          let line = `<span style="color:#fbbf24">${esc(e.breach)}</span>`;
          if (e.email) line += ` | ${esc(e.email)}`;
          if (e.username) line += ` | user: ${esc(e.username)}`;
          if (e.hasPassword) line += ` | <span style="color:#ef4444">🔑 ${e.passwordType || 'password found'}</span>`;
          if (e.phone) line += ` | 📞 ${esc(e.phone)}`;
          if (e.ip) line += ` | 🌐 ${esc(e.ip)}`;
          entriesHtml += `<div style="padding:2px 0;border-bottom:1px solid rgba(255,255,255,0.05)">${line}</div>`;
        });
        entriesHtml += `</div></div>`;
      }
      return `<div class="breach-card severity-critical" style="border-left:4px solid #f97316">
        <div class="breach-card-header">
          <span class="breach-name">🔍 DataBreach.com: ${r.data.breachSources?.length || 0} Breach(es)</span>
          <span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span>
          ${r.data.hasPlaintextPasswords ? '<span class="severity-badge critical" style="margin-left:4px;background:rgba(239,68,68,0.3)">⚠️ PLAINTEXT</span>' : ''}
        </div>
        <div class="breach-description">${esc(r.data.note || '')}</div>
        ${r.data.breachSources?.length ? `<div class="data-classes" style="margin:6px 0">${r.data.breachSources.map(s => `<span class="data-class-tag">${esc(s)}</span>`).join('')}</div>` : ''}
        ${r.data.leakedFields?.length ? `<div style="margin:4px 0;font-size:11px;color:var(--text-muted)">Leaked fields: ${r.data.leakedFields.map(f => `<span style="color:#f97316">${esc(f)}</span>`).join(', ')}</div>` : ''}
        ${entriesHtml}
        ${r.data.downloadInfo ? `<div style="margin:8px 0;padding:6px 10px;background:rgba(249,115,22,0.08);border-radius:6px;font-size:11px;color:var(--text-secondary)">📥 ${esc(r.data.downloadInfo)}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View on DataBreach.com</a>` : ''}
      </div>`;
    }

    if (r.type === 'leak_download_found') {
      const allLinks = r.data.allLinks || [];
      let linksHtml = '';
      if (allLinks.length > 0) {
        const typeIcons = { file_host: '📥', forum: '💬', paste: '📋', direct_file: '📁', mention: '🔗', breach_notification: '🔔', breach_search: '🔍', security_news: '📰', research: '📄', reference: '📚', underground_forum: '💀', code_repo: '💻', telegram: '📱', breach_mention: '🔗' };
        const typeColors = { file_host: '#ef4444', forum: '#f97316', paste: '#eab308', direct_file: '#ef4444', mention: '#64748b', breach_notification: '#dc2626', breach_search: '#3b82f6', security_news: '#64748b', research: '#8b5cf6', reference: '#6366f1', underground_forum: '#dc2626', code_repo: '#10b981', telegram: '#0ea5e9', breach_mention: '#f97316' };
        linksHtml += `<div style="margin:10px 0">`;
        allLinks.slice(0, 20).forEach(l => {
          const icon = typeIcons[l.linkType] || '🔗';
          const color = typeColors[l.linkType] || '#64748b';
          linksHtml += `<div style="padding:8px 12px;margin-bottom:6px;background:rgba(0,0,0,0.2);border-radius:6px;border-left:3px solid ${color}">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
              <span>${icon}</span>
              <span style="font-size:10px;font-weight:600;color:${color};text-transform:uppercase">${esc(l.linkType.replace('_', ' '))}</span>
            </div>
            <div style="font-size:12px;font-weight:600"><a href="${esc(l.url)}" target="_blank" style="color:var(--accent)">${esc(l.title)}</a></div>
            ${l.context ? `<div style="font-size:11px;color:var(--text-muted);margin-top:3px">${esc(l.context.substring(0, 200))}</div>` : ''}
          </div>`;
        });
        linksHtml += `</div>`;
      }
      return `<div class="breach-card severity-critical" style="border-left:4px solid #dc2626;background:rgba(220,38,38,0.04)">
        <div class="breach-card-header">
          <span class="breach-name">📥 Leak Downloads Found: ${r.data.totalLinks} Link(s)</span>
          <span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span>
        </div>
        <div class="breach-description">${esc(r.data.note || '')}</div>
        ${linksHtml}
        ${via}
      </div>`;
    }

    if (r.type === 'claude_download_intel') {
      const dl = r.data.downloadLinks || [];
      const typeIcons = { breach_notification: '🔔', breach_search: '🔍', security_news: '📰', research: '📄', reference: '📚', underground_forum: '💀', code_repo: '💻', telegram: '📱', breach_mention: '🔗', file_host: '📥', torrent: '🧲', direct: '📁', forum: '💬', paste: '📋', archive: '📚', breach_db: '🗄️', news: '📰', mention: '🔗' };
      const typeColors = { breach_notification: '#dc2626', breach_search: '#3b82f6', security_news: '#64748b', research: '#8b5cf6', reference: '#6366f1', underground_forum: '#dc2626', code_repo: '#10b981', telegram: '#0ea5e9', breach_mention: '#f97316', file_host: '#dc2626', torrent: '#dc2626', direct: '#ef4444', forum: '#f97316', paste: '#eab308', archive: '#8b5cf6', breach_db: '#3b82f6', news: '#64748b', mention: '#64748b' };
      const confColors = { high: '#22c55e', medium: '#eab308', low: '#64748b' };
      let linksHtml = '';
      if (dl.length > 0) {
        // Group by type
        const groups = {};
        dl.forEach(l => { const t = l.type || 'mention'; if (!groups[t]) groups[t] = []; groups[t].push(l); });
        linksHtml += '<div style="margin:10px 0">';
        for (const [gType, links] of Object.entries(groups)) {
          const icon = typeIcons[gType] || '🔗';
          const color = typeColors[gType] || '#64748b';
          linksHtml += `<div style="font-size:10px;font-weight:700;color:${color};text-transform:uppercase;margin:8px 0 4px;display:flex;align-items:center;gap:4px">${icon} ${esc(gType.replace(/_/g, ' '))} (${links.length})</div>`;
          links.forEach(l => {
            const confColor = confColors[l.confidence] || '#64748b';
            const statusIcon = l.status === 'active' ? '🟢' : l.status === 'likely_active' ? '🟡' : l.status === 'dead' ? '🔴' : '⚪';
            linksHtml += `<div style="padding:8px 12px;margin-bottom:4px;background:rgba(0,0,0,0.2);border-radius:6px;border-left:3px solid ${color}">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <span style="font-size:10px">${statusIcon}</span>
                <a href="${esc(l.url)}" target="_blank" style="font-size:12px;font-weight:600;color:var(--accent);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.title || l.platform || l.url)}</a>
                <span style="font-size:9px;padding:2px 6px;background:rgba(0,0,0,0.3);border-radius:3px;color:${confColor};font-weight:600">${esc((l.confidence || '').toUpperCase())}</span>
                ${l.foundBy ? `<span style="font-size:9px;padding:2px 6px;background:rgba(139,92,246,0.15);border-radius:3px;color:#a78bfa">${esc(l.foundBy)}</span>` : ''}
              </div>
              ${l.notes ? `<div style="font-size:11px;color:var(--text-muted);margin-top:3px;overflow:hidden;text-overflow:ellipsis;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical">${esc(l.notes.substring(0, 250))}</div>` : ''}
            </div>`;
          });
        }
        linksHtml += '</div>';
      }
      const dataTypes = r.data.dataTypes || [];
      return `<div class="breach-card severity-critical" style="border-left:4px solid #dc2626;background:rgba(220,38,38,0.06)">
        <div class="breach-card-header">
          <span class="breach-name">🔍 ${esc(r.data.breachName)} — Download Intel</span>
          <span class="severity-badge ${r.data.hasConfirmedDownloads ? 'critical' : 'high'}">${r.data.hasConfirmedDownloads ? 'DOWNLOADS FOUND' : 'INVESTIGATING'}</span>
        </div>
        <div class="breach-details">
          ${r.data.breachDate ? `<div class="result-field"><span class="field-label">Date</span><span class="field-value">${esc(r.data.breachDate)}</span></div>` : ''}
          ${r.data.breachRecords ? `<div class="result-field"><span class="field-label">Records</span><span class="field-value">${esc(String(r.data.breachRecords))}</span></div>` : ''}
          <div class="result-field"><span class="field-label">Links Found</span><span class="field-value">${r.data.totalLinks}</span></div>
        </div>
        ${dataTypes.length ? `<div style="margin:6px 0;display:flex;flex-wrap:wrap;gap:3px">${dataTypes.map(t => `<span style="font-size:10px;padding:2px 6px;background:rgba(239,68,68,0.12);border-radius:3px;color:#ef4444">${esc(t)}</span>`).join('')}</div>` : ''}
        <div class="breach-description">${esc(r.data.summary || '')}</div>
        ${linksHtml}
        <div style="font-size:10px;color:var(--text-muted);margin-top:6px">Source: Claude Deep Leak Hunt (Phase 2) — Web search + AI analysis</div>
      </div>`;
    }

    if (r.type === 'claude_breach_intel') {
      const dl = r.data.downloadLinks || [];
      const sources = r.data.sources || [];
      const dataTypes = r.data.dataTypes || [];
      let linksHtml = '';
      if (dl.length > 0) {
        const typeIcons = { breach_db: '🗄️', forum: '💬', paste: '📋', archive: '📚', torrent: '🧲', news: '📰' };
        const typeColors = { breach_db: '#ef4444', forum: '#f97316', paste: '#eab308', archive: '#8b5cf6', torrent: '#dc2626', news: '#3b82f6' };
        linksHtml += `<div style="margin:10px 0"><div style="font-size:11px;font-weight:700;color:var(--text-muted);margin-bottom:6px;text-transform:uppercase">Download / Reference Links</div>`;
        dl.forEach(l => {
          const icon = typeIcons[l.type] || '🔗';
          const color = typeColors[l.type] || '#64748b';
          const statusBadge = l.status === 'active' ? '<span style="color:#22c55e;font-size:10px;font-weight:600"> ● ACTIVE</span>' : l.status === 'historical' ? '<span style="color:#f97316;font-size:10px;font-weight:600"> ○ HISTORICAL</span>' : '';
          linksHtml += `<div style="padding:8px 12px;margin-bottom:6px;background:rgba(0,0,0,0.2);border-radius:6px;border-left:3px solid ${color}">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
              <span>${icon}</span>
              <span style="font-size:10px;font-weight:600;color:${color};text-transform:uppercase">${esc((l.type || '').replace(/_/g, ' '))}</span>
              ${statusBadge}
            </div>
            <div style="font-size:12px;font-weight:600"><a href="${esc(l.url)}" target="_blank" style="color:var(--accent)">${esc(l.platform || l.url)}</a></div>
            ${l.notes ? `<div style="font-size:11px;color:var(--text-muted);margin-top:3px">${esc(l.notes)}</div>` : ''}
          </div>`;
        });
        linksHtml += `</div>`;
      }
      let sourcesHtml = '';
      if (sources.length > 0) {
        sourcesHtml += `<div style="margin:6px 0;display:flex;flex-wrap:wrap;gap:4px">`;
        sources.forEach(s => {
          sourcesHtml += `<a href="${esc(s.url)}" target="_blank" style="font-size:10px;padding:3px 8px;background:rgba(99,102,241,0.15);border-radius:4px;color:var(--accent);text-decoration:none">${esc(s.name)}</a>`;
        });
        sourcesHtml += `</div>`;
      }
      return `<div class="breach-card severity-${sev}" style="border-left:4px solid #8b5cf6;background:rgba(139,92,246,0.04)">
        <div class="breach-card-header">
          <span class="breach-name">🤖 ${esc(r.data.breachName)}</span>
          <span class="severity-badge ${sev}">${r.data.severity?.toUpperCase() || 'HIGH'}</span>
        </div>
        <div class="breach-details">
          ${r.data.date ? `<div class="result-field"><span class="field-label">Date</span><span class="field-value">${esc(r.data.date)}</span></div>` : ''}
          <div class="result-field"><span class="field-label">Records</span><span class="field-value">${esc(r.data.recordCount || 'Unknown')}</span></div>
          ${dataTypes.length ? `<div class="result-field"><span class="field-label">Data Types</span><span class="field-value">${dataTypes.map(t => `<span style="font-size:10px;padding:2px 6px;background:rgba(239,68,68,0.15);border-radius:3px;margin:1px">${esc(t)}</span>`).join(' ')}</span></div>` : ''}
        </div>
        <div class="breach-description">${esc(r.data.description || '')}</div>
        ${sourcesHtml}
        ${linksHtml}
        <div style="font-size:10px;color:var(--text-muted);margin-top:4px">Source: Claude AI Intelligence • ${r.data.confirmed ? 'Confirmed' : 'Unconfirmed'}</div>
      </div>`;
    }

    if (r.type === 'claude_related_leak') {
      const sources = r.data.sources || [];
      return `<div class="breach-card severity-medium" style="border-left:4px solid #a78bfa">
        <div class="breach-card-header">
          <span class="breach-name">🤖 Related: ${esc(r.data.name)}</span>
          <span class="severity-badge medium">RELATED</span>
        </div>
        <div class="breach-description">${esc(r.data.description || '')}</div>
        ${r.data.estimatedRecords ? `<div class="result-field"><span class="field-label">Est. Records</span><span class="field-value">${esc(r.data.estimatedRecords)}</span></div>` : ''}
        ${sources.length ? `<div style="margin:6px 0;display:flex;flex-wrap:wrap;gap:4px">${sources.map(s => `<a href="${esc(s.url)}" target="_blank" style="font-size:10px;padding:3px 8px;background:rgba(99,102,241,0.15);border-radius:4px;color:var(--accent);text-decoration:none">${esc(s.name)}</a>`).join('')}</div>` : ''}
        <div style="font-size:10px;color:var(--text-muted);margin-top:4px">Source: Claude AI Intelligence</div>
      </div>`;
    }

    if (r.type === 'claude_leak_risk') {
      const recs = r.data.recommendations || [];
      const suggestions = r.data.searchSuggestions || [];
      const exposed = r.data.exposedDataTypes || [];
      const riskColors = { critical: '#dc2626', high: '#ef4444', medium: '#f97316', low: '#22c55e', unknown: '#64748b' };
      const riskColor = riskColors[r.data.overallRisk] || '#64748b';
      return `<div class="breach-card severity-${r.data.overallRisk || 'medium'}" style="border-left:4px solid ${riskColor};background:rgba(139,92,246,0.06)">
        <div class="breach-card-header">
          <span class="breach-name">🤖 AI Risk Assessment</span>
          <span class="severity-badge ${r.data.overallRisk || 'medium'}">${(r.data.overallRisk || 'UNKNOWN').toUpperCase()}</span>
        </div>
        <div class="breach-details">
          <div class="result-field"><span class="field-label">Total Records</span><span class="field-value">${esc(r.data.totalRecordsExposed || 'Unknown')}</span></div>
          <div class="result-field"><span class="field-label">Password Exposure</span><span class="field-value">${esc((r.data.passwordExposure || 'unknown').replace(/_/g, ' '))}</span></div>
        </div>
        ${exposed.length ? `<div style="margin:8px 0"><span style="font-size:11px;font-weight:600;color:var(--text-muted)">Exposed Data Types:</span><div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:4px">${exposed.map(t => `<span style="font-size:10px;padding:2px 8px;background:rgba(239,68,68,0.12);border-radius:4px;color:#ef4444">${esc(t)}</span>`).join('')}</div></div>` : ''}
        ${recs.length ? `<div style="margin:8px 0"><span style="font-size:11px;font-weight:600;color:var(--text-muted)">Recommendations:</span><ul style="margin:4px 0 0 16px;font-size:12px;color:var(--text-secondary)">${recs.map(r => `<li>${esc(r)}</li>`).join('')}</ul></div>` : ''}
        ${suggestions.length ? `<div style="margin:8px 0"><span style="font-size:11px;font-weight:600;color:var(--text-muted)">Further Search Suggestions:</span><ul style="margin:4px 0 0 16px;font-size:12px;color:var(--text-secondary)">${suggestions.map(s => `<li>${esc(s)}</li>`).join('')}</ul></div>` : ''}
        <div style="font-size:10px;color:var(--text-muted);margin-top:4px">Source: Claude AI Intelligence</div>
      </div>`;
    }

    if (r.type === 'claude_leak_intel') {
      return `<div class="breach-card severity-info" style="border-left:4px solid #8b5cf6">
        <div class="breach-card-header"><span class="breach-name">🤖 Claude Leak Search</span><span class="severity-badge low">INFO</span></div>
        <div class="breach-description">${esc(r.data.message || 'No breach data found')}</div>
        ${(r.data.searchSuggestions || []).length ? `<div style="margin:6px 0"><span style="font-size:11px;font-weight:600;color:var(--text-muted)">Try searching:</span><ul style="margin:4px 0 0 16px;font-size:12px">${r.data.searchSuggestions.map(s => `<li>${esc(s)}</li>`).join('')}</ul></div>` : ''}
      </div>`;
    }

    if (r.type === 'claude_leak_error') {
      return `<div class="breach-card severity-info" style="border-left:4px solid #64748b">
        <div class="breach-card-header"><span class="breach-name">🤖 Claude Leak Search</span><span class="severity-badge low">ERROR</span></div>
        <div class="breach-description">${esc(r.data.message || r.data.error || 'Claude API error')}</div>
      </div>`;
    }

    if (r.type === 'hibp_check') {
      return `<div class="breach-card severity-info">
        <div class="breach-card-header"><span class="breach-name">ℹ️ HIBP Check Note</span><span class="severity-badge low">INFO</span></div>
        <div class="breach-description">${esc(r.data.note || r.data.status || 'HIBP check was limited')}</div>
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 Get HIBP API Key</a>` : ''}
      </div>`;
    }

    if (r.type === 'data_broker_sold') {
      return `<div class="breach-card severity-high">
        <div class="breach-card-header"><span class="breach-name">💰 Email Sold by Data Brokers</span><span class="severity-badge high">HIGH</span></div>
        <div class="breach-description">${esc(r.data.note || 'Your email was found in data broker databases')}</div>
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 Check HaveIBeenSold</a>` : ''}
      </div>`;
    }

    if (r.type === 'paste_exposure' || r.type === 'paste_found' || r.type === 'paste_dump') {
      return `<div class="breach-card severity-${sev}">
        <div class="breach-card-header"><span class="breach-name">📋 ${esc(r.data.pasteTitle || r.data.title || 'Paste Exposure')}</span><span class="severity-badge ${sev}">${r.data.severity || 'HIGH'}</span></div>
        <div class="breach-details"><div class="result-field"><span class="field-label">Source</span><span class="field-value">${esc(r.data.pasteSite || r.data.pasteSource || r.source)}</span></div></div>
        ${r.data.snippet ? `<div class="breach-description">${esc(r.data.snippet).substring(0, 400)}</div>` : ''}
        ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View Paste</a>` : ''}</div>`;
    }

    if (r.type === 'wayback_exposure') {
      return `<div class="breach-card severity-medium">
        <div class="breach-card-header"><span class="breach-name">🕰 Historical Exposure</span><span class="severity-badge medium">MEDIUM</span></div>
        <div class="breach-description">${esc(r.data.note || '')}</div>
        ${(r.data.sensitiveUrls || []).slice(0, 8).map(u => `<a href="${u.archiveUrl || u.link}" target="_blank" class="breach-link" style="margin-top:4px;display:block">📁 ${esc(u.url)}</a>`).join('')}
        ${via}</div>`;
    }
    if (r.type === 'github_exposure') {
      return `<div class="breach-card severity-high">
        <div class="breach-card-header"><span class="breach-name">🐙 GitHub Code Exposure</span><span class="severity-badge high">HIGH</span></div>
        <div class="breach-description">${esc(r.data.note || '')}</div>
        ${(r.data.exposedIn || []).map(e => `<a href="${e.url || e.link}" target="_blank" class="breach-link">🔗 ${esc(e.repo || e.url)}</a>`).join(' ')}
        ${via}</div>`;
    }

    const icon = r.source === 'DarkWeb' ? '🕳' : r.source === 'Telegram' ? '📱' : r.source === 'DuckDuckGo' ? '🦆' : '⚠️';
    return `<div class="breach-card severity-${sev}">
      <div class="breach-card-header"><span class="breach-name">${icon} ${esc(r.data.title || r.data.category || r.type.replace(/_/g, ' '))}</span><span class="severity-badge ${sev}">${r.data.severity || 'INFO'}</span></div>
      <div class="breach-details">
        <div class="result-field"><span class="field-label">Source</span><span class="field-value">${esc(r.source)}</span></div>
        ${r.data.category ? `<div class="result-field"><span class="field-label">Category</span><span class="field-value">${esc(r.data.category)}</span></div>` : ''}
      </div>
      ${r.data.snippet ? `<div class="breach-description">${esc(r.data.snippet).substring(0, 500)}</div>` : ''}
      ${via}${link ? `<a href="${link}" target="_blank" class="breach-link">🔗 View Source</a>` : ''}</div>`;
  }

  function renderEmailsTab(session) {
    const pane = document.getElementById('pane-emails');
    const emails = session.summary.emails;
    if (!emails.length) { pane.innerHTML = emptyState('No emails discovered'); return; }
    // Group by domain
    const byDomain = {};
    emails.forEach(e => { const d = e.split('@')[1] || 'unknown'; if (!byDomain[d]) byDomain[d] = []; byDomain[d].push(e); });
    let html = `<div class="section-intro"><strong>${emails.length}</strong> email(s) across <strong>${Object.keys(byDomain).length}</strong> domain(s)</div>`;
    Object.entries(byDomain).forEach(([domain, addrs]) => {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge email">@${esc(domain)}</span><span class="result-engine-count">${addrs.length}</span></div>`;
      addrs.forEach(email => {
        html += `<div class="entity-card"><div class="entity-icon email-icon"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg></div>
          <div class="entity-info"><div class="entity-value">${esc(email)}</div></div>
          <div class="entity-actions"><button class="pivot-btn" onclick="pivotSearch('${esc(email)}','email')" title="Scan this email">↗</button><button class="entity-action-btn" onclick="copyToClipboard('${esc(email)}',this)">📋</button></div></div>`;
      });
      html += '</div>';
    });
    pane.innerHTML = html;
  }

  function renderTestingTab(session) {
    const pane = document.getElementById('pane-testing');
    if (!pane) return;
    const results = session.results || [];

    const testingSources = new Set(['SQLMap', 'WebSecurityScanner', 'ZAPScan', 'ZapScan', 'Nikto', 'CVEValidator', 'AIVulnValidator']);
    const testingTypes = new Set([
      'sql_injection_found', 'sql_injection_tested', 'sqli_forms_tested',
      'xss_found', 'xss_tested', 'command_injection', 'lfi_found',
      'authentication_test', 'brute_force_login', 'session_vuln',
      'exposed_sensitive_file', 'admin_panel_found', 'security_misconfiguration',
      'cve_validation_summary', 'ai_vuln_validation_summary',
      'missing_security_header', 'no_https_redirect', 'web_security_issue',
      'nikto_summary', 'zap_summary'
    ]);

    // Also grab CVEs that have AI validation
    const validatedCVEs = results.filter(r =>
      r.data?.aiValidation && (r.source === 'ShodanCVEDB' || r.source === 'CVEMap' || r.source === 'WebSecurityScanner')
    );
    const scannerResults = results.filter(r => testingSources.has(r.source) || testingTypes.has(r.type));
    const allTestingResults = [...new Set([...scannerResults, ...validatedCVEs])];

    const tabBtn = document.getElementById('tab-testing');
    if (tabBtn) tabBtn.style.display = allTestingResults.length > 0 ? '' : 'none';

    if (allTestingResults.length === 0) {
      pane.innerHTML = '<div class="empty-state"><div class="empty-icon">🧪</div><h3>No Testing & Validation Results</h3><p>No active vulnerability testing or AI validation data found.</p></div>';
      return;
    }

    const aiValSummary = results.find(r => r.type === 'ai_vuln_validation_summary');
    const cveValSummary = results.find(r => r.type === 'cve_validation_summary');

    const confirmed = validatedCVEs.filter(r => r.data?.aiValidation?.isValid === 'confirmed' || r.data?.aiValidation?.isValid === true);
    const uncertain = validatedCVEs.filter(r => r.data?.aiValidation?.isValid === 'uncertain');
    const falsePos = validatedCVEs.filter(r => r.data?.aiValidation?.isValid === 'false_positive' || r.data?.aiValidation?.isValid === false);

    const sqli = results.filter(r => r.type.includes('sql_injection') || r.type.includes('sqli'));
    const webSecFindings = results.filter(r => r.source === 'WebSecurityScanner' && !r.data?.aiValidation);
    const zapFindings = results.filter(r => (r.source === 'ZAPScan' || r.source === 'ZapScan') && r.type !== 'zap_summary');
    const zapSummaries = results.filter(r => r.type === 'zap_summary');
    const niktoFindings = results.filter(r => r.source === 'Nikto');

    const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    const sortBySev = arr => [...arr].sort((a, b) =>
      (sevOrder[(a.data?.severity || a.data?.aiValidation?.adjustedSeverity || 'INFO').toUpperCase()] ?? 5) -
      (sevOrder[(b.data?.severity || b.data?.aiValidation?.adjustedSeverity || 'INFO').toUpperCase()] ?? 5)
    );

    let html = '<div class="testing-tab">';

    // AI VALIDATION OVERVIEW
    if (aiValSummary || cveValSummary || validatedCVEs.length) {
      const ai = aiValSummary?.data || {};
      const cv = cveValSummary?.data || {};
      const totalValidated = ai.totalValidated || validatedCVEs.length || 0;
      const confirmedN = ai.confirmed || confirmed.length;
      const fpN = ai.falsePositives || falsePos.length;
      const uncN = ai.uncertain || uncertain.length;
      const kevN = cv.kevCount || 0;
      const uniqueCVEs = cv.uniqueCVEs || 0;

      html += `<div style="background:linear-gradient(135deg,rgba(124,58,237,.08),rgba(59,130,246,.08));border:1px solid rgba(124,58,237,.2);border-radius:14px;padding:20px;margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:16px">
          <div style="font-size:20px">🤖</div>
          <div>
            <div style="font-size:15px;font-weight:700;color:var(--text-primary)">AI Vulnerability Validation</div>
            <div style="font-size:12px;color:var(--text-muted)">${ai.provider ? esc(ai.provider) + ' / ' + esc(ai.model || '') : 'Automated cross-correlation & AI analysis'}</div>
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:16px">
          <div style="background:rgba(0,0,0,.2);border-radius:10px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:800;color:var(--text-primary)">${totalValidated}</div>
            <div style="font-size:10px;color:var(--text-muted);font-weight:600;letter-spacing:.04em;margin-top:2px">VALIDATED</div>
          </div>
          <div style="background:rgba(34,197,94,.08);border:1px solid rgba(34,197,94,.2);border-radius:10px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:800;color:#22c55e">${confirmedN}</div>
            <div style="font-size:10px;color:#22c55e;font-weight:600;letter-spacing:.04em;margin-top:2px">TRUE POSITIVE</div>
          </div>
          <div style="background:rgba(234,179,8,.08);border:1px solid rgba(234,179,8,.2);border-radius:10px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:800;color:#eab308">${uncN}</div>
            <div style="font-size:10px;color:#eab308;font-weight:600;letter-spacing:.04em;margin-top:2px">UNCERTAIN</div>
          </div>
          <div style="background:rgba(100,116,139,.06);border:1px solid rgba(100,116,139,.15);border-radius:10px;padding:14px;text-align:center">
            <div style="font-size:28px;font-weight:800;color:#64748b">${fpN}</div>
            <div style="font-size:10px;color:#64748b;font-weight:600;letter-spacing:.04em;margin-top:2px">FALSE POSITIVE</div>
          </div>
        </div>`;

      // CVE cross-correlation stats
      if (cv.uniqueCVEs || cv.kevCount) {
        html += `<div style="display:flex;flex-wrap:wrap;gap:16px;padding:12px 0;border-top:1px solid rgba(255,255,255,.06);font-size:12px;color:var(--text-muted)">`;
        if (uniqueCVEs) html += `<span>🔍 <strong style="color:var(--text-primary)">${uniqueCVEs}</strong> unique CVEs</span>`;
        if (kevN) html += `<span style="color:#ef4444">🚨 <strong>${kevN}</strong> in CISA KEV (actively exploited)</span>`;
        if (cv.technologiesDetected) html += `<span>🖥 <strong style="color:var(--text-primary)">${cv.technologiesDetected}</strong> technologies detected</span>`;
        if (cv.bySeverity) {
          const bs = cv.bySeverity;
          html += `<span>Severity: <span style="color:#ef4444;font-weight:600">${bs.CRITICAL || 0}C</span> / <span style="color:#f97316;font-weight:600">${bs.HIGH || 0}H</span> / <span style="color:#eab308;font-weight:600">${bs.MEDIUM || 0}M</span> / <span style="color:#94a3b8;font-weight:600">${bs.LOW || 0}L</span></span>`;
        }
        html += `</div>`;
      }

      // Scanner breakdown
      if (cv.byScanner) {
        html += `<div style="display:flex;flex-wrap:wrap;gap:8px;padding-top:8px">`;
        Object.entries(cv.byScanner).forEach(([scanner, count]) => {
          html += `<span style="background:rgba(255,255,255,.04);border:1px solid var(--border-color);border-radius:6px;padding:3px 10px;font-size:11px;color:var(--text-secondary)">${esc(scanner)}: ${count}</span>`;
        });
        html += `</div>`;
      }

      html += `</div>`;
    }

    // Helper to render a validated CVE card
    function renderValidatedCard(r) {
      const d = r.data || {};
      const av = d.aiValidation || {};
      const sev = (d.severity || av.adjustedSeverity || 'INFO').toUpperCase();
      const isConfirmed = av.isValid === 'confirmed' || av.isValid === true;
      const isUncertain = av.isValid === 'uncertain';
      const isFP = av.isValid === 'false_positive' || av.isValid === false;
      const statusColor = isConfirmed ? '#22c55e' : isUncertain ? '#eab308' : '#64748b';
      const statusIcon = isConfirmed ? '✅' : isUncertain ? '⚠️' : '❌';
      const statusLabel = isConfirmed ? 'TRUE POSITIVE' : isUncertain ? 'UNCERTAIN' : 'FALSE POSITIVE';
      const sevColors = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#94a3b8', INFO: '#64748b' };
      const sevColor = sevColors[sev] || '#64748b';

      let card = `<div style="background:rgba(0,0,0,.2);border:1px solid ${isConfirmed ? 'rgba(34,197,94,.25)' : isFP ? 'rgba(100,116,139,.15)' : 'rgba(234,179,8,.25)'};border-radius:10px;padding:14px;margin-bottom:8px${isFP ? ';opacity:.6' : ''}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:8px">
          <div style="flex:1;min-width:0">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <span style="font-size:12px">${statusIcon}</span>
              <span style="font-size:10px;font-weight:700;color:${statusColor};letter-spacing:.04em;padding:2px 8px;background:${statusColor}15;border:1px solid ${statusColor}30;border-radius:4px">${statusLabel}</span>
              <span style="font-size:10px;font-weight:700;color:${sevColor};letter-spacing:.04em;padding:2px 8px;background:${sevColor}15;border:1px solid ${sevColor}30;border-radius:4px">${sev}</span>
              <span style="font-size:11px;color:var(--text-muted)">${esc(r.source)}</span>
            </div>`;

      // Title — CVE ID or finding title
      const title = d.cveId || d.title || d.header || r.type.replace(/_/g, ' ');
      card += `<div style="font-size:14px;font-weight:600;color:var(--text-primary);margin-top:6px">${esc(title)}</div>`;

      // CVSS + EPSS
      if (d.cvss || d.epss) {
        card += `<div style="display:flex;gap:12px;margin-top:4px;font-size:11px;color:var(--text-muted)">`;
        if (d.cvss) card += `<span>CVSS: <strong style="color:${d.cvss >= 9 ? '#ef4444' : d.cvss >= 7 ? '#f97316' : '#eab308'}">${d.cvss}</strong></span>`;
        if (d.epss) card += `<span>EPSS: <strong>${(d.epss * 100).toFixed(1)}%</strong></span>`;
        if (d.kev) card += `<span style="color:#ef4444;font-weight:600">🚨 CISA KEV</span>`;
        card += `</div>`;
      }

      card += `</div></div>`;

      // AI Reasoning
      if (av.reasoning) {
        card += `<div style="background:rgba(124,58,237,.06);border:1px solid rgba(124,58,237,.15);border-radius:8px;padding:10px;margin-top:8px">
          <div style="font-size:10px;font-weight:600;color:rgba(124,58,237,.7);margin-bottom:4px;letter-spacing:.04em">AI ANALYSIS</div>
          <div style="font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(av.reasoning)}</div>
          ${av.confidence ? `<div style="margin-top:6px;font-size:11px;color:var(--text-muted)">Confidence: <strong>${av.confidence}%</strong></div>` : ''}
        </div>`;
      }

      // Exploit scenario
      if (av.exploitScenario) {
        card += `<div style="background:rgba(239,68,68,.06);border:1px solid rgba(239,68,68,.15);border-radius:8px;padding:10px;margin-top:6px">
          <div style="font-size:10px;font-weight:600;color:rgba(239,68,68,.7);margin-bottom:4px;letter-spacing:.04em">EXPLOIT SCENARIO</div>
          <div style="font-size:12px;color:var(--text-secondary);line-height:1.5">${esc(av.exploitScenario)}</div>
        </div>`;
      }

      // Recommendation
      if (av.recommendation) {
        card += `<div style="margin-top:6px;font-size:12px;color:var(--text-muted);padding-left:8px;border-left:2px solid rgba(34,197,94,.3)">💡 ${esc(av.recommendation)}</div>`;
      }

      // Exploitability factors
      if (d.exploitabilityFactors?.length) {
        card += `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:8px">`;
        d.exploitabilityFactors.forEach(f => {
          const isPos = f.startsWith('+');
          card += `<span style="font-size:10px;padding:2px 6px;border-radius:4px;background:${isPos ? 'rgba(239,68,68,.08)' : 'rgba(34,197,94,.08)'};color:${isPos ? '#f87171' : '#4ade80'};border:1px solid ${isPos ? 'rgba(239,68,68,.15)' : 'rgba(34,197,94,.15)'}">${esc(f)}</span>`;
        });
        card += `</div>`;
      }

      // Links
      if (d.link || (d.references?.length)) {
        card += `<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">`;
        if (d.link) card += `<a href="${d.link}" target="_blank" style="font-size:11px;color:#60a5fa;text-decoration:none">🔗 NVD Details</a>`;
        card += `</div>`;
      }

      card += `</div>`;
      return card;
    }

    // TRUE POSITIVES (Confirmed by AI)
    if (confirmed.length > 0) {
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(34,197,94,.2)">
          <span style="font-size:16px">✅</span>
          <span style="font-size:14px;font-weight:700;color:#22c55e">True Positives — Confirmed Vulnerabilities</span>
          <span style="background:rgba(34,197,94,.15);color:#22c55e;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${confirmed.length}</span>
        </div>`;
      sortBySev(confirmed).forEach(r => { html += renderValidatedCard(r); });
      html += `</div>`;
    }

    // UNCERTAIN (Needs Manual Review)
    if (uncertain.length > 0) {
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(234,179,8,.2)">
          <span style="font-size:16px">⚠️</span>
          <span style="font-size:14px;font-weight:700;color:#eab308">Uncertain — Needs Manual Review</span>
          <span style="background:rgba(234,179,8,.15);color:#eab308;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${uncertain.length}</span>
        </div>`;
      sortBySev(uncertain).forEach(r => { html += renderValidatedCard(r); });
      html += `</div>`;
    }

    // WEB SECURITY TESTING (scanners)
    const webSecValidated = results.filter(r => r.source === 'WebSecurityScanner' && r.data?.aiValidation);
    const webSecNoAI = results.filter(r => r.source === 'WebSecurityScanner' && !r.data?.aiValidation && r.confidence > 0);
    const allWebSec = [...webSecValidated.filter(r => !confirmed.includes(r) && !uncertain.includes(r) && !falsePos.includes(r)), ...webSecNoAI];
    if (allWebSec.length > 0) {
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(99,102,241,.2)">
          <span style="font-size:16px">🔒</span>
          <span style="font-size:14px;font-weight:700;color:#818cf8">Web Security Testing</span>
          <span style="background:rgba(99,102,241,.15);color:#818cf8;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${allWebSec.length}</span>
        </div>`;
      allWebSec.forEach(r => {
        if (r.data?.aiValidation) { html += renderValidatedCard(r); return; }
        html += renderResultCard(r);
      });
      html += `</div>`;
    }

    // SQL INJECTION TESTING
    if (sqli.length > 0) {
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(239,68,68,.2)">
          <span style="font-size:16px">💉</span>
          <span style="font-size:14px;font-weight:700;color:#f87171">SQL Injection Testing</span>
          <span style="background:rgba(239,68,68,.15);color:#f87171;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${sqli.length}</span>
        </div>`;
      sqli.forEach(r => { html += renderResultCard(r); });
      html += `</div>`;
    }

    // ZAP SCAN RESULTS
    if (zapFindings.length > 0 || zapSummaries.length > 0) {
      const allZap = [...zapFindings, ...zapSummaries];
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(234,179,8,.2)">
          <span style="font-size:16px">🛡</span>
          <span style="font-size:14px;font-weight:700;color:#fbbf24">Web App Security (ZAP)</span>
          <span style="background:rgba(234,179,8,.15);color:#fbbf24;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${allZap.length}</span>
        </div>`;
      allZap.forEach(r => { html += renderResultCard(r); });
      html += `</div>`;
    }

    // NIKTO SCANNER
    if (niktoFindings.length > 0) {
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(249,115,22,.2)">
          <span style="font-size:16px">🔍</span>
          <span style="font-size:14px;font-weight:700;color:#f97316">Scanner Findings (Nikto)</span>
          <span style="background:rgba(249,115,22,.15);color:#f97316;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px;margin-left:auto">${niktoFindings.length}</span>
        </div>`;
      niktoFindings.forEach(r => { html += renderResultCard(r); });
      html += `</div>`;
    }

    // FALSE POSITIVES (Collapsed)
    if (falsePos.length > 0) {
      const fpId = 'fp-section-' + Date.now();
      html += `<div style="margin-bottom:20px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid rgba(100,116,139,.15);cursor:pointer" onclick="(function(){var s=document.getElementById('${fpId}');s.style.display=s.style.display==='none'?'':'none';var a=document.getElementById('${fpId}-arrow');a.textContent=s.style.display==='none'?'▸':'▾'})()">
          <span style="font-size:16px">❌</span>
          <span style="font-size:14px;font-weight:700;color:#64748b">False Positives — Dismissed by AI</span>
          <span style="background:rgba(100,116,139,.1);color:#64748b;font-size:11px;font-weight:700;padding:2px 8px;border-radius:10px">${falsePos.length}</span>
          <span id="${fpId}-arrow" style="margin-left:auto;color:var(--text-muted);font-size:12px">▸</span>
        </div>
        <div id="${fpId}" style="display:none">`;
      sortBySev(falsePos).forEach(r => { html += renderValidatedCard(r); });
      html += `</div></div>`;
    }

    html += '</div>';
    pane.innerHTML = html;
  }

  function renderSocialTab(session) {
    const pane = document.getElementById('pane-social');
    if (!pane) return;
    const profiles = session.summary?.socialProfiles || [];

    // WhatsMyName results
    const wmnResults = session.results.filter(r => r.source === 'WhatsMyName' && r.type === 'username_match');
    const wmnSummary = session.results.find(r => r.source === 'WhatsMyName' && r.type === 'enumeration_summary');

    // EmailProbe results
    const gravatar = session.results.find(r => r.type === 'gravatar_profile');
    const linkedAccounts = session.results.filter(r => r.type === 'linked_account');
    const emailSocial = session.results.filter(r => r.type === 'email_social_hit' || r.type === 'phone_social_hit');
    const emailPresence = session.results.filter(r => r.type === 'email_presence');

    // Correlations
    const correlations = session.results.filter(r => r.source === 'Correlator');

    if (!profiles.length && !wmnResults.length && !gravatar && !emailSocial.length) {
      pane.innerHTML = emptyState('No social profiles found'); return;
    }

    let html = '';

    // Correlation insights (if any)
    if (correlations.length) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge" style="background:rgba(239,68,68,0.15);color:#f87171;border-color:rgba(239,68,68,0.3)">🔗 Correlation Insights</span></div>`;
      correlations.forEach(c => {
        if (!c.data) return;
        html += `<div class="breach-card severity-${(c.data.severity || 'high').toLowerCase()}" style="margin:8px 12px">
          <div class="breach-description" style="font-weight:600">${esc(c.data.insight || '')}</div>
        </div>`;
      });
      html += '</div>';
    }

    // Gravatar profile
    if (gravatar && gravatar.data) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge" style="background:rgba(0,119,181,0.15);color:#5BADFF">🖼️ Gravatar Profile</span></div>
        <div class="infra-card" style="margin:8px 12px">
          ${gravatar.data.avatarUrl ? `<img src="${gravatar.data.avatarUrl}" style="width:64px;height:64px;border-radius:50%;margin-bottom:8px" onerror="this.style.display='none'" />` : ''}
          <div class="result-field"><span class="field-label">Name</span><span class="field-value">${esc(gravatar.data.displayName || '')}</span></div>
          ${gravatar.data.location && gravatar.data.location !== 'N/A' ? `<div class="result-field"><span class="field-label">Location</span><span class="field-value">${esc(gravatar.data.location)}</span></div>` : ''}
          ${gravatar.data.bio && gravatar.data.bio !== 'N/A' ? `<div class="result-field"><span class="field-label">Bio</span><span class="field-value">${esc(gravatar.data.bio)}</span></div>` : ''}
          ${gravatar.data.link ? `<a href="${gravatar.data.link}" target="_blank" class="breach-link">View Profile</a>` : ''}
        </div>`;
      if (linkedAccounts.length) {
        linkedAccounts.forEach(a => {
          if (!a.data) return;
          html += `<div class="entity-card"><div class="entity-info"><div class="entity-value">${esc(a.data.platform || '')}</div><div class="entity-meta">${esc(a.data.accountName || '')}</div></div>
            <div class="entity-actions"><button class="entity-action-btn" onclick="window.open('${a.data.url || ''}','_blank')">View</button></div></div>`;
        });
      }
      html += '</div>';
    }

    // WhatsMyName results grouped by category
    if (wmnResults.length) {
      const byCat = {};
      wmnResults.forEach(r => { if (!r.data) return; const c = r.data.category || 'other'; if (!byCat[c]) byCat[c] = []; byCat[c].push(r); });
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge" style="background:rgba(34,197,94,0.15);color:#4ade80;border-color:rgba(34,197,94,0.3)">WhatsMyName (${wmnResults.length} found${wmnSummary?.data?.totalPlatformsChecked ? ` / ${wmnSummary.data.totalPlatformsChecked} checked` : ''})</span></div>`;
      Object.entries(byCat).forEach(([cat, items]) => {
        html += `<div style="padding:8px 12px;font-size:12px;color:var(--text-muted);font-weight:600;text-transform:uppercase;border-bottom:1px solid var(--border-color)">${esc(cat)} (${items.length})</div>`;
        items.forEach(r => {
          if (!r.data) return;
          html += `<div class="entity-card">
            <div class="entity-info"><div class="entity-value">${esc(r.data.platform || '')}</div><div class="entity-meta">@${esc(r.data.username || '')}</div></div>
            <div class="entity-actions">
              <button class="entity-action-btn" onclick="window.open('${r.data.url || ''}','_blank')">View</button>
              <button class="entity-action-btn" onclick="copyToClipboard('${esc(r.data.url || '')}',this)">Copy</button>
            </div></div>`;
        });
      });
      html += '</div>';
    }

    // Blackbird results (niche platforms + behavioral profile)
    const bbResults = session.results.filter(r => r.source === 'Blackbird' && r.type === 'username_match');
    const bbProfile = session.results.find(r => r.source === 'Blackbird' && r.type === 'behavioral_profile');
    if (bbResults.length || bbProfile) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge" style="background:rgba(239,68,68,0.15);color:#f87171;border-color:rgba(239,68,68,0.3)">Blackbird (${bbResults.length} found${bbProfile?.data?.totalPlatformsChecked ? ` / ${bbProfile.data.totalPlatformsChecked} checked` : ''})</span></div>`;

      // Behavioral profile
      if (bbProfile?.data?.profile && bbProfile.data.profile.length) {
        html += `<div class="infra-card" style="margin:8px 12px"><div class="infra-card-title"><span class="icon">Behavioral Profile</span></div>`;
        bbProfile.data.profile.forEach(p => {
          html += `<div style="padding:4px 0;font-size:13px;color:var(--text-primary)">${esc(p)}</div>`;
        });
        html += `</div>`;
      }

      // Results by category
      const bbByCat = {};
      bbResults.forEach(r => { if (!r.data) return; const c = r.data.category || 'other'; if (!bbByCat[c]) bbByCat[c] = []; bbByCat[c].push(r); });
      Object.entries(bbByCat).forEach(([cat, items]) => {
        html += `<div style="padding:8px 12px;font-size:12px;color:var(--text-muted);font-weight:600;text-transform:uppercase;border-bottom:1px solid var(--border-color)">${esc(cat)} (${items.length})</div>`;
        items.forEach(r => {
          if (!r.data) return;
          html += `<div class="entity-card">
            <div class="entity-info"><div class="entity-value">${esc(r.data.platform || '')}</div><div class="entity-meta">@${esc(r.data.username || '')}</div></div>
            <div class="entity-actions">
              <button class="entity-action-btn" onclick="window.open('${r.data.url || ''}','_blank')">View</button>
              <button class="entity-action-btn" onclick="copyToClipboard('${esc(r.data.url || '')}',this)">Copy</button>
            </div></div>`;
        });
      });
      html += '</div>';
    }

    // Email → Social hits
    if (emailSocial.length) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge" style="background:rgba(168,85,247,0.15);color:#c084fc;border-color:rgba(168,85,247,0.3)">Email/Phone Social Lookup (${emailSocial.length})</span></div>`;
      emailSocial.forEach(r => {
        if (!r.data) return;
        html += `<div class="entity-card">
          <div class="entity-info"><div class="entity-value">${r.data.icon || ''} ${esc(r.data.platform || 'Web')}</div><div class="entity-meta">${esc(r.data.title || '')}</div></div>
          <div class="entity-actions"><button class="entity-action-btn" onclick="window.open('${r.data.url || ''}','_blank')">View</button></div></div>`;
      });
      html += '</div>';
    }

    // Other social profiles (from original SocialMedia engine)
    if (profiles.length) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge socialmedia">Social Media</span><span class="result-engine-count">${profiles.length}</span></div>`;
      profiles.forEach(p => {
        if (!p) return;
        html += `<div class="entity-card">
          <div class="entity-info"><div class="entity-value">${esc(p.platform || '')}</div><div class="entity-meta">@${esc(p.username || '')}</div></div>
          <div class="entity-actions">
            <button class="entity-action-btn" onclick="window.open('${p.url || ''}','_blank')">View</button>
            <button class="entity-action-btn" onclick="copyToClipboard('${esc(p.url || '')}',this)">Copy</button>
          </div></div>`;
      });
      html += '</div>';
    }

    // Web presence (email mentions across web)
    if (emailPresence.length) {
      html += `<div class="result-engine-group"><div class="result-engine-header"><span class="source-badge">Web Presence (${emailPresence.length})</span></div>`;
      emailPresence.forEach(r => {
        if (!r.data) return;
        html += `<div class="entity-card">
          <div class="entity-info"><div class="entity-value">${esc(r.data.platform || 'Web')}</div><div class="entity-meta">${esc(r.data.title || '')}</div></div>
          <div class="entity-actions"><button class="entity-action-btn" onclick="window.open('${r.data.url || ''}','_blank')">View</button></div></div>`;
      });
      html += '</div>';
    }

    pane.innerHTML = html;
  }

  function renderInfraTab(session) {
    const pane = document.getElementById('pane-infra');
    if (!pane) return;
    const _results = session.results || [];
    let html = '';

    const abuseResult   = _results.find(r => r.source === 'AbuseIPDB'  && r.type === 'ip_abuse_report');
    const gnResult      = _results.find(r => r.source === 'GreyNoise'  && r.type === 'ip_reputation');
    const shodanFree    = _results.find(r => r.source === 'ShodanFree' && r.type === 'shodan_free_host');
    const abusechUrl    = _results.find(r => r.source === 'AbuseCH'    && r.type === 'urlhaus_host');
    const abusechTf     = _results.find(r => r.source === 'AbuseCH'    && r.type === 'threatfox_iocs');
    const vtSummary     = _results.find(r => r.source === 'VTDeep'     && r.type === 'analysis_summary');

    const hasAny = abuseResult || gnResult || shodanFree || abusechUrl || abusechTf || vtSummary;
    if (hasAny) {
      // Compute overall risk level
      let riskScore = 0;
      let riskFactors = [];

      if (abuseResult?.data) {
        const s = abuseResult.data.abuseScore || 0;
        riskScore += Math.round(s * 0.4);
        if (s >= 80) riskFactors.push({ label: `AbuseIPDB ${s}%`, sev: 'critical' });
        else if (s >= 50) riskFactors.push({ label: `AbuseIPDB ${s}%`, sev: 'high' });
        else if (s > 0) riskFactors.push({ label: `AbuseIPDB ${s}%`, sev: 'medium' });
        else riskFactors.push({ label: 'AbuseIPDB: Clean', sev: 'clean' });
        if (abuseResult.data.isTor) { riskScore += 15; riskFactors.push({ label: 'Tor Exit Node', sev: 'high' }); }
      }

      if (gnResult?.data) {
        const cls = gnResult.data.classification || 'unknown';
        if (cls === 'malicious') { riskScore += 35; riskFactors.push({ label: 'GreyNoise: Malicious', sev: 'critical' }); }
        else if (gnResult.data.noise) { riskScore += 20; riskFactors.push({ label: 'GreyNoise: Noisy Scanner', sev: 'high' }); }
        else if (cls === 'benign') riskFactors.push({ label: 'GreyNoise: Benign', sev: 'clean' });
        else riskFactors.push({ label: 'GreyNoise: Unknown', sev: 'info' });
      }

      if (abusechUrl?.data) { riskScore += 35; riskFactors.push({ label: `URLhaus: ${abusechUrl.data.urlCount || 0} malicious URLs`, sev: 'critical' }); }
      if (abusechTf?.data)  { riskScore += 25; riskFactors.push({ label: `ThreatFox: ${abusechTf.data.totalIOCs || 0} IOCs`, sev: 'critical' }); }

      if (vtSummary?.data) {
        const mal = vtSummary.data.malicious || 0;
        const sus = vtSummary.data.suspicious || 0;
        if (mal >= 5) { riskScore += 30; riskFactors.push({ label: `VirusTotal: ${mal} malicious`, sev: 'critical' }); }
        else if (mal > 0) { riskScore += 15; riskFactors.push({ label: `VirusTotal: ${mal} detections`, sev: 'high' }); }
        else if (sus > 0) { riskScore += 8; riskFactors.push({ label: `VirusTotal: ${sus} suspicious`, sev: 'medium' }); }
        else riskFactors.push({ label: 'VirusTotal: Clean', sev: 'clean' });
      }

      if (shodanFree?.data) {
        const ports = (shodanFree.data.ports || []).length;
        const vulns = (shodanFree.data.vulns || []).length;
        if (vulns > 0) { riskScore += 20; riskFactors.push({ label: `Shodan: ${vulns} CVE(s)`, sev: 'high' }); }
        if (ports > 10) { riskScore += 5; riskFactors.push({ label: `Shodan: ${ports} open ports`, sev: 'medium' }); }
        else if (ports > 0) riskFactors.push({ label: `Shodan: ${ports} open ports`, sev: 'info' });
      }

      riskScore = Math.min(100, riskScore);

      let riskLevel, riskColor, riskBg, riskLabel;
      if (riskScore >= 70) { riskLevel = 'CRITICAL'; riskColor = '#ef4444'; riskBg = 'rgba(239,68,68,0.08)'; riskLabel = 'High Risk IP'; }
      else if (riskScore >= 40) { riskLevel = 'HIGH'; riskColor = '#f97316'; riskBg = 'rgba(249,115,22,0.08)'; riskLabel = 'Suspicious IP'; }
      else if (riskScore >= 15) { riskLevel = 'MEDIUM'; riskColor = '#eab308'; riskBg = 'rgba(234,179,8,0.08)'; riskLabel = 'Low Risk IP'; }
      else { riskLevel = 'CLEAN'; riskColor = '#22c55e'; riskBg = 'rgba(34,197,94,0.08)'; riskLabel = 'Clean IP'; }

      const sevClass = { critical: 'critical', high: 'high', medium: 'medium', clean: 'info', info: '' };
      const sevIcon  = { critical: '🔴', high: '🟠', medium: '🟡', clean: '✅', info: '⚪' };

      html += `<div class="ip-rep-card" style="background:${riskBg};border:1px solid ${riskColor}44;border-radius:12px;padding:20px;margin-bottom:20px">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:12px">
          <div>
            <div style="font-size:16px;font-weight:700;color:var(--text-primary)">🛡 Unified IP Reputation</div>
            ${abuseResult ? `<div style="font-size:12px;color:var(--text-muted);margin-top:2px;font-family:var(--font-mono)">${esc(abuseResult.data.ip)}</div>` : ''}
          </div>
          <div style="text-align:center">
            <div style="font-size:36px;font-weight:800;color:${riskColor};line-height:1">${riskScore}</div>
            <div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px">Risk Score</div>
          </div>
          <div>
            <span class="severity-badge ${riskLevel.toLowerCase()}" style="font-size:14px;padding:6px 14px">${riskLevel}</span>
            <div style="font-size:11px;color:var(--text-muted);margin-top:4px;text-align:center">${esc(riskLabel)}</div>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px;margin-bottom:16px">
          ${riskFactors.map(f => `
            <div style="display:flex;align-items:center;gap:6px;background:var(--surface-2);border-radius:6px;padding:6px 10px;font-size:12px">
              <span>${sevIcon[f.sev] || '⚪'}</span>
              <span style="color:var(--text-secondary)">${esc(f.label)}</span>
            </div>`).join('')}
        </div>

        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:8px;border-top:1px solid var(--border);padding-top:14px">
          ${abuseResult ? `
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">Country</div>
              <div style="color:var(--text-primary)">${esc(abuseResult.data.countryName || abuseResult.data.countryCode || 'N/A')}</div>
            </div>
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">ISP</div>
              <div style="color:var(--text-primary)">${esc(abuseResult.data.isp || 'N/A')}</div>
            </div>
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">Usage Type</div>
              <div style="color:var(--text-primary)">${esc(abuseResult.data.usageType || 'N/A')}</div>
            </div>
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">Total Reports</div>
              <div style="color:var(--text-primary)">${abuseResult.data.totalReports} (${abuseResult.data.numDistinctUsers} users)</div>
            </div>
            ${abuseResult.data.lastReportedAt ? `<div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">Last Reported</div>
              <div style="color:var(--text-primary)">${esc(abuseResult.data.lastReportedAt.substring(0, 10))}</div>
            </div>` : ''}` : ''}
          ${gnResult ? `
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">GreyNoise</div>
              <div style="color:var(--text-primary)">${esc(gnResult.data.classification || 'N/A')} ${gnResult.data.noise ? '(scanning)' : ''}</div>
            </div>` : ''}
          ${shodanFree ? `
            <div style="font-size:12px">
              <div style="color:var(--text-muted);margin-bottom:2px">Open Ports</div>
              <div style="color:var(--text-primary)">${(shodanFree.data.ports || []).join(', ') || 'None'}</div>
            </div>` : ''}
        </div>

        ${abuseResult ? `<div style="margin-top:12px"><a href="${esc(abuseResult.data.link)}" target="_blank" class="breach-link">🔗 View on AbuseIPDB</a></div>` : ''}
      </div>`;
    }

    html += '<div class="infra-grid">';

    const whois = session.results.find(r => r.type === 'domain_registration');
    if (whois) {
      const d = whois.data;
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">📝</span> WHOIS Registration</div>
        <div class="result-field"><span class="field-label">Domain</span><span class="field-value">${esc(d.domain)}</span></div>
        <div class="result-field"><span class="field-label">Registrar</span><span class="field-value">${esc(d.registrar)}</span></div>
        <div class="result-field"><span class="field-label">Created</span><span class="field-value">${esc(d.creationDate)}</span></div>
        <div class="result-field"><span class="field-label">Expires</span><span class="field-value">${esc(d.expirationDate)}</span></div>
        <div class="result-field"><span class="field-label">Updated</span><span class="field-value">${esc(d.updatedDate || 'N/A')}</span></div>
        ${d.nameServers ? `<div class="result-field"><span class="field-label">Name Servers</span><span class="field-value">${esc(Array.isArray(d.nameServers) ? d.nameServers.join(', ') : d.nameServers)}</span></div>` : ''}
      </div>`;
    }

    // DNS
    const dnsResults = session.results.filter(r => r.type === 'dns_records' || r.type === 'dns_resolution' || r.type === 'mx_records');
    dnsResults.forEach(r => {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🌐</span> DNS Records</div>`;
      if (r.data.records) {
        Object.entries(r.data.records).forEach(([type, recs]) => {
          if (recs && recs.length) {
            html += `<div class="result-field"><span class="field-label">${esc(type)}</span><span class="field-value">${recs.map(rec => {
              if (typeof rec === 'object') {
                if ('exchange' in rec || 'host' in rec) { const mx = rec.exchange || rec.host || ''; return esc(mx ? (rec.priority != null ? `${mx} (priority: ${rec.priority})` : mx) : '(null MX — no mail server)'); }
                if (rec.name && rec.port != null) return esc(`${rec.name}:${rec.port}` + (rec.priority != null ? ` (pri: ${rec.priority})` : ''));
                return esc(rec.address || rec.value || JSON.stringify(rec));
              }
              return esc(String(rec));
            }).join('<br>')}</span></div>`;
          }
        });
      }
      html += '</div>';
    });

    const techResult = session.results.find(r => r.type === 'technology_stack');
    if (techResult) html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🔧</span> Technology Stack (${techResult.data.technologiesDetected})</div><div class="tech-tags">${(techResult.data.technologies || []).map(t => `<span class="tech-tag">${esc(t.name)}${t.version ? ' ' + t.version : ''}</span>`).join('')}</div></div>`;

    const secResult = session.results.find(r => r.type === 'security_headers');
    if (secResult) {
      const gc = secResult.data.grade.toLowerCase().replace('+', '');
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🛡</span> Security Headers</div><div class="security-grade grade-${gc}">${esc(secResult.data.grade)}</div><div style="text-align:center;margin-bottom:12px;font-size:12px;color:var(--text-muted)">Score: ${secResult.data.securityScore}/100</div>${Object.entries(secResult.data.headers).map(([n, i]) => `<div class="header-check"><span>${esc(n)}</span><span class="${i.present ? 'header-present' : 'header-missing'}">${i.present ? '✅' : '❌'}</span></div>`).join('')}</div>`;
    }

    // Shodan
    session.results.filter(r => r.source === 'Shodan' && r.type === 'host_scan').forEach(h => {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🔍</span> Shodan: ${esc(h.data.ip)} <button class="pivot-btn" onclick="pivotSearch('${esc(h.data.ip)}','ip')" title="Scan this IP">↗</button></div>
        <div class="result-field"><span class="field-label">Ports</span><span class="field-value">${(h.data.ports || []).join(', ') || 'N/A'}</span></div>
        <div class="result-field"><span class="field-label">OS</span><span class="field-value">${esc(h.data.os || 'Unknown')}</span></div>
        <div class="result-field"><span class="field-label">Organization</span><span class="field-value">${esc(h.data.organization || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">Services</span><span class="field-value">${h.data.totalServices || 'N/A'}</span></div>
        ${h.data.vulns && h.data.vulns.length ? `<div style="margin-top:8px"><span class="severity-badge critical">🚨 ${h.data.vulns.length} CVEs: ${h.data.vulns.slice(0, 5).join(', ')}</span></div>` : ''}
        <a href="${h.data.link}" target="_blank" class="breach-link" style="margin-top:8px;display:inline-block">🔗 View on Shodan</a></div>`;
    });

    // Censys
    session.results.filter(r => r.source === 'Censys' && r.type === 'exposed_host').forEach(h => {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🔎</span> Censys: ${esc(h.data.ip)} <button class="pivot-btn" onclick="pivotSearch('${esc(h.data.ip)}','ip')" title="Scan this IP">↗</button></div>
        <div class="result-field"><span class="field-label">Location</span><span class="field-value">${esc(h.data.location || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">OS</span><span class="field-value">${esc(h.data.operatingSystem || 'N/A')}</span></div>
        ${(h.data.services || []).map(s => `<div class="result-field"><span class="field-label">Port ${s.port}</span><span class="field-value">${esc(s.serviceName)} (${s.transportProtocol || 'TCP'})</span></div>`).join('')}
        <a href="${h.data.link}" target="_blank" class="breach-link" style="margin-top:8px;display:inline-block">🔗 View on Censys</a></div>`;
    });

    // IP Geo
    session.results.filter(r => r.type === 'geolocation').forEach(g => {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">📍</span> IP: ${esc(g.data.ip)} <button class="pivot-btn" onclick="pivotSearch('${esc(g.data.ip)}','ip')" title="Scan this IP">↗</button></div>
        <div class="result-field"><span class="field-label">Country</span><span class="field-value">${esc(g.data.country || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">City</span><span class="field-value">${esc(g.data.city || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">ISP</span><span class="field-value">${esc(g.data.isp || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">ASN</span><span class="field-value">${esc(g.data.asn || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">Organization</span><span class="field-value">${esc(g.data.org || 'N/A')}</span></div></div>`;
    });

    // Certificate Transparency
    const certSummary = session.results.find(r => r.source === 'CertTransparency' && r.type === 'cert_summary');
    const interestingSubs = session.results.find(r => r.source === 'CertTransparency' && r.type === 'interesting_subdomains');
    if (certSummary) {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">📜</span> Certificate Transparency</div>
        <div class="result-field"><span class="field-label">Total Certificates</span><span class="field-value">${certSummary.data.totalCertificates}</span></div>
        <div class="result-field"><span class="field-label">Unique Subdomains</span><span class="field-value">${certSummary.data.uniqueSubdomains}</span></div>
        <div class="result-field"><span class="field-label">Oldest Cert</span><span class="field-value">${esc(certSummary.data.oldestCert || 'N/A')}</span></div>
        <div class="result-field"><span class="field-label">Newest Cert</span><span class="field-value">${esc(certSummary.data.newestCert || 'N/A')}</span></div>
        ${certSummary.data.certificateAuthorities ? `<div class="result-field"><span class="field-label">CAs</span><span class="field-value">${certSummary.data.certificateAuthorities.join(', ')}</span></div>` : ''}
        ${certSummary.data.link ? `<a href="${certSummary.data.link}" target="_blank" class="breach-link">🔗 View on crt.sh</a>` : ''}
      </div>`;
    }
    if (interestingSubs) {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">⚠️</span> Interesting Subdomains (${interestingSubs.data.count})</div>
        <div class="breach-description" style="margin-bottom:8px">${esc(interestingSubs.data.note || '')}</div>
        <div class="subdomain-list">${interestingSubs.data.subdomains.map(s => `<div class="subdomain-item" style="color:#f87171"><span>${esc(s)}</span> <button class="pivot-btn" onclick="pivotSearch('${esc(s)}','domain')" title="Scan this subdomain">↗</button></div>`).join('')}</div>
      </div>`;
    }

    // Subdomains
    const subs = session.summary.subdomains;
    // Merge cert subdomains if available
    const certSubs = certSummary ? (certSummary.data.subdomainList || []) : [];
    const allSubs = [...new Set([...subs, ...certSubs])].sort();
    if (allSubs.length) html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🕸</span> All Subdomains (${allSubs.length})</div><div class="subdomain-list">${allSubs.slice(0, 150).map(s => `<div class="subdomain-item"><span>${esc(s)}</span> <button class="pivot-btn" onclick="pivotSearch('${esc(s)}','domain')" title="Scan this subdomain">↗</button></div>`).join('')}</div></div>`;

    // CVEMap - Vulnerability Findings
    const cveSummary = session.results.find(r => r.source === 'CVEMap' && r.type === 'cve_summary');
    const cveFindings = session.results.filter(r => r.source === 'CVEMap' && r.type === 'cve_findings');
    const kevAlert = session.results.find(r => r.source === 'CVEMap' && r.type === 'kev_alert');

    if (cveSummary || cveFindings.length) {
      html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">🛡</span> CVEMap — Vulnerability Analysis</div>`;
      if (cveSummary) {
        html += `<div class="result-field"><span class="field-label">Total CVEs Found</span><span class="field-value">${cveSummary.data.totalVulnerabilities}</span></div>
          <div class="result-field"><span class="field-label">🔴 Critical</span><span class="field-value" style="color:#ef4444">${cveSummary.data.critical}</span></div>
          <div class="result-field"><span class="field-label">🟠 High</span><span class="field-value" style="color:#f97316">${cveSummary.data.high}</span></div>
          <div class="result-field"><span class="field-label">🟡 Medium</span><span class="field-value" style="color:#eab308">${cveSummary.data.medium}</span></div>
          <div class="result-field"><span class="field-label">🟢 Low</span><span class="field-value" style="color:#22c55e">${cveSummary.data.low}</span></div>`;
      }
      if (kevAlert) {
        html += `<div class="breach-card severity-critical" style="margin:12px 0">
          <div class="breach-card-header"><span class="breach-name">🚨 CISA Known Exploited Vulnerabilities</span><span class="severity-badge critical">CRITICAL</span></div>
          <div class="breach-description">${esc(kevAlert.data.message)}</div>`;
        kevAlert.data.vulnerabilities.forEach(v => {
          html += `<div class="result-field"><span class="field-label">${esc(v.cveId)}</span><span class="field-value">${esc(v.name || v.shortDescription || '').substring(0, 150)}</span></div>`;
        });
        html += `</div>`;
      }
      // Show individual CVEs
      cveFindings.forEach(cf => {
        html += `<div style="margin-top:12px"><strong style="font-size:13px;color:var(--text-secondary)">🔧 ${esc(cf.data.technology)}</strong></div>`;
        cf.data.cves.forEach(cve => {
          const sevColor = cve.severity === 'CRITICAL' ? '#ef4444' : cve.severity === 'HIGH' ? '#f97316' : cve.severity === 'MEDIUM' ? '#eab308' : '#22c55e';
          html += `<div class="entity-card">
            <div class="entity-info">
              <div class="entity-value" style="font-family:monospace;font-size:13px">${esc(cve.id)}</div>
              <div class="entity-meta" style="white-space:normal;line-height:1.4">${esc(cve.description)}</div>
              <div class="entity-meta" style="opacity:0.7;margin-top:8px">
                <span class="data-class-tag" style="background:${sevColor}22;color:${sevColor};border-color:${sevColor}44">CVSS ${cve.cvss}</span>
                <span class="data-class-tag">${esc(cve.severity)}</span>
                <span class="data-class-tag">${esc(cve.published?.substring(0, 10) || 'N/A')}</span>
              </div>
            </div>
            <div class="entity-actions"><button class="entity-action-btn" onclick="window.open('${cve.link}','_blank')">🔗</button></div>
          </div>`;
        });
      });
      html += `</div>`;
      html += `</div>`;
    }

    const portScanSummary = session.results.find(r => r.source === 'NmapScan' && r.type === 'port_scan_summary');
    const portScanResults = session.results.filter(r => r.source === 'NmapScan' && (r.type === 'port_scan' || r.type === 'service_detection'));

    if (portScanSummary || portScanResults.length) {
      html += '</div>'; // close infra-grid temporarily

      const scanData = portScanSummary ? portScanSummary.data : (portScanResults[0] ? portScanResults[0].data : null);
      const allPorts = portScanResults.flatMap(r => r.data.openPorts || []);

      html += `<div class="port-scan-section">
        <div class="port-scan-section-title">
          <span>🔌 Port Scan & Service Detection</span>
          ${scanData ? `<span class="data-class-tag">${esc(scanData.scanMethod || 'tcp_connect')}</span>` : ''}
          ${scanData && scanData.ip ? `<span style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted)">${esc(scanData.ip)}</span>` : ''}
        </div>`;

      if (scanData) {
        const critPorts = allPorts.filter(p => p.severity === 'CRITICAL').length;
        const highPorts = allPorts.filter(p => p.severity === 'HIGH').length;
        html += `<div class="port-scan-stats">
          <div class="port-scan-stat"><div class="port-scan-stat-value">${allPorts.length || scanData.totalOpenPorts || 0}</div><div class="port-scan-stat-label">Open Ports</div></div>
          ${critPorts ? `<div class="port-scan-stat" style="border-color:rgba(239,68,68,0.3)"><div class="port-scan-stat-value" style="color:#ef4444">${critPorts}</div><div class="port-scan-stat-label">Critical</div></div>` : ''}
          ${highPorts ? `<div class="port-scan-stat" style="border-color:rgba(249,115,22,0.3)"><div class="port-scan-stat-value" style="color:#fb923c">${highPorts}</div><div class="port-scan-stat-label">High Risk</div></div>` : ''}
          ${scanData.os ? `<div class="port-scan-stat"><div class="port-scan-stat-value" style="font-size:12px">${esc(scanData.os.name || scanData.os || 'Unknown')}</div><div class="port-scan-stat-label">OS</div></div>` : ''}
        </div>`;
      }

      // Group ports by severity
      const portsBySev = { CRITICAL: [], HIGH: [], MEDIUM: [], LOW: [], INFO: [] };
      allPorts.forEach(p => { (portsBySev[p.severity] || portsBySev.INFO).push(p); });

      const sevColors = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e', INFO: '#94a3b8' };

      Object.entries(portsBySev).forEach(([sev, ports]) => {
        if (!ports.length) return;
        html += `<div style="margin-bottom:16px">
          <div style="font-size:12px;font-weight:600;color:${sevColors[sev]};margin-bottom:8px;display:flex;align-items:center;gap:8px">
            <span class="severity-badge ${sev.toLowerCase()}">${sev}</span>
            <span style="color:var(--text-muted)">${ports.length} port(s)</span>
          </div>
          <div class="port-scan-grid">`;

        ports.forEach(p => {
          html += `<div class="port-card" style="border-left:3px solid ${sevColors[sev]}">
            <div class="port-card-header">
              <span class="port-number">${p.port}</span>
              <span class="port-service">${esc(p.service || 'unknown')}</span>
              <span class="severity-badge ${sev.toLowerCase()}" style="font-size:9px">${sev}</span>
            </div>
            ${p.version ? `<div class="port-version">${esc(p.version)}</div>` : ''}
            ${p.risk ? `<div style="font-size:11px;color:${sevColors[sev]};margin-top:4px">${esc(p.risk)}</div>` : ''}
            ${p.banner ? `<div class="port-banner">${esc(p.banner.substring(0, 120))}</div>` : ''}
            ${p.httpTitle ? `<div style="font-size:11px;color:var(--text-secondary);margin-top:4px">📄 ${esc(p.httpTitle)}</div>` : ''}
          </div>`;
        });

        html += `</div></div>`;
      });

      // Scan notes / errors if any
      if (portScanSummary && portScanSummary.data.notes) {
        html += `<div style="font-size:11px;color:var(--text-muted);margin-top:8px">${esc(portScanSummary.data.notes)}</div>`;
      }

      html += `</div>`;
      html += '<div class="infra-grid">'; // reopen infra-grid
    }

    const wafSummary = session.results.find(r => r.source === 'WAFDetect' && r.type === 'waf_summary');
    const wafDetection = session.results.find(r => r.source === 'WAFDetect' && r.type === 'waf_detection');

    if (wafSummary || wafDetection) {
      const wd = wafDetection ? wafDetection.data : (wafSummary ? wafSummary.data : null);
      if (wd) {
        if (wd.wafDetected) {
          html += `<div class="infra-card" style="border-color:rgba(139,92,246,0.3)">
            <div class="infra-card-title"><span class="icon">🛡</span> WAF / CDN Detection</div>
            <div class="waf-card">
              <div class="waf-card-header">
                <span class="waf-name">${esc(wd.wafName || 'Unknown WAF')}</span>
                ${wd.wafType ? `<span class="waf-type-badge">${esc(wd.wafType)}</span>` : ''}
              </div>
              ${wd.detectionMethod ? `<div class="result-field"><span class="field-label">Detection</span><span class="field-value">${esc(Array.isArray(wd.detectionMethod) ? wd.detectionMethod.join(', ') : wd.detectionMethod)}</span></div>` : ''}
              ${wd.headersFound && wd.headersFound.length ? `<div class="result-field"><span class="field-label">Headers Found</span><span class="field-value"><div class="chip-list">${wd.headersFound.map(h => `<span class="chip-tag">${esc(h)}</span>`).join('')}</div></span></div>` : ''}
              ${wd.blockingBehavior ? `<div class="result-field"><span class="field-label">Active Blocking</span><span class="field-value">${wd.blockingBehavior.blocked ? '<span class="severity-badge critical">YES — WAF is blocking probes</span>' : '<span style="color:#4ade80">No active blocking detected</span>'}</span></div>` : ''}
              ${wd.bypassDifficulty ? `<div class="result-field"><span class="field-label">Bypass Difficulty</span><span class="field-value">${esc(wd.bypassDifficulty)}</span></div>` : ''}
              ${wd.riskInfo ? `<div style="font-size:11px;color:var(--text-muted);margin-top:8px">${esc(wd.riskInfo)}</div>` : ''}
            </div>
          </div>`;
        } else {
          html += `<div class="infra-card">
            <div class="infra-card-title"><span class="icon">🛡</span> WAF / CDN Detection</div>
            <div class="waf-not-detected">✅ No WAF detected — direct connection to origin server</div>
          </div>`;
        }
      }
    }

    if (abuseResult && abuseResult.data.recentReports && abuseResult.data.recentReports.length) {
      const d = abuseResult.data;
      const scoreColor = d.abuseScore >= 80 ? '#ef4444' : d.abuseScore >= 50 ? '#f97316' : d.abuseScore >= 20 ? '#eab308' : '#22c55e';
      html += `<div class="infra-card" style="border-color:${scoreColor}44">
        <div class="infra-card-title"><span class="icon">🚨</span> AbuseIPDB — Recent Reports</div>
        <div class="result-field"><span class="field-label">Abuse Score</span><span class="field-value" style="color:${scoreColor};font-weight:700">${d.abuseScore}%</span></div>
        <div class="result-field"><span class="field-label">Total Reports</span><span class="field-value">${d.totalReports} from ${d.numDistinctUsers} users</span></div>
        ${d.lastReportedAt ? `<div class="result-field"><span class="field-label">Last Reported</span><span class="field-value">${esc(d.lastReportedAt.substring(0,10))}</span></div>` : ''}
        ${d.isTor ? `<div style="margin:8px 0"><span class="severity-badge high">🧅 Tor Exit Node</span></div>` : ''}
        <div style="margin-top:12px;font-size:12px;font-weight:600;color:var(--text-muted);margin-bottom:6px">Recent Reports:</div>
        ${d.recentReports.map(r => `
          <div style="background:var(--surface-2);border-radius:6px;padding:8px;margin-bottom:6px;font-size:12px">
            <div style="color:var(--text-muted);margin-bottom:4px">${esc(r.reportedAt ? r.reportedAt.substring(0,10) : 'N/A')} — ${esc(r.countryCode || '?')}</div>
            ${r.comment ? `<div style="color:var(--text-secondary)">${esc(r.comment)}</div>` : ''}
          </div>`).join('')}
        <a href="${esc(d.link)}" target="_blank" class="breach-link" style="margin-top:8px;display:inline-block">🔗 View on AbuseIPDB</a>
      </div>`;
    }

    const httpxProbes   = session.results.filter(r => r.source === 'HTTPX' && r.type === 'httpx_probe');
    const httpxSummary  = session.results.find(r => r.source === 'HTTPX' && r.type === 'httpx_summary');

    if (httpxProbes.length > 0 || httpxSummary) {
      html += `<div class="infra-card" style="grid-column:1/-1">
        <div class="infra-card-title"><span class="icon">🌐</span> HTTPX — Live Host Probe</div>`;
      if (httpxSummary) {
        const hs = httpxSummary.data;
        html += `<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px;font-size:12px">
          <span style="color:var(--text-secondary)">✅ Alive: <strong>${hs.totalAlive}</strong></span>
          <span style="color:var(--accent-amber)">🔑 Login panels: <strong>${hs.loginPanels}</strong></span>
          <span style="color:#60a5fa">⚡ APIs: <strong>${hs.apiEndpoints}</strong></span>
          <span style="color:#f87171">⚠️ Sensitive: <strong>${hs.sensitiveHosts}</strong></span>
        </div>`;
      }
      httpxProbes.forEach(r => {
        const d = r.data;
        const sevColor = d.isSensitive ? '#ef4444' : d.isLogin ? '#f97316' : d.isApi ? '#60a5fa' : '#22c55e';
        const badge = d.isSensitive ? '<span class="severity-badge high">SENSITIVE</span>'
          : d.isLogin ? '<span class="severity-badge medium">LOGIN</span>'
          : d.isApi   ? '<span class="severity-badge info" style="background:#1e40af22;color:#60a5fa;border-color:#1e40af44">API</span>'
          : '';
        html += `<div class="entity-card" style="margin-bottom:6px;border-left:3px solid ${sevColor}">
          <div class="entity-info" style="overflow:hidden">
            <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all">
              <a href="${esc(d.url)}" target="_blank" style="color:var(--accent)">${esc(d.url)}</a> ${badge}
            </div>
            <div style="display:flex;gap:12px;font-size:11px;color:var(--text-muted);margin-top:4px;flex-wrap:wrap">
              ${d.statusCode ? `<span style="color:${d.statusCode < 300 ? '#22c55e' : d.statusCode < 400 ? '#60a5fa' : '#f97316'}">HTTP ${d.statusCode}</span>` : ''}
              ${d.title ? `<span>${esc(d.title.substring(0, 60))}</span>` : ''}
              ${d.ip ? `<span>IP: ${esc(d.ip)}</span>` : ''}
              ${d.contentLength ? `<span>${Math.round(d.contentLength / 1024)}kb</span>` : ''}
            </div>
            ${d.technologies && d.technologies.length ? `<div style="margin-top:4px"><div class="chip-list">${d.technologies.slice(0,8).map(t => `<span class="chip-tag">${esc(typeof t === 'string' ? t : t.name || '')}</span>`).join('')}</div></div>` : ''}
          </div>
          <div class="entity-actions">
            <button class="entity-action-btn" onclick="window.open('${esc(d.url)}','_blank')">🔗</button>
          </div>
        </div>`;
      });
      html += `</div>`;
    }

    const katanaSensitive = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_sensitive');
    const katanaLogin     = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_login');
    const katanaApi       = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_api');
    const katanaForms     = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_form');
    const katanaUrls      = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_url');
    const katanaSummary   = session.results.find(r => r.source === 'Katana' && r.type === 'katana_summary');
    const katanaAll       = [...katanaSensitive, ...katanaLogin, ...katanaApi, ...katanaForms, ...katanaUrls];

    if (katanaAll.length > 0 || katanaSummary) {
      html += `<div class="infra-card" style="grid-column:1/-1">
        <div class="infra-card-title"><span class="icon">🕷</span> Katana — Web Crawl Results</div>`;
      if (katanaSummary) {
        const ks = katanaSummary.data;
        html += `<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px;font-size:12px">
          <span style="color:var(--text-secondary)">🔗 URLs: <strong>${ks.totalUrls}</strong></span>
          <span style="color:#f97316">🔑 Login pages: <strong>${ks.loginPages}</strong></span>
          <span style="color:#60a5fa">⚡ API endpoints: <strong>${ks.apiEndpoints}</strong></span>
          <span style="color:#ef4444">⚠️ Sensitive: <strong>${ks.sensitiveFiles}</strong></span>
          <span style="color:#a78bfa">📝 Forms: <strong>${ks.forms}</strong></span>
        </div>`;
      }
      const katanaGroups = [
        { label: 'Sensitive Files', color: '#ef4444', items: katanaSensitive },
        { label: 'Login Pages',     color: '#f97316', items: katanaLogin },
        { label: 'API Endpoints',   color: '#60a5fa', items: katanaApi },
        { label: 'Forms',           color: '#a78bfa', items: katanaForms },
        { label: 'Other URLs',      color: '#94a3b8', items: katanaUrls.slice(0, 50) },
      ].filter(g => g.items.length > 0);

      katanaGroups.forEach(g => {
        html += `<div style="margin-bottom:12px">
          <div style="font-size:11px;font-weight:600;color:${g.color};margin-bottom:6px;letter-spacing:.04em">${esc(g.label)} (${g.items.length})</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:4px">`;
        g.items.forEach(r => {
          html += `<div style="background:var(--surface-2);border-radius:6px;padding:6px 10px;font-family:monospace;font-size:11px;word-break:break-all;border-left:2px solid ${g.color}">
            <a href="${esc(r.data.url)}" target="_blank" style="color:var(--text-secondary);text-decoration:none;hover:color:var(--accent)">${esc(r.data.url)}</a>
          </div>`;
        });
        html += `</div></div>`;
      });
      html += `</div>`;
    }

    const cloudEnumResults = session.results.filter(r => r.source === 'CloudEnum' && (r.type === 'cloud_bucket_public' || r.type === 'cloud_bucket_private'));
    if (cloudEnumResults.length > 0) {
      html += `<div class="infra-card" style="grid-column:1/-1;border-color:rgba(14,165,233,0.3)">
        <div class="infra-card-title"><span class="icon">☁️</span> CloudEnum — Cloud Storage Discovery</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:8px">`;
      cloudEnumResults.forEach(r => {
        const d = r.data;
        const isPublic = r.type === 'cloud_bucket_public';
        const sevColor = isPublic ? '#ef4444' : '#64748b';
        const badge = isPublic ? '<span class="severity-badge critical">OPEN BUCKET</span>' : '<span class="severity-badge info">EXISTS (PRIVATE)</span>';
        const provIcon = d.provider === 'AWS S3' ? '🔶' : d.provider === 'Azure Blob' ? '🔷' : '🟩';
        html += `<div class="entity-card" style="margin-bottom:0;border-left:3px solid ${sevColor}">
          <div class="entity-info" style="overflow:hidden">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
              <span style="font-size:12px">${provIcon} <strong>${esc(d.provider)}</strong></span>
              ${badge}
            </div>
            <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all">
              <a href="${esc(d.url)}" target="_blank" style="color:var(--accent-cyan)">${esc(d.url)}</a>
            </div>
            ${d.warning ? `<div class="entity-meta" style="margin-top:4px;color:${sevColor}">${esc(d.warning)}</div>` : ''}
          </div>
          <div class="entity-actions">
            <button class="entity-action-btn" onclick="window.open('${esc(d.url)}','_blank')">🔗</button>
          </div>
        </div>`;
      });
      html += `</div></div>`;
    }

    const screenshotResults = session.results.filter(r => r.source === 'WebScreenshot' && r.type === 'screenshot');
    if (screenshotResults.length > 0) {
      html += `<div class="infra-card" style="grid-column:1/-1;border-color:rgba(236,72,153,0.3)">
        <div class="infra-card-title"><span class="icon">📸</span> WebScreenshot — Visual Reconnaissance</div>
        <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:center">`;
      screenshotResults.forEach(r => {
        const d = r.data;
        html += `<div style="background:var(--surface-2);border-radius:8px;overflow:hidden;border:1px solid var(--border);width:280px;display:flex;flex-direction:column">
          <div style="padding:8px;font-family:monospace;font-size:11px;word-break:break-all;border-bottom:1px solid var(--border);background:var(--surface)">
            <a href="${esc(d.url)}" target="_blank" style="color:var(--text-secondary);text-decoration:none">${esc(d.url)}</a>
          </div>
          <div style="flex:1;background:#000;display:flex;align-items:center;justify-content:center;position:relative;group">
            <a href="${esc(d.screenshotUrl)}" target="_blank" style="display:block;width:100%">
              <img src="${esc(d.screenshotUrl)}" style="width:100%;height:auto;display:block;opacity:0.9;transition:opacity 0.2s" onload="this.style.opacity=1" onerror="this.src='data:image/svg+xml;utf8,<svg xmlns=\\'http://www.w3.org/2000/svg\\' width=\\'280\\' height=\\'180\\'><rect width=\\'100%\\' height=\\'100%\\' fill=\\'%23111\\'/><text x=\\'50%\\' y=\\'50%\\' fill=\\'%23555\\' font-family=\\'monospace\\' font-size=\\'12\\' text-anchor=\\'middle\\'>Failed to load image</text></svg>'">
            </a>
          </div>
          ${d.title ? `<div style="padding:6px 8px;font-size:11px;color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(d.title)}</div>` : ''}
        </div>`;
      });
      html += `</div></div>`;
    }

    const gitExposures = session.results.filter(r => r.source === 'SecretScanner' && r.type === 'git_exposure');
    const leakedSecrets = session.results.filter(r => r.source === 'SecretScanner' && r.type === 'leaked_secret');
    
    if (gitExposures.length > 0 || leakedSecrets.length > 0) {
      html += `<div class="infra-card" style="grid-column:1/-1;border-color:rgba(239,68,68,0.5);background:rgba(239,68,68,0.02)">
        <div class="infra-card-title"><span class="icon">🔑</span> SecretScanner — Exposed Secrets & Git Folders</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(350px,1fr));gap:8px">`;
        
      gitExposures.forEach(r => {
        html += `<div class="entity-card" style="margin-bottom:0;border-left:3px solid #ef4444;background:rgba(239,68,68,0.05)">
          <div class="entity-info" style="overflow:hidden">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
              <span class="severity-badge critical">CRITICAL: .GIT EXPOSURE</span>
            </div>
            <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all">
              <a href="${esc(r.data.url)}" target="_blank" style="color:#ef4444">${esc(r.data.url)}</a>
            </div>
            <div class="entity-meta" style="margin-top:4px;color:rgba(239,68,68,0.8);font-size:11px">⚠️ Entire source code repository can be downloaded by an attacker!</div>
          </div>
        </div>`;
      });

      leakedSecrets.forEach(r => {
        html += `<div class="entity-card" style="margin-bottom:0;border-left:3px solid #f97316">
          <div class="entity-info" style="overflow:hidden">
            <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px">
              <span class="severity-badge high">LEAKED SECRET</span>
              <span class="chip-tag" style="background:#f9731622;color:#f97316;border-color:#f9731644">${esc(r.data.secretType)}</span>
            </div>
            <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all;color:var(--text-secondary)">
              ${esc(r.data.url)}
            </div>
            <div style="margin-top:6px;padding:6px 8px;background:#000;border-radius:4px;font-family:monospace;font-size:11px;color:#fca5a5;border:1px solid #7f1d1d;word-break:break-all">
              ${esc(r.data.secretPreview)}
            </div>
          </div>
        </div>`;
      });
      html += `</div></div>`;
    }

    html += '</div>';
    pane.innerHTML = html || emptyState('No infrastructure data');
  }

  function renderEnumerationTab(session) {
    const pane = document.getElementById('pane-enumeration');
    const tabBtn = document.getElementById('tab-enumeration');
    if (!pane || !tabBtn) return;
    if (!session.results) session.results = [];
    const bfResults = session.results.filter(r => r.source === 'BruteForce');
    const subfinderResults  = session.results.filter(r => r.source === 'Subfinder' && r.type === 'subdomain_found');
    const subfinderSummary  = session.results.find(r => r.source === 'Subfinder' && r.type === 'subfinder_summary');
    // SubdomainEnum engine results
    const subEnumCT    = session.results.find(r => r.source === 'SubdomainEnum' && r.type === 'cert_transparency');
    const subEnumDNS   = session.results.find(r => r.source === 'SubdomainEnum' && r.type === 'dns_bruteforce');
    const subEnumIPs   = session.results.find(r => r.source === 'SubdomainEnum' && r.type === 'infrastructure_ips');
    // CertTransparency
    const certSummary  = session.results.find(r => r.source === 'CertTransparency' && r.type === 'cert_summary');
    const certInteresting = session.results.find(r => r.source === 'CertTransparency' && r.type === 'interesting_subdomains');
    // HTTPX
    const httpxProbes  = session.results.filter(r => r.source === 'HTTPX' && r.type === 'httpx_probe');
    const httpxSummary = session.results.find(r => r.source === 'HTTPX' && r.type === 'httpx_summary');
    // Katana
    const katanaSensitive = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_sensitive');
    const katanaLogin     = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_login');
    const katanaApi       = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_api');
    const katanaForms     = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_form');
    const katanaUrls      = session.results.filter(r => r.source === 'Katana' && r.type === 'katana_url');
    const katanaSummary   = session.results.find(r => r.source === 'Katana' && r.type === 'katana_summary');
    const katanaAll       = [...katanaSensitive, ...katanaLogin, ...katanaApi, ...katanaForms, ...katanaUrls];
    // PassiveDNS
    const passiveDNS = session.results.filter(r => r.source === 'PassiveDNS' && r.type === 'passive_dns_record');
    // SecretScanner
    const secretResults = session.results.filter(r => r.source === 'SecretScanner');
    // CloudEnum, SubdomainTakeover → owned by Attack Surface tab (not shown here)
    // Wayback Machine
    const waybackResults = session.results.filter(r => r.source === 'Wayback');
    const waybackFindings = waybackResults.filter(r => r.type === 'wayback_finding');
    const waybackSummary = waybackResults.find(r => r.type === 'wayback_summary');
    // NmapScan → owned by Attack Surface tab (not shown here)
    // WebSecurityScanner → owned by Testing tab (not shown here)
    // Web Metadata
    const webScraperResults = session.results.filter(r => r.source === 'WebScraper');
    const metaExtResults = session.results.filter(r => r.source === 'MetaExtractor');
    // URL/Website Analysis
    const urlScanResults = session.results.filter(r => r.source === 'URLScan');
    const webScreenshot = session.results.find(r => r.source === 'WebScreenshot');

    const hasAnything = bfResults.length || subfinderResults.length || subfinderSummary
      || subEnumCT || subEnumDNS || certSummary || certInteresting
      || httpxProbes.length || httpxSummary || katanaAll.length || katanaSummary
      || passiveDNS.length || secretResults.length
      || waybackResults.length
      || webScraperResults.length || metaExtResults.length || urlScanResults.length || webScreenshot;

    if (!hasAnything) {
      tabBtn.style.display = 'none';
      pane.innerHTML = emptyState('No enumeration scanning data found.');
      const badge = tabBtn.querySelector('.tab-badge');
      if (badge) badge.textContent = '0';
      return;
    }

    tabBtn.style.display = 'block';
    let html = '';
    let totalEnumCount = 0;

    if (bfResults.length > 0) {
      const summary = bfResults.find(r => r.type === 'bruteforce_summary');
      const totalFindings = summary ? summary.data.totalFindings : bfResults.reduce((a, r) => a + (r.data?.totalFound || 0), 0);
      const modesRun = summary ? summary.data.modesRun : new Set(bfResults.map(r => r.type)).size;
      totalEnumCount += totalFindings;

      html += `<div class="section-intro">
        <strong>🔨 Brute-Force Enumeration</strong> — ${totalFindings} finding(s) across ${modesRun} scan mode(s)
        <div style="margin-top:6px;display:flex;gap:16px;font-size:11px;color:var(--text-muted)">
          <span>📊 Results: ${bfResults.length}</span>
          <span>🎯 Modes: ${modesRun}</span>
        </div>
      </div>`;

      // Collect all individual findings with metadata
      const allFindings = [];
      bfResults.forEach(r => {
        if (r.type === 'bruteforce_summary') return;
        const type = r.type;
        const d = r.data || {};
        const items = d.paths || d.directories || d.endpoints || d.files || d.routes || d.subdomains || d.vhosts || d.backups || d.archives || d.entries || d.found || [];
        items.forEach(item => {
          const path = item.path || item.subdomain || item.vhost || item.url || (item.endpoint ? `${item.endpoint}${item.id}` : '') || '';
          const status = item.statusCode || item.status || (item.ips ? 200 : 0);
          const severity = item.severity || getSeverity(path, type);
          const baseUrl = d.baseUrl || d.link || `https://${d.domain || ''}`;
          allFindings.push({
            path, status,
            url: item.url || (path.startsWith('http') ? path : baseUrl + path),
            size: item.size, title: item.title, type, severity,
            contentType: item.contentType, waf: item.waf, patterns: item.patterns,
            category: item.category, ips: item.ips, redirect: item.redirect, depth: item.depth,
          });
        });
      });

      // Group by status code range
      const statusGroups = {
        '2xx': { label: '🟢 200 OK — Accessible', color: '#10b981', items: [] },
        '3xx': { label: '🔵 301/302 — Redirects', color: '#3b82f6', items: [] },
        '403': { label: '🟡 403 Forbidden — Interesting!', color: '#eab308', items: [] },
        '4xx': { label: '🟠 Other 4xx', color: '#f97316', items: [] },
        '5xx': { label: '🔴 500+ Server Errors', color: '#ef4444', items: [] },
      };
      allFindings.forEach(f => {
        const s = f.status;
        if (s === 403) statusGroups['403'].items.push(f);
        else if (s >= 200 && s < 300) statusGroups['2xx'].items.push(f);
        else if (s >= 300 && s < 400) statusGroups['3xx'].items.push(f);
        else if (s >= 400 && s < 500) statusGroups['4xx'].items.push(f);
        else statusGroups['5xx'].items.push(f);
      });

      for (const [key, group] of Object.entries(statusGroups)) {
        if (!group.items.length) continue;
        html += `<div class="result-engine-group" style="margin-bottom:16px">
          <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body').classList.toggle('hidden')">
            <span class="source-badge" style="background:${group.color}22;color:${group.color};border-color:${group.color}44">${group.label}</span>
            <span class="result-engine-count">${group.items.length} finding(s)</span>
          </div>
          <div class="enum-group-body">
          <div style="display:grid;grid-template-columns:repeat(auto-fill, minmax(300px, 1fr));gap:8px;padding:12px">`;

        group.items.forEach(f => {
          const sevBadge = f.severity === 'CRITICAL' ? '<span class="severity-badge critical" style="font-size:9px;margin-left:6px">CRITICAL</span>'
            : f.severity === 'HIGH' ? '<span class="severity-badge high" style="font-size:9px;margin-left:6px">HIGH</span>'
              : f.severity === 'MEDIUM' ? '<span class="severity-badge medium" style="font-size:9px;margin-left:6px">MEDIUM</span>' : '';
          const wafBadge = f.waf ? `<span class="severity-badge critical" style="font-size:9px;margin-left:6px;background:var(--accent)">WAF: ${esc(f.waf)}</span>` : '';
          const sizeStr = f.size ? ` (${f.size > 1024 ? Math.round(f.size / 1024) + 'kb' : f.size + 'b'})` : '';
          const catLabels = { admin_panel: '🔐 Admin', debug_endpoint: '🐛 Debug', api_docs: '📖 API Docs', sensitive_file: '🔑 Sensitive', setup_page: '⚙️ Setup', hidden_route: '🕵️ Route' };
          const catBadge = f.category && catLabels[f.category] ? `<span style="font-size:9px;padding:2px 6px;border-radius:6px;background:rgba(168,85,247,0.1);color:#a855f7;border:1px solid rgba(168,85,247,0.2);margin-left:4px">${catLabels[f.category]}</span>` : '';
          const typeLabels = { directory_bruteforce: '📁 Dir', api_bruteforce: '🔌 API', file_bruteforce: '📄 File', backup_bruteforce: '💾 Backup', hidden_route_bruteforce: '🕵️ Route', subdomain_bruteforce: '🌐 Sub', vhost_bruteforce: '🏭 VHost', numeric_id_bruteforce: '🔢 ID', tech_specific_bruteforce: '🔧 Tech' };
          const typeBadge = typeLabels[f.type] ? `<span style="font-size:9px;padding:2px 6px;border-radius:6px;background:rgba(34,211,238,0.08);color:var(--accent-cyan);border:1px solid rgba(34,211,238,0.12)">${typeLabels[f.type]}</span>` : '';
          let patternsHtml = '';
          if (f.patterns && f.patterns.length) patternsHtml = `<div class="entity-meta" style="margin-top:4px;color:var(--danger)">⚠️ Anomalies: ${esc(f.patterns.join(', '))}</div>`;
          let extraHtml = '';
          if (f.ips && f.ips.length) extraHtml += `<div class="entity-meta" style="margin-top:2px;color:rgba(52,211,153,0.7);font-size:10px">→ ${esc(f.ips.join(', '))}</div>`;
          if (f.redirect) extraHtml += `<div class="entity-meta" style="margin-top:2px;color:rgba(96,165,250,0.7);font-size:10px">↳ ${esc(f.redirect)}</div>`;
          if (f.depth > 0) extraHtml += `<div class="entity-meta" style="margin-top:2px;opacity:0.4;font-size:10px">Depth: ${f.depth}</div>`;

          html += `<div class="entity-card" style="margin-bottom:0">
            <div class="entity-info" style="overflow:hidden">
              <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;margin-bottom:4px">${typeBadge}${catBadge}</div>
              <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all">${esc(f.path)}${sevBadge}${wafBadge}</div>
              <div class="entity-meta" style="margin-top:4px;color:${group.color};font-weight:600">HTTP ${f.status}${sizeStr}</div>
              ${f.title ? `<div class="entity-meta" style="margin-top:2px">${esc(f.title)}</div>` : ''}
              ${f.contentType ? `<div class="entity-meta" style="opacity:0.5;font-size:10px">${esc(f.contentType)}</div>` : ''}
              ${extraHtml}${patternsHtml}
            </div>
            <div class="entity-actions">
              <button class="entity-action-btn" onclick="window.open('${f.url}','_blank')">🔗</button>
              <button class="entity-action-btn" onclick="copyToClipboard('${esc(f.url)}',this)">📋</button>
            </div>
          </div>`;
        });
        html += `</div></div></div>`;
      }

      if (!allFindings.length) {
        bfResults.forEach(r => {
          const d = r.data;
          html += `<div class="infra-card" style="margin-bottom:12px"><div class="infra-card-title"><span class="icon">📁</span> ${r.type.replace(/_/g, ' ')} — ${d.totalFound || 0} found</div></div>`;
        });
      }
    }

    // SUBFINDER RESULTS
    if (subfinderResults.length > 0 || subfinderSummary) {
      totalEnumCount += subfinderResults.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🔎</span>
          <span class="source-badge">Subfinder — Passive Subdomain Discovery</span>
          <span class="result-engine-count">${subfinderResults.length} subdomain(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (subfinderSummary) {
        const ss = subfinderSummary.data;
        html += `<div style="padding:12px 16px;border-bottom:1px solid var(--border);font-size:12px;color:var(--text-muted)">
          🌐 Domain: <strong style="color:var(--text-primary)">${esc(ss.domain)}</strong>
          &nbsp;|&nbsp; Subdomains found: <strong style="color:var(--accent)">${ss.totalSubdomains}</strong>
          ${ss.severity === 'MEDIUM' ? '&nbsp;<span class="severity-badge medium" style="font-size:10px">MEDIUM ATTACK SURFACE</span>' : ''}
        </div>`;
      }
      html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:6px;padding:12px">`;
      subfinderResults.forEach(r => {
        html += `<div class="entity-card" style="margin-bottom:0">
          <div class="entity-info" style="overflow:hidden">
            <div class="entity-value" style="font-family:monospace;font-size:12px">${esc(r.data.subdomain)}</div>
          </div>
          <div class="entity-actions">
            <button class="entity-action-btn" onclick="window.pivotSearch('${esc(r.data.subdomain)}','domain')">↗</button>
            <button class="entity-action-btn" onclick="window.open('https://${esc(r.data.subdomain)}','_blank')">🔗</button>
            <button class="entity-action-btn" onclick="copyToClipboard('${esc(r.data.subdomain)}',this)">📋</button>
          </div>
        </div>`;
      });
      html += `</div></div></div>`;
    }

    // SUBDOMAIN ENUM (CT + DNS brute force)
    if (subEnumCT || subEnumDNS) {
      const ctSubs = subEnumCT ? (subEnumCT.data.subdomains || []) : [];
      const dnsSubs = subEnumDNS ? (subEnumDNS.data.activeSubdomains || subEnumDNS.data.subdomains || []) : [];
      const allSubs = [...new Set([...ctSubs, ...dnsSubs])];
      totalEnumCount += allSubs.length;

      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🔍</span>
          <span class="source-badge">SubdomainEnum — CT Logs + DNS Brute-Force</span>
          <span class="result-engine-count">${allSubs.length} subdomain(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (subEnumCT) html += `<div style="padding:8px 16px;font-size:12px;color:var(--text-muted)">📜 Certificate Transparency: <strong style="color:var(--accent)">${ctSubs.length}</strong> subdomain(s)</div>`;
      if (subEnumDNS) html += `<div style="padding:4px 16px 8px;font-size:12px;color:var(--text-muted)">🔧 DNS Brute-Force: <strong style="color:var(--accent)">${dnsSubs.length}</strong> active subdomain(s)</div>`;
      html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:6px;padding:12px">`;
      allSubs.forEach(sub => {
        const name = typeof sub === 'string' ? sub : (sub.subdomain || sub.name || sub);
        html += `<div class="entity-card" style="margin-bottom:0">
          <div class="entity-info"><div class="entity-value" style="font-family:monospace;font-size:12px">${esc(name)}</div></div>
          <div class="entity-actions">
            <button class="entity-action-btn" onclick="window.pivotSearch('${esc(name)}','domain')">↗</button>
            <button class="entity-action-btn" onclick="copyToClipboard('${esc(name)}',this)">📋</button>
          </div>
        </div>`;
      });
      html += `</div></div></div>`;

      if (subEnumIPs) {
        const ips = subEnumIPs.data.ips || subEnumIPs.data.uniqueIPs || [];
        if (ips.length) {
          html += `<div class="result-engine-group" style="margin-bottom:16px">
            <div class="result-engine-header">
              <span style="font-size:16px">🖥</span>
              <span class="source-badge">SubdomainEnum — Infrastructure IPs</span>
              <span class="result-engine-count">${ips.length} unique IP(s)</span>
            </div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;padding:12px">`;
          ips.forEach(ip => {
            const addr = typeof ip === 'string' ? ip : (ip.ip || ip);
            html += `<span class="chip-tag" style="cursor:pointer" onclick="window.pivotSearch('${esc(addr)}','ip')">${esc(addr)} ↗</span>`;
          });
          html += `</div></div>`;
        }
      }
    }

    // CERT TRANSPARENCY
    if (certSummary || certInteresting) {
      const certSubs = certSummary ? (certSummary.data.subdomains || []) : [];
      const interesting = certInteresting ? (certInteresting.data.subdomains || certInteresting.data.interesting || []) : [];
      totalEnumCount += certSubs.length;

      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">📜</span>
          <span class="source-badge">CertTransparency — Certificate Log Discovery</span>
          <span class="result-engine-count">${certSubs.length} subdomain(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (interesting.length) {
        html += `<div style="padding:8px 16px;font-size:12px;color:#f97316;font-weight:600">⚠️ ${interesting.length} Interesting Subdomain(s)</div>`;
        html += `<div style="display:flex;flex-wrap:wrap;gap:6px;padding:4px 16px 12px">`;
        interesting.forEach(sub => {
          const name = typeof sub === 'string' ? sub : (sub.subdomain || sub.name || sub);
          html += `<span class="chip-tag" style="background:rgba(249,115,22,0.1);color:#f97316;border-color:rgba(249,115,22,0.2);cursor:pointer" onclick="window.pivotSearch('${esc(name)}','domain')">${esc(name)} ↗</span>`;
        });
        html += `</div>`;
      }
      if (certSubs.length) {
        html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:6px;padding:12px">`;
        certSubs.slice(0, 100).forEach(sub => {
          const name = typeof sub === 'string' ? sub : (sub.subdomain || sub.name || sub);
          html += `<div class="entity-card" style="margin-bottom:0">
            <div class="entity-info"><div class="entity-value" style="font-family:monospace;font-size:12px">${esc(name)}</div></div>
            <div class="entity-actions">
              <button class="entity-action-btn" onclick="window.pivotSearch('${esc(name)}','domain')">↗</button>
              <button class="entity-action-btn" onclick="copyToClipboard('${esc(name)}',this)">📋</button>
            </div>
          </div>`;
        });
        if (certSubs.length > 100) html += `<div style="padding:8px;font-size:12px;color:var(--text-muted);text-align:center">...and ${certSubs.length - 100} more</div>`;
        html += `</div>`;
      }
      html += `</div></div>`;
    }

    // HTTPX PROBE RESULTS
    if (httpxProbes.length > 0 || httpxSummary) {
      totalEnumCount += httpxProbes.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🌐</span>
          <span class="source-badge">HTTPX — Live Host Probing</span>
          <span class="result-engine-count">${httpxProbes.length} host(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (httpxSummary) {
        const hs = httpxSummary.data;
        html += `<div style="display:flex;gap:16px;flex-wrap:wrap;padding:12px;font-size:12px">
          <span style="color:var(--text-secondary)">✅ Alive: <strong>${hs.totalAlive}</strong></span>
          <span style="color:var(--accent-amber)">🔑 Logins: <strong>${hs.loginPanels}</strong></span>
          <span style="color:#60a5fa">⚡ APIs: <strong>${hs.apiEndpoints}</strong></span>
          <span style="color:#f87171">⚠️ Sensitive: <strong>${hs.sensitiveHosts}</strong></span>
        </div>`;
      }
      html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:8px;padding:12px">`;
      httpxProbes.forEach(r => {
        const d = r.data;
        const sevColor = d.isSensitive ? '#ef4444' : d.isLogin ? '#f97316' : d.isApi ? '#60a5fa' : '#22c55e';
        const badge = d.isSensitive ? '<span class="severity-badge high" style="font-size:9px">SENSITIVE</span>'
          : d.isLogin ? '<span class="severity-badge medium" style="font-size:9px">LOGIN</span>'
          : d.isApi   ? '<span class="severity-badge info" style="font-size:9px;background:#1e40af22;color:#60a5fa;border-color:#1e40af44">API</span>' : '';
        html += `<div class="entity-card" style="margin-bottom:0;border-left:3px solid ${sevColor}">
          <div class="entity-info" style="overflow:hidden">
            <div class="entity-value" style="font-family:monospace;font-size:12px;word-break:break-all">
              <a href="${esc(d.url)}" target="_blank" style="color:var(--accent)">${esc(d.url)}</a> ${badge}
            </div>
            <div style="display:flex;gap:12px;font-size:11px;color:var(--text-muted);margin-top:4px;flex-wrap:wrap">
              ${d.statusCode ? `<span style="color:${d.statusCode < 300 ? '#22c55e' : d.statusCode < 400 ? '#60a5fa' : '#f97316'}">HTTP ${d.statusCode}</span>` : ''}
              ${d.title ? `<span>${esc(d.title.substring(0, 50))}</span>` : ''}
              ${d.ip ? `<span>IP: ${esc(d.ip)}</span>` : ''}
            </div>
            ${d.technologies && d.technologies.length ? `<div style="margin-top:4px"><div class="chip-list">${d.technologies.slice(0, 6).map(t => `<span class="chip-tag">${esc(typeof t === 'string' ? t : t.name || '')}</span>`).join('')}</div></div>` : ''}
          </div>
        </div>`;
      });
      html += `</div></div></div>`;
    }

    // KATANA CRAWL RESULTS
    if (katanaAll.length > 0 || katanaSummary) {
      totalEnumCount += katanaAll.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🕷</span>
          <span class="source-badge">Katana — Web Crawler</span>
          <span class="result-engine-count">${katanaAll.length} URL(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (katanaSummary) {
        const ks = katanaSummary.data;
        html += `<div style="display:flex;gap:16px;flex-wrap:wrap;padding:12px;font-size:12px">
          <span style="color:var(--text-secondary)">🔗 URLs: <strong>${ks.totalUrls}</strong></span>
          <span style="color:#f97316">🔑 Logins: <strong>${ks.loginPages}</strong></span>
          <span style="color:#60a5fa">⚡ APIs: <strong>${ks.apiEndpoints}</strong></span>
          <span style="color:#ef4444">⚠️ Sensitive: <strong>${ks.sensitiveFiles}</strong></span>
          <span style="color:#a78bfa">📝 Forms: <strong>${ks.forms}</strong></span>
        </div>`;
      }
      const katanaGroups = [
        { label: '⚠️ Sensitive Files', color: '#ef4444', items: katanaSensitive },
        { label: '🔑 Login Pages', color: '#f97316', items: katanaLogin },
        { label: '⚡ API Endpoints', color: '#60a5fa', items: katanaApi },
        { label: '📝 Forms', color: '#a78bfa', items: katanaForms },
        { label: '🔗 URLs', color: '#64748b', items: katanaUrls },
      ];
      katanaGroups.forEach(g => {
        if (!g.items.length) return;
        html += `<div style="padding:4px 16px"><span style="font-size:11px;font-weight:700;color:${g.color}">${g.label} (${g.items.length})</span></div>`;
        html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:6px;padding:4px 12px 12px">`;
        g.items.slice(0, 50).forEach(r => {
          const d = r.data;
          html += `<div class="entity-card" style="margin-bottom:0;border-left:2px solid ${g.color}">
            <div class="entity-info" style="overflow:hidden">
              <div class="entity-value" style="font-family:monospace;font-size:11px;word-break:break-all">
                <a href="${esc(d.url)}" target="_blank" style="color:var(--accent)">${esc(d.url)}</a>
              </div>
              ${d.statusCode ? `<div style="font-size:10px;color:var(--text-muted);margin-top:2px">HTTP ${d.statusCode}${d.contentLength ? ` · ${Math.round(d.contentLength / 1024)}kb` : ''}</div>` : ''}
            </div>
          </div>`;
        });
        if (g.items.length > 50) html += `<div style="padding:8px;font-size:12px;color:var(--text-muted);text-align:center">...and ${g.items.length - 50} more</div>`;
        html += `</div>`;
      });
      html += `</div></div>`;
    }

    // PASSIVE DNS
    if (passiveDNS.length > 0) {
      totalEnumCount += passiveDNS.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">📡</span>
          <span class="source-badge">PassiveDNS — Historical Records</span>
          <span class="result-engine-count">${passiveDNS.length} record(s)</span>
        </div>
        <div class="enum-group-body">
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:6px;padding:12px">`;
      passiveDNS.forEach(r => {
        const d = r.data;
        html += `<div class="entity-card" style="margin-bottom:0">
          <div class="entity-info">
            <div class="entity-value" style="font-family:monospace;font-size:12px">${esc(d.name || d.rrname || '')} → ${esc(d.value || d.rdata || '')}</div>
            <div style="font-size:10px;color:var(--text-muted);margin-top:2px">${esc(d.rrtype || d.type || '')}${d.time_first ? ` · First seen: ${d.time_first}` : ''}</div>
          </div>
        </div>`;
      });
      html += `</div></div></div>`;
    }

    // SECRET SCANNER
    if (secretResults.length > 0) {
      totalEnumCount += secretResults.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🔑</span>
          <span class="source-badge" style="background:rgba(239,68,68,0.12);color:#ef4444;border-color:rgba(239,68,68,0.3)">SecretScanner — Exposed Secrets</span>
          <span class="result-engine-count">${secretResults.length} finding(s)</span>
        </div>
        <div class="enum-group-body">
        <div style="padding:12px">`;
      secretResults.forEach(r => {
        const d = r.data;
        const isGit = r.type === 'git_exposure';
        html += `<div class="entity-card" style="margin-bottom:6px;border-left:3px solid #ef4444">
          <div class="entity-info">
            <div style="display:flex;align-items:center;gap:6px">
              <span class="severity-badge critical" style="font-size:9px">${isGit ? 'GIT EXPOSED' : 'SECRET LEAKED'}</span>
              ${d.secretType ? `<span style="font-size:10px;color:var(--text-muted)">${esc(d.secretType)}</span>` : ''}
            </div>
            <div class="entity-value" style="font-family:monospace;font-size:12px;margin-top:4px;word-break:break-all">${esc(d.url || d.path || d.description || '')}</div>
            ${d.match ? `<div style="font-size:11px;color:var(--text-muted);margin-top:2px;font-family:monospace">${esc(d.match.substring(0, 100))}</div>` : ''}
          </div>
        </div>`;
      });
      html += `</div></div></div>`;
    }

    // CloudEnum → removed (owned by Attack Surface tab)

    // SubdomainTakeover → removed (owned by Attack Surface tab)
    // NmapScan → removed (owned by Attack Surface tab)

    // WAYBACK MACHINE
    if (waybackResults.length > 0) {
      totalEnumCount += waybackFindings.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🕰</span>
          <span class="source-badge">Wayback Machine — Historical Discovery</span>
          <span class="result-engine-count">${waybackFindings.length} finding(s)</span>
        </div>
        <div class="enum-group-body">`;
      if (waybackSummary) {
        const ws = waybackSummary.data || {};
        html += `<div style="display:flex;gap:16px;flex-wrap:wrap;padding:12px;font-size:12px">
          <span>Total Snapshots: <strong style="color:var(--accent)">${ws.totalSnapshots || 0}</strong></span>
          <span>Unique URLs: <strong style="color:var(--accent)">${ws.uniqueUrls || 0}</strong></span>
          ${ws.oldestSnapshot ? `<span>Range: <strong>${esc(ws.oldestSnapshot)} — ${esc(ws.newestSnapshot || 'now')}</strong></span>` : ''}
        </div>`;
      }
      if (waybackFindings.length > 0) {
        html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:6px;padding:12px">`;
        waybackFindings.slice(0, 50).forEach(r => {
          const d = r.data || {};
          const sev = (d.severity || 'INFO').toUpperCase();
          const sevColor = sev === 'CRITICAL' ? '#ef4444' : sev === 'HIGH' ? '#f97316' : sev === 'MEDIUM' ? '#eab308' : '#64748b';
          html += `<div class="entity-card" style="margin-bottom:0;border-left:2px solid ${sevColor}">
            <div class="entity-info" style="overflow:hidden">
              <div style="display:flex;align-items:center;gap:6px">
                ${d.category ? `<span class="chip-tag" style="font-size:9px;background:${sevColor}22;color:${sevColor}">${esc(d.category)}</span>` : ''}
                ${sev !== 'INFO' ? `<span class="severity-badge ${sev.toLowerCase()}" style="font-size:9px">${sev}</span>` : ''}
              </div>
              <div class="entity-value" style="font-family:monospace;font-size:11px;word-break:break-all;margin-top:4px">${esc((d.url || d.path || '').substring(0, 100))}</div>
              ${d.timestamp ? `<div style="font-size:10px;color:var(--text-muted);margin-top:2px">Archived: ${esc(d.timestamp)}</div>` : ''}
            </div>
          </div>`;
        });
        if (waybackFindings.length > 50) html += `<div style="padding:8px;font-size:12px;color:var(--text-muted);text-align:center">...and ${waybackFindings.length - 50} more</div>`;
        html += `</div>`;
      }
      html += `</div></div>`;
    }

    // WebSecurityScanner → removed (owned by Testing tab)

    // WEB METADATA (WebScraper + MetaExtractor)
    const allWebMeta = [...webScraperResults, ...metaExtResults];
    if (allWebMeta.length > 0) {
      totalEnumCount += allWebMeta.length;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">📋</span>
          <span class="source-badge">Web Metadata & Analysis</span>
          <span class="result-engine-count">${allWebMeta.length} finding(s)</span>
        </div>
        <div class="enum-group-body">
        <div style="padding:12px">`;
      allWebMeta.forEach(r => {
        const d = r.data || {};
        const typeLabel = r.type === 'robots_txt' ? '🤖 robots.txt' : r.type === 'sitemap_analysis' ? '🗺 Sitemap' : r.type === 'page_data' ? '📄 Page Data' : r.type === 'metadata_extraction' ? '🔍 Metadata' : '📋 ' + r.type.replace(/_/g, ' ');
        html += `<div class="infra-card" style="margin-bottom:8px">
          <div class="infra-card-title">${typeLabel}${d.url ? ` — ${esc(d.url.substring(0, 60))}` : ''}</div>
          <div style="margin-top:6px;font-size:12px">`;
        // Show key data fields
        const skipKeys = new Set(['query', 'link', 'engine', 'timestamp', 'queryType']);
        const entries = Object.entries(d).filter(([k]) => !skipKeys.has(k)).slice(0, 8);
        entries.forEach(([k, v]) => {
          if (v === null || v === undefined || v === '') return;
          const val = typeof v === 'object' ? JSON.stringify(v).substring(0, 100) : String(v).substring(0, 120);
          html += `<div style="margin-bottom:3px"><span style="color:var(--text-muted);font-size:11px;text-transform:uppercase">${esc(k.replace(/([A-Z])/g, ' $1').trim())}</span>: <span style="color:var(--text-primary)">${esc(val)}</span></div>`;
        });
        html += `</div></div>`;
      });
      html += `</div></div></div>`;
    }

    // URL ANALYSIS & WEBSITE INTEL
    if (urlScanResults.length > 0 || webScreenshot) {
      const cnt = urlScanResults.length + (webScreenshot ? 1 : 0);
      totalEnumCount += cnt;
      html += `<div class="result-engine-group" style="margin-bottom:16px">
        <div class="result-engine-header" style="cursor:pointer" onclick="this.parentElement.querySelector('.enum-group-body')?.classList.toggle('hidden')">
          <span style="font-size:16px">🌐</span>
          <span class="source-badge">Website Intelligence</span>
          <span class="result-engine-count">${cnt} finding(s)</span>
        </div>
        <div class="enum-group-body">
        <div style="padding:12px">`;
      urlScanResults.forEach(r => {
        const d = r.data || {};
        html += `<div class="infra-card" style="margin-bottom:8px">
          <div class="infra-card-title"><span class="icon">🔗</span> ${esc(d.title || r.type.replace(/_/g, ' '))}</div>
          <div style="margin-top:6px;font-size:12px">`;
        if (d.domain) html += `<div>Domain: <strong>${esc(d.domain)}</strong></div>`;
        if (d.ip) html += `<div>IP: <span style="font-family:monospace">${esc(d.ip)}</span></div>`;
        if (d.server) html += `<div>Server: ${esc(d.server)}</div>`;
        if (d.country) html += `<div>Country: ${esc(d.country)}</div>`;
        if (d.technologies && d.technologies.length) html += `<div>Technologies: ${d.technologies.map(t => `<span class="chip-tag" style="font-size:10px">${esc(typeof t === 'string' ? t : t.name || '')}</span>`).join(' ')}</div>`;
        if (d.relatedDomains && d.relatedDomains.length) html += `<div style="margin-top:4px">Related: ${d.relatedDomains.slice(0, 10).map(rd => `<span class="chip-tag" style="font-size:10px">${esc(typeof rd === 'string' ? rd : rd.domain || '')}</span>`).join(' ')}</div>`;
        html += `</div></div>`;
      });
      if (webScreenshot) {
        const d = webScreenshot.data || {};
        html += `<div class="infra-card" style="margin-bottom:8px">
          <div class="infra-card-title"><span class="icon">📸</span> Website Screenshot</div>
          <div style="margin-top:6px;font-size:12px">
            ${d.url ? `<div>URL: <a href="${esc(d.url)}" target="_blank" style="color:var(--accent)">${esc(d.url)}</a></div>` : ''}
            ${d.screenshotUrl ? `<div style="margin-top:6px"><img src="${esc(d.screenshotUrl)}" style="max-width:100%;border-radius:8px;border:1px solid var(--border)" alt="Screenshot" loading="lazy"/></div>` : '<div style="color:var(--text-muted)">Screenshot captured</div>'}
          </div>
        </div>`;
      }
      html += `</div></div></div>`;
    }

    // Update badge
    const badge = tabBtn.querySelector('.tab-badge');
    if (badge) badge.textContent = totalEnumCount || '';

    pane.innerHTML = html || emptyState('No enumeration data available.');
  }

  function getSeverity(path, type) {
    const p = (path || '').toLowerCase();
    if (/admin|phpmyadmin|cpanel|wp-admin|manager|dashboard/.test(p)) return 'CRITICAL';
    if (/\.sql|\.bak|\.zip|\.tar|\.gz|\.env|\.git|\.config|\.key|\.pem/.test(p)) return 'CRITICAL';
    if (/api|graphql|swagger|debug|trace|test|staging/.test(p)) return 'HIGH';
    if (type === 'backup_bruteforce') return 'CRITICAL';
    if (type === 'hidden_route_bruteforce') return 'HIGH';
    if (type === 'api_bruteforce') return 'HIGH';
    return 'MEDIUM';
  }

  function renderThreatsTab(session) {
    const pane = document.getElementById('pane-threats');
    if (!session.threatScore) { pane.innerHTML = emptyState('No threat data'); return; }
    const ts = session.threatScore;

    // Threat Score Header
    const scoreColor = ts.score >= 75 ? '#ef4444' : ts.score >= 50 ? '#f97316' : ts.score >= 25 ? '#eab308' : '#10b981';
    let html = `<div class="infra-card" style="margin-bottom:20px">
      <div style="text-align:center;padding:20px 0">
        <div style="font-size:48px;font-weight:900;color:${scoreColor};font-family:var(--font-mono)">${ts.score}<span style="font-size:20px;opacity:0.5">/100</span></div>
        <span class="severity-badge ${ts.riskLevel.toLowerCase()}" style="font-size:12px;padding:4px 16px">${ts.riskLevel} RISK</span>
      </div>
    </div>`;

    // Score Breakdown by Category
    if (ts.breakdown) {
      html += '<h4 style="font-size:14px;font-weight:600;margin-bottom:10px;color:var(--text-secondary)">📊 Risk Category Breakdown</h4>';
      html += '<div class="infra-grid" style="margin-bottom:20px">';
      const catNames = { dataExposure: '📊 Data Exposure', credentialRisk: '🔑 Credential Risk', attackSurface: '🎯 Attack Surface', darkWebPresence: '🌑 Dark Web', infrastructureRisk: '🏗️ Infrastructure', socialExposure: '👤 Social', typosquatRisk: '🎭 Typosquatting', vulnerabilities: '🛡️ Vulnerabilities' };
      for (const [cat, data] of Object.entries(ts.breakdown)) {
        const pct = data.percentage || 0;
        const barColor = pct >= 75 ? '#ef4444' : pct >= 50 ? '#f97316' : pct >= 25 ? '#eab308' : '#10b981';
        html += `<div class="infra-card"><div class="infra-card-title">${catNames[cat] || cat}</div>
          <div style="display:flex;align-items:center;gap:8px;margin-top:8px">
            <div style="flex:1;height:8px;background:rgba(255,255,255,0.06);border-radius:4px;overflow:hidden"><div style="width:${pct}%;height:100%;background:${barColor};border-radius:4px;transition:width 0.5s"></div></div>
            <span style="font-family:var(--font-mono);font-size:12px;font-weight:700;color:${barColor};min-width:36px">${pct}%</span>
          </div>
          <div style="font-size:11px;color:var(--text-muted);margin-top:4px">${data.weightedScore}pts (${data.cappedScore}/${data.maxScore} × ${data.weight})</div>
        </div>`;
      }
      html += '</div>';
    }

    // Risk Factors
    if (ts.factors.length) {
      html += '<h4 style="font-size:14px;font-weight:600;margin-bottom:10px;color:var(--text-secondary)">⚠️ Risk Factors</h4>';
      html += ts.factors.map(f => `<div class="threat-factor"><div class="threat-factor-impact" style="color:${f.severity === 'CRITICAL' ? '#f87171' : f.severity === 'HIGH' ? '#fb923c' : 'var(--accent-amber)'}">+${f.impact}</div><div class="threat-factor-text">${esc(f.factor)}</div><span class="severity-badge ${f.severity.toLowerCase()}">${f.severity}</span></div>`).join('');
    }

    // MITRE ATT&CK
    if (session.mitre && session.mitre.totalTechniques > 0) {
      html += `<h4 style="font-size:14px;font-weight:600;margin:20px 0 10px;color:var(--text-secondary)">⚔️ MITRE ATT&CK Mapping (${session.mitre.totalTechniques} techniques)</h4>`;
      html += `<div class="section-intro">${esc(session.mitre.riskAssessment)}</div>`;
      if (session.mitre.tactics) {
        html += '<div class="infra-grid">';
        for (const [tactic, techniques] of Object.entries(session.mitre.tactics)) {
          html += `<div class="infra-card"><div class="infra-card-title"><span class="icon">⚔️</span> ${esc(tactic)}</div>`;
          (techniques || []).slice(0, 8).forEach(t => {
            html += `<div class="result-field"><span class="field-label" style="font-family:monospace;font-size:11px">${esc(t.id || '')}</span><span class="field-value">${esc(t.name || t)}</span></div>`;
          });
          html += '</div>';
        }
        html += '</div>';
      }
    }

    // IOC Summary
    if (session.iocs && session.iocs.summary && session.iocs.summary.totalIOCs > 0) {
      const iocs = session.iocs;
      html += `<h4 style="font-size:14px;font-weight:600;margin:20px 0 10px;color:var(--text-secondary)">🔍 Indicators of Compromise (${iocs.summary.totalIOCs})</h4>`;
      html += `<div class="infra-grid">`;
      for (const [sev, count] of Object.entries(iocs.summary.bySeverity || {})) {
        if (count > 0) html += `<div class="infra-card"><div class="infra-card-title"><span class="severity-badge ${sev.toLowerCase()}">${sev}</span></div><div style="font-size:24px;font-weight:800;color:var(--text-primary);text-align:center;padding:8px 0">${count}</div></div>`;
      }
      html += '</div>';
    }

    // Recommendations
    if (ts.recommendations.length) {
      html += '<h4 style="font-size:14px;font-weight:600;margin:20px 0 10px;color:var(--text-secondary)">📋 Recommendations</h4>';
      html += ts.recommendations.map(r => `<div class="recommendation-card">${esc(r)}</div>`).join('');
    }

    pane.innerHTML = html;
  }

  function renderRawTab(session) {
    const pane = document.getElementById('pane-raw');
    if (!pane) return;
    // Build engine logs section
    let logsHtml = '';
    if (typeof renderLogsContent === 'function') {
      logsHtml = renderLogsContent(session);
    }
    pane.innerHTML = `<div style="margin-bottom:16px">
      <div class="dashboard-card-title" style="margin-bottom:8px">Raw JSON</div>
      <div class="raw-json" style="max-height:500px;overflow:auto"><pre>${syntaxHighlightJson(JSON.stringify(session, null, 2))}</pre></div>
    </div>
    ${logsHtml ? `<div><div class="dashboard-card-title" style="margin-bottom:8px">Engine Logs</div>${logsHtml}</div>` : ''}`;
  }

  // HELPERS
  let _chipListId = 0;

  function _isIsoDate(s) {
    return typeof s === 'string' && /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2})?/.test(s) && !isNaN(Date.parse(s));
  }

  function _formatDate(s) {
    try {
      const d = new Date(s);
      if (isNaN(d.getTime())) return esc(s);
      return esc(d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) +
        (s.includes('T') ? ' ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : ''));
    } catch (_) { return esc(s); }
  }

  function _truncate(s, max) {
    if (s.length <= max) return s;
    return s.substring(0, max) + '...';
  }

  function renderFields(data) {
    const SKIP = new Set([
      'rawWhois', 'rawText', 'rawData', 'records', 'structuredData', 'textPreview', 'dorkUsed',
      'warning', 'exposedIn', 'sensitiveUrls', 'certificates', 'activeSubdomains', 'subdomains',
      'link', 'services', 'banner', 'query', 'openPorts', 'bySeverity', 'headlines',
      'probeDetails', 'blockingBehavior', 'accounts', 'knownCves', 'cpes', 'stealerLogs',
      'sourceArticles', 'portList', 'os', 'sensitiveFiles', 'top_logins',
      'queryType', 'engine', 'timestamp',
    ]);
    return Object.entries(data).filter(([k]) => !SKIP.has(k)).map(([key, value]) => {
      if (value === undefined || value === null || value === '') return '';
      const label = key.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase()).trim();
      let dv;

      if (Array.isArray(value)) {
        if (!value.length) return '';
        const firstItem = value[0];
        if (typeof firstItem === 'object' && firstItem !== null) {
          // Port objects → proper port chips
          if ('port' in firstItem || 'portNumber' in firstItem) {
            const chips = value.slice(0, 25).map(p =>
              `<span class="chip-tag port-chip" title="${esc(p.service || '')}">${p.port || p.portNumber}${p.protocol ? '/' + p.protocol : ''}${p.service ? ' ' + p.service : ''}</span>`
            );
            const more = value.length > 25 ? `<span class="chip-tag muted-chip">+${value.length - 25} more</span>` : '';
            dv = `<div class="chip-list">${chips.join('')}${more}</div>`;
          }
          // CVE objects
          else if (firstItem.id && (firstItem.severity || firstItem.cvss)) {
            const chips = value.map(v => {
              const s = (v.severity || 'INFO').toLowerCase();
              return `<span class="chip-tag severity-chip ${s}" title="${esc(v.description || v.id)}">${esc(v.id)}${v.cvss ? ` <small>${v.cvss}</small>` : ''}</span>`;
            });
            if (value.length <= 8) dv = `<div class="chip-list">${chips.join('')}</div>`;
            else {
              const id = `chiplist_${++_chipListId}`;
              dv = `<div class="chip-list"><span id="${id}_preview">${chips.slice(0, 8).join('')}</span><span id="${id}_rest" class="chip-list-rest hidden">${chips.slice(8).join('')}</span><button class="chip-expand-btn" onclick="toggleChipList('${id}')">+${value.length - 8} more</button></div>`;
            }
          }
          // Generic array of objects → render each as indented key-value block (one level)
          else {
            const items = value.slice(0, 10);
            dv = items.map(obj => {
              const pairs = Object.entries(obj).filter(([, v2]) => v2 !== null && v2 !== undefined && v2 !== '').slice(0, 8);
              if (!pairs.length) return '';
              return `<div style="background:rgba(255,255,255,0.03);border:1px solid var(--border-color,rgba(255,255,255,0.08));border-radius:6px;padding:8px 10px;margin-bottom:4px;font-size:12px">${
                pairs.map(([k2, v2]) => {
                  const display = Array.isArray(v2) ? v2.map(x => esc(_truncate(String(x), 80))).join(', ')
                    : typeof v2 === 'object' ? JSON.stringify(v2).substring(0, 100)
                    : esc(_truncate(String(v2), 200));
                  return `<div style="display:flex;gap:8px;padding:1px 0"><span style="color:var(--text-muted);min-width:90px;flex-shrink:0">${esc(k2)}</span><span style="color:var(--text-primary);word-break:break-word">${display}</span></div>`;
                }).join('')
              }</div>`;
            }).filter(Boolean).join('');
            if (value.length > 10) dv += `<span class="chip-tag muted-chip">+${value.length - 10} more items</span>`;
            if (!dv) dv = `<span class="chip-tag muted-chip">${value.length} items</span>`;
          }
        } else {
          // Primitive array → comma-separated chips
          const isCVE = key.toLowerCase().includes('cve') || /^CVE-/i.test(String(firstItem));
          const isPort = key.toLowerCase().includes('port') && !/report|support/i.test(key);
          const chips = value.map(v => {
            const s = String(v);
            if (isCVE && /^CVE-/i.test(s)) return `<span class="chip-tag cve-chip">${esc(s)}</span>`;
            if (isPort && /^\d+$/.test(s)) return `<span class="chip-tag port-chip">${esc(s)}</span>`;
            if (isUrl(s)) return `<a href="${s}" target="_blank" rel="noopener" class="chip-link">${esc(s.replace(/^https?:\/\//, '').substring(0, 60))}</a>`;
            if (isEmail(s)) return `<a href="mailto:${s}" class="chip-tag">${esc(s)}</a>`;
            return `<span class="chip-tag">${esc(_truncate(s, 200))}</span>`;
          });
          if (value.length <= 8) dv = `<div class="chip-list">${chips.join('')}</div>`;
          else {
            const id = `chiplist_${++_chipListId}`;
            dv = `<div class="chip-list"><span id="${id}_preview">${chips.slice(0, 8).join('')}</span><span id="${id}_rest" class="chip-list-rest hidden">${chips.slice(8).join('')}</span><button class="chip-expand-btn" onclick="toggleChipList('${id}')">+${value.length - 8} more</button></div>`;
          }
        }
      } else if (typeof value === 'object') {
        // Object: render as indented key-value pairs (one level deep)
        const entries = Object.entries(value).filter(([, v2]) => v2 !== null && v2 !== undefined && v2 !== '').slice(0, 12);
        if (!entries.length) return '';
        dv = `<div style="background:rgba(255,255,255,0.03);border:1px solid var(--border-color,rgba(255,255,255,0.08));border-radius:6px;padding:8px 10px;font-size:12px">${
          entries.map(([k2, v2]) => {
            let display;
            if (Array.isArray(v2)) display = v2.slice(0, 5).map(x => esc(_truncate(String(x), 60))).join(', ') + (v2.length > 5 ? ` (+${v2.length - 5})` : '');
            else if (typeof v2 === 'object') display = esc(_truncate(JSON.stringify(v2), 120));
            else display = esc(_truncate(String(v2), 200));
            return `<div style="display:flex;gap:8px;padding:2px 0"><span style="color:var(--text-muted);min-width:100px;flex-shrink:0">${esc(k2)}</span><span style="color:var(--text-primary);word-break:break-word">${display}</span></div>`;
          }).join('')
        }</div>`;
      } else {
        const s = String(value);
        if (s === 'true') dv = '<span class="chip-tag success-chip">✓ Yes</span>';
        else if (s === 'false') dv = '<span class="chip-tag muted-chip">✗ No</span>';
        else if (_isIsoDate(s)) dv = `<span class="field-text">${_formatDate(s)}</span>`;
        else if (isUrl(s)) dv = `<a href="${s}" target="_blank" rel="noopener" class="chip-link">${esc(s.replace(/^https?:\/\//, '').substring(0, 80))}</a>`;
        else if (isEmail(s)) dv = `<a href="mailto:${s}" class="chip-tag">${esc(s)}</a>`;
        else dv = `<span class="field-text">${esc(_truncate(s, 200))}</span>`;
      }
      return `<div class="result-field"><span class="field-label">${esc(label)}</span><div class="field-value">${dv}</div></div>`;
    }).join('');
  }

  window.toggleChipList = function(id) {
    const preview = document.getElementById(id + '_preview');
    const rest = document.getElementById(id + '_rest');
    const btn = rest ? rest.nextElementSibling : null;
    if (!rest || !btn) return;
    const isHidden = rest.classList.contains('hidden');
    rest.classList.toggle('hidden', !isHidden);
    btn.textContent = isHidden ? 'Show less' : `+${rest.querySelectorAll('.chip-tag, .chip-link, .cve-chip, .port-chip').length} more`;
  };

  function syntaxHighlightJson(json) {
    return escHtml(json).replace(/"([^"]+)"(?=\s*:)/g, '<span class="json-key">"$1"</span>').replace(/:\s*"([^"]*?)"/g, ': <span class="json-string">"$1"</span>').replace(/:\s*(\d+\.?\d*)/g, ': <span class="json-number">$1</span>').replace(/:\s*(true|false)/g, ': <span class="json-bool">$1</span>').replace(/:\s*(null)/g, ': <span class="json-null">$1</span>');
  }

  function showSearchView() { dom.searchSection.classList.remove('hidden'); dom.resultsSection.classList.add('hidden'); dom.searchInput.focus(); }

  function setStatus(type, text) {
    dom.statusText.textContent = text;
    const el = dom.statusDot.parentElement;
    if (type === 'scanning') { dom.statusDot.classList.add('scanning'); el.style.borderColor = 'rgba(245,158,11,0.2)'; el.style.background = 'rgba(245,158,11,0.1)'; el.style.color = '#F59E0B'; }
    else { dom.statusDot.classList.remove('scanning'); el.style.borderColor = 'rgba(16,185,129,0.2)'; el.style.background = 'rgba(16,185,129,0.1)'; el.style.color = '#10B981'; }
  }

  function emptyState(msg) { return `<div class="empty-state"><svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.3"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg><p>${msg}</p></div>`; }

  function addToHistory(session) {
    if (!state.sessions) state.sessions = {};
    state.sessions[session.id] = session;
    loadHistory(); // Refresh history from backend to get the newly saved JSON file
  }

  function renderHistory() {
    if (!state.history || !state.history.length) { dom.historyList.innerHTML = '<div class="empty-state"><p>No searches yet</p></div>'; return; }
    dom.historyList.innerHTML = state.history.map(item => {
      const targetId = item.filename || item.id;
      return `<div class="history-item clickable" data-session-id="${targetId}">
        <button class="history-delete-btn" onclick="window.deleteHistoryItem(event,'${targetId.replace(/'/g, "\\'")}')" title="Delete this scan" aria-label="Delete">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="pointer-events:none">
            <polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
            <path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>
          </svg>
        </button>
        <div class="history-query">${esc(item.query)}</div>
        <div class="history-details">
          <span class="history-type-badge">${item.type || item.queryType || 'unknown'}</span>
          <span class="severity-badge ${(item.riskLevel || 'low').toLowerCase()}" style="font-size:9px">Score: ${item.score || 0}</span>
          <span>${timeAgo(item.timestamp || item.date)}</span>
        </div>
        <div class="history-status">Click to view</div>
      </div>`;
    }).join('');
  }

  window.deleteHistoryItem = async function(e, sessionId) {
    e.stopPropagation();
    e.preventDefault();
    const btn = e.currentTarget;
    btn.style.opacity = '0.4';
    btn.disabled = true;
    try {
      const res = await fetch(`/api/history/${encodeURIComponent(sessionId)}`, { method: 'DELETE' });
      if (res.ok) {
        state.history = (state.history || []).filter(h => h.id !== sessionId);
        renderHistory();
      } else {
        btn.style.opacity = ''; btn.disabled = false;
      }
    } catch (err) {
      btn.style.opacity = ''; btn.disabled = false;
    }
  };

  function saveHistory() {
    // History is now driven completely by backend JSON files (lib/db.js)
    try {
      localStorage.removeItem('osint_history');
      localStorage.removeItem('osint_sessions');
    } catch (e) { }
  }

  async function loadHistory() {
    saveHistory(); // clear legacy localstorage arrays
    try {
      const res = await fetch('/api/history');
      const apiHistory = await res.json();
      state.history = apiHistory || [];
      renderHistory();
    } catch (err) {
      console.error('Failed to load history from backend', err);
    }
  }

  function exportData(format) {
    if (state.currentSession) {
      const s = typeof state.currentSession === 'object' ? state.currentSession : state.sessions[state.currentSession];
      const sessionId = s ? (s._historyFilename || s.id) : state.currentSession;
      window.open(`/api/export/${sessionId}?format=${format}`, '_blank');
    }
  }

  function openReportBuilder() {
    if (state.currentSession) {
      const s = typeof state.currentSession === 'object' ? state.currentSession : state.sessions[state.currentSession];
      const sessionId = s ? (s._historyFilename || s.id) : state.currentSession;
      window.open(`/report-builder?session=${encodeURIComponent(sessionId)}`, '_blank');
    }
  }

  function animateNumber(el, target) {
    const start = parseInt(el.textContent) || 0; const st = performance.now();
    function u(ts) { const p = Math.min((ts - st) / 700, 1); el.textContent = Math.round(start + (target - start) * (1 - Math.pow(1 - p, 3))); if (p < 1) requestAnimationFrame(u); }
    requestAnimationFrame(u);
  }

  function esc(text) { return escHtml(text); }
  function escHtml(text) { const d = document.createElement('div'); d.textContent = text; return d.innerHTML; }
  function isUrl(s) { return /^https?:\/\//i.test(s); }
  function isEmail(s) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s); }
  function timeAgo(date) { const s = Math.floor((Date.now() - new Date(date).getTime()) / 1000); if (s < 60) return 'just now'; if (s < 3600) return `${Math.floor(s / 60)}m ago`; if (s < 86400) return `${Math.floor(s / 3600)}h ago`; return `${Math.floor(s / 86400)}d ago`; }

  window.copyToClipboard = function (text, btn) {
    navigator.clipboard.writeText(text).then(() => { const t = document.createElement('div'); t.className = 'copy-tooltip'; t.textContent = 'Copied!'; const r = btn.getBoundingClientRect(); t.style.left = r.left + 'px'; t.style.top = (r.top - 30) + 'px'; document.body.appendChild(t); setTimeout(() => t.remove(), 1500); });
  };

  const themeToggle = document.getElementById('themeToggle');
  if (themeToggle) {
    const saved = localStorage.getItem('osint-theme');
    if (saved === 'light') { document.body.classList.add('light-mode'); themeToggle.textContent = '☀️'; }
    themeToggle.addEventListener('click', () => {
      document.body.classList.toggle('light-mode');
      const isLight = document.body.classList.contains('light-mode');
      themeToggle.textContent = isLight ? '☀️' : '🌙';
      localStorage.setItem('osint-theme', isLight ? 'light' : 'dark');
    });
  }

  const resultFilter = document.getElementById('resultFilter');
  const confidenceSlider = document.getElementById('confidenceSlider');
  const confidenceValue = document.getElementById('confidenceValue');
  const sourceFilter = document.getElementById('sourceFilter');
  let filterDebounce = null;

  function applyFilters() {
    if (!state.currentSession) return;
    const session = typeof state.currentSession === 'object' ? state.currentSession : state.sessions[state.currentSession];
    if (!session) return;

    const filterText = (resultFilter ? resultFilter.value : '').toLowerCase();
    const minConf = confidenceSlider ? parseInt(confidenceSlider.value) / 100 : 0;
    const sourceName = sourceFilter ? sourceFilter.value : '';

    // Hide/show result cards based on text, confidence, and source filter
    document.querySelectorAll('.result-card').forEach(el => {
      const text = el.textContent.toLowerCase();
      const matchText = !filterText || text.includes(filterText);
      const group = el.closest('.result-engine-group');
      const groupSource = group ? (group.querySelector('.source-badge')?.textContent || '').trim() : '';
      const matchSource = !sourceName || groupSource === sourceName;
      const confEl = el.querySelector('.confidence-label');
      const cardConf = confEl ? parseInt(confEl.textContent) / 100 : 1;
      const matchConf = cardConf >= minConf;
      el.style.display = (matchText && matchSource && matchConf) ? '' : 'none';
    });

    // Subdomain, Breach, and Enumeration (entity) cards
    document.querySelectorAll('.entity-card, .breach-card, [class*="subdomain-item"]').forEach(el => {
      const text = el.textContent.toLowerCase();
      const matchText = !filterText || text.includes(filterText);
      let matchSource = true;
      if (sourceName) {
        if (el.classList.contains('breach-card')) {
          const breachSource = el.querySelector('.field-value')?.textContent || '';
          matchSource = breachSource.includes(sourceName);
        } else if (el.classList.contains('entity-card')) {
          matchSource = sourceName === 'BruteForce';
        }
      }
      el.style.display = (matchText && matchSource) ? '' : 'none';
    });

    // Hide empty engine groups across the app
    document.querySelectorAll('.result-engine-group').forEach(group => {
      const items = group.querySelectorAll('.result-card, .entity-card, .breach-card');
      if (!items.length) {
        // if no nested cards, only hide if text filter is active and group text doesn't match
        if (filterText && !group.textContent.toLowerCase().includes(filterText)) group.style.display = 'none';
        else group.style.display = '';
        return;
      }
      let visibleCount = 0;
      items.forEach(card => { if (card.style.display !== 'none') visibleCount++; });
      group.style.display = (visibleCount > 0) ? '' : 'none';
      const badge = group.querySelector('.result-engine-count');
      if (badge) badge.textContent = `${visibleCount} finding(s)`;
    });
  }

  if (resultFilter) {
    resultFilter.addEventListener('input', () => {
      clearTimeout(filterDebounce);
      filterDebounce = setTimeout(applyFilters, 300);
    });
  }
  if (confidenceSlider) {
    confidenceSlider.addEventListener('input', () => {
      if (confidenceValue) confidenceValue.textContent = confidenceSlider.value + '%';
      applyFilters();
    });
  }
  if (sourceFilter) {
    sourceFilter.addEventListener('change', applyFilters);
  }

  // Populate source filter when results arrive
  function populateSourceFilter(session) {
    if (!sourceFilter) return;
    const sources = [...new Set(session.results.map(r => r.source))].sort();
    sourceFilter.innerHTML = '<option value="">All Sources</option>' + sources.map(s => `<option value="${s}">${s}</option>`).join('');
  }

  const clearCache = document.getElementById('clearCache');
  if (clearCache) {
    clearCache.addEventListener('click', async () => {
      if (!confirm('Clear all cached results?')) return;
      try {
        await fetch('/api/cache', { method: 'DELETE' });
        clearCache.textContent = '✅ Cleared';
        setTimeout(() => { clearCache.textContent = '🗑 Cache'; }, 2000);
      } catch (e) { console.error('Cache clear failed', e); }
    });
  }

  let graphNetwork = null;

  function renderGraphTab(session) {
    const pane = document.getElementById('pane-graph');
    if (!pane) return;

    if (!session || (!session.id && !session._historyFilename)) {
      pane.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:400px;color:var(--text-muted)">Run a scan to see the relationship graph</div>';
      return;
    }

    const graphSessionId = session._historyFilename || session.id;
    pane.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:400px;color:var(--text-muted)"><span class="loading-spinner"></span> Loading graph data...</div>';

    fetch(`/api/graph/${graphSessionId}`)
      .then(r => r.json())
      .then(graphData => {
        if (!graphData.nodes || graphData.nodes.length === 0) {
          pane.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:400px;color:var(--text-muted)">No graph data available</div>';
          return;
        }

        pane.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid var(--border-color)">
            <div style="font-size:14px;font-weight:600;color:var(--text-primary)">🌐 Relationship Graph — ${graphData.nodes.length} nodes, ${graphData.edges.length} connections</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(0,180,216,0.15);color:#00b4d8">● Target</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(245,158,11,0.15);color:#f59e0b">● Email</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(139,92,246,0.15);color:#8b5cf6">● Social</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(239,68,68,0.15);color:#ef4444">● Breach</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(16,185,129,0.15);color:#10b981">● Subdomain</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(6,182,212,0.15);color:#06b6d4">● IP</span>
              <span style="font-size:10px;padding:2px 8px;border-radius:10px;background:rgba(249,115,22,0.15);color:#f97316">● CVE</span>
            </div>
          </div>
          <div id="graphContainer" style="width:100%;height:500px;background:rgba(0,0,0,0.2);border-radius:0 0 12px 12px"></div>
        `;

        const container = document.getElementById('graphContainer');
        const nodes = new vis.DataSet(graphData.nodes.map(n => ({
          id: n.id,
          label: n.label,
          color: { background: n.color || '#666', border: n.color || '#666', highlight: { background: '#fff', border: n.color || '#666' } },
          font: { color: '#e2e8f0', size: n.type === 'target' ? 16 : 11, face: 'Inter' },
          size: n.size || (n.type === 'target' ? 30 : n.type === 'cve' || n.type === 'breach' ? 18 : 12),
          shape: n.type === 'target' ? 'diamond' : n.type === 'email' ? 'dot' : n.type === 'breach' ? 'triangle' : n.type === 'cve' ? 'square' : 'dot',
          title: `${n.type}: ${n.label}`,
        })));

        const edges = new vis.DataSet(graphData.edges.map((e, i) => {
          // Threat-colored edges
          let edgeColor = 'rgba(255,255,255,0.15)';
          let highlightColor = '#00b4d8';

          if (e.label === 'breached in' || e.label === 'exposed in') { edgeColor = 'rgba(239,68,68,0.4)'; highlightColor = '#ef4444'; }
          else if (e.label === 'vulnerable to') { edgeColor = 'rgba(249,115,22,0.4)'; highlightColor = '#f97316'; }
          else if (e.label.includes('subdomain') || e.label.includes('directory') || e.label.includes('API')) { edgeColor = 'rgba(16,185,129,0.3)'; highlightColor = '#10b981'; }

          return {
            id: i,
            from: e.from,
            to: e.to,
            label: e.label,
            color: { color: edgeColor, highlight: highlightColor },
            font: { color: edgeColor.replace('0.4', '0.8').replace('0.3', '0.8').replace('0.15', '0.5'), size: 9, face: 'Inter' },
            arrows: 'to',
            smooth: { type: 'dynamic' },
          };
        }));

        const options = {
          physics: {
            forceAtlas2Based: { gravitationalConstant: -50, centralGravity: 0.01, springLength: 100, springConstant: 0.08, damping: 0.4 },
            solver: 'forceAtlas2Based',
            stabilization: { iterations: 150 }
          },
          interaction: { hover: true, zoomView: true, dragView: true, tooltipDelay: 100, navigationButtons: true },
          layout: { improvedLayout: true },
          nodes: {
            borderWidth: 2,
            borderWidthSelected: 4
          }
        };

        if (graphNetwork) graphNetwork.destroy();
        graphNetwork = new vis.Network(container, { nodes, edges }, options);

        // Click to open URL
        graphNetwork.on('doubleClick', (params) => {
          if (params.nodes.length > 0) {
            const nodeInfo = graphData.nodes.find(n => n.id === params.nodes[0]);
            if (nodeInfo && nodeInfo.url) window.open(nodeInfo.url, '_blank');
          }
        });
      })
      .catch(err => {
        pane.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:400px;color:#ef4444">Failed to load graph: ${err.message}</div>`;
      });
  }

  function renderVulnsTab(session) {
    const pane = document.getElementById('pane-vulns');
    if (!pane) return;
    const results = session.results || [];

    const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
    const sortBySev = arr => [...arr].sort((a, b) =>
      (sevOrder[a.data?.severity?.toUpperCase()] ?? 5) - (sevOrder[b.data?.severity?.toUpperCase()] ?? 5)
    );

    // Deduplicated: Testing tab owns SQLMap, Nikto, ZAP, WebSecurityScanner, AI-validated CVEs
    // Attack Surface tab owns NmapScan, WAFDetect, SubdomainTakeover
    // This tab keeps: AI assessment, Nuclei, non-validated CVEMap/ShodanCVEDB, correlation insights
    const aiVulnAssess    = results.filter(r => r.type === 'ai_vuln_assessment');
    const nucleiFindings  = results.filter(r => r.source === 'Nuclei');
    const cveFindings     = results.filter(r => (r.source === 'CVEMap' || r.type === 'cve_findings' || r.type === 'kev_alert' || r.type === 'poc_available') && !r.data?.aiValidation)
      .sort((a, b) => {
        const typeOrder = { cve_summary: 0, kev_alert: 1, poc_available: 2, cve_findings: 3 };
        return (typeOrder[a.type] ?? 9) - (typeOrder[b.type] ?? 9);
      });
    const shodanCveFinds  = results.filter(r => r.source === 'ShodanCVEDB' && r.type === 'shodancvedb_cve' && !r.data?.aiValidation);
    const insightFindings = results.filter(r => r.type === 'correlation_insight');

    const allVulns = [
      ...aiVulnAssess, ...nucleiFindings, ...cveFindings, ...shodanCveFinds, ...insightFindings
    ];

    if (!allVulns.length) {
      pane.innerHTML = `<div style="padding:60px;text-align:center;color:var(--text-muted)">
        <svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.2" style="opacity:.2;margin-bottom:16px;display:block;margin-left:auto;margin-right:auto">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        </svg>
        <div style="font-size:16px;font-weight:600;margin-bottom:8px;color:var(--text-secondary)">No Vulnerability Data</div>
        <div style="font-size:13px;line-height:1.6">The AI vulnerability scanner runs automatically on domain scans.<br>Nikto, Nuclei, and ZAP require direct network access to the target.</div>
      </div>`;
      return;
    }

    const sev = s => (s.data?.severity || s.data?.risk || 'INFO').toUpperCase();
    const critical = allVulns.filter(r => sev(r) === 'CRITICAL').length;
    const high     = allVulns.filter(r => sev(r) === 'HIGH').length;
    const medium   = allVulns.filter(r => sev(r) === 'MEDIUM').length;
    const low      = allVulns.filter(r => !['CRITICAL','HIGH','MEDIUM'].includes(sev(r))).length;

    const riskPct = Math.min(100, critical * 30 + high * 15 + medium * 5 + low * 1);
    const riskColor = riskPct >= 70 ? '#ef4444' : riskPct >= 40 ? '#f97316' : riskPct >= 15 ? '#eab308' : '#22c55e';
    const riskLabel = riskPct >= 70 ? 'CRITICAL RISK' : riskPct >= 40 ? 'HIGH RISK' : riskPct >= 15 ? 'MEDIUM RISK' : 'LOW RISK';

    let html = `
    <div style="background:rgba(0,0,0,0.2);border:1px solid var(--border);border-radius:12px;padding:18px;margin-bottom:20px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
        <div style="font-size:13px;font-weight:600;color:var(--text-primary)">Security Posture</div>
        <div style="font-size:12px;font-weight:700;color:${riskColor};letter-spacing:.05em">${riskLabel}</div>
      </div>
      <div style="background:rgba(255,255,255,0.06);border-radius:8px;height:8px;margin-bottom:16px;overflow:hidden">
        <div style="height:8px;border-radius:8px;width:${riskPct}%;background:linear-gradient(90deg,#22c55e,#eab308,#ef4444);transition:width 1s ease"></div>
      </div>
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px">
        <div style="background:rgba(220,38,38,.1);border:1px solid rgba(220,38,38,.25);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#ef4444">${critical}</div>
          <div style="font-size:10px;color:#ef4444;font-weight:600;letter-spacing:.06em;margin-top:2px">CRITICAL</div>
        </div>
        <div style="background:rgba(234,88,12,.1);border:1px solid rgba(234,88,12,.25);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#f97316">${high}</div>
          <div style="font-size:10px;color:#f97316;font-weight:600;letter-spacing:.06em;margin-top:2px">HIGH</div>
        </div>
        <div style="background:rgba(217,119,6,.1);border:1px solid rgba(217,119,6,.25);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#fbbf24">${medium}</div>
          <div style="font-size:10px;color:#fbbf24;font-weight:600;letter-spacing:.06em;margin-top:2px">MEDIUM</div>
        </div>
        <div style="background:rgba(100,116,139,.1);border:1px solid rgba(100,116,139,.2);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#94a3b8">${low}</div>
          <div style="font-size:10px;color:#94a3b8;font-weight:600;letter-spacing:.06em;margin-top:2px">LOW / INFO</div>
        </div>
      </div>
    </div>`;

    const groups = [
      { label: 'AI Vulnerability Assessment', icon: '🤖', results: aiVulnAssess, accent: '#7c3aed' },
      { label: 'Nuclei Scan',                 icon: '☢️', results: nucleiFindings, accent: '#f97316' },
      { label: 'Known CVE Exposures',          icon: '⚠️', results: cveFindings, accent: '#eab308' },
      { label: 'Shodan CVEDB Intelligence',   icon: '🛡', results: shodanCveFinds, accent: '#818cf8' },
      { label: 'Correlation Insights',        icon: '🔗', results: insightFindings, accent: '#6366f1' },
    ].filter(g => g.results.length > 0);

    groups.forEach(g => {
      const groupCrit = g.results.filter(r => sev(r) === 'CRITICAL').length;
      const groupHigh = g.results.filter(r => sev(r) === 'HIGH').length;
      const sevChips = [
        groupCrit ? `<span style="background:rgba(239,68,68,0.15);color:#ef4444;font-size:10px;padding:2px 7px;border-radius:10px;font-weight:600">${groupCrit} CRITICAL</span>` : '',
        groupHigh ? `<span style="background:rgba(249,115,22,0.15);color:#f97316;font-size:10px;padding:2px 7px;border-radius:10px;font-weight:600">${groupHigh} HIGH</span>` : '',
      ].filter(Boolean).join('');

      html += `<div style="margin-bottom:14px">
        <div style="display:flex;align-items:center;gap:8px;padding:10px 14px;background:rgba(0,0,0,0.2);border:1px solid var(--border);border-radius:10px;margin-bottom:6px">
          <span style="font-size:16px">${g.icon}</span>
          <span style="font-weight:600;font-size:13px;color:var(--text-primary);flex:1">${esc(g.label)}</span>
          ${sevChips}
          <span style="font-size:11px;color:var(--text-muted);background:rgba(255,255,255,0.06);padding:2px 8px;border-radius:8px">${g.results.length}</span>
        </div>
        <div style="border-left:2px solid ${g.accent}33;padding-left:10px">`;
      g.results.forEach(r => { html += renderResultCard(r); });
      html += `</div></div>`;
    });

    pane.innerHTML = html;
  }

  function renderLogsTab(session) {
    const pane = document.getElementById('pane-logs');
    if (!pane) return;

    // Merge live engineLogs with session.engineStatus for historical scans
    const esMap = session.engineStatus || {};
    const merged = {};

    // Start from session engine status
    Object.entries(esMap).forEach(([name, status]) => {
      merged[name] = {
        name,
        status: status === 'completed' ? 'success' : status === 'error' ? 'error' : status,
        resultCount: null, elapsed: null, error: null, warnings: [],
      };
    });

    // Overlay live data collected during this session's SSE stream
    Object.entries(engineLogs).forEach(([name, entry]) => {
      merged[name] = { ...merged[name], ...entry };
    });

    // Also infer result counts from session results
    const resultsBySource = {};
    (session.results || []).forEach(r => {
      if (r.source) resultsBySource[r.source] = (resultsBySource[r.source] || 0) + 1;
    });
    Object.keys(merged).forEach(name => {
      if (merged[name].resultCount === null && resultsBySource[name] !== undefined) {
        merged[name].resultCount = resultsBySource[name];
      }
    });

    const entries = Object.values(merged);
    if (!entries.length) {
      pane.innerHTML = `<div style="padding:40px;text-align:center;color:var(--text-muted)">No engine log data available. Run a new scan to see per-engine diagnostics.</div>`;
      return;
    }

    // Sort: errors first, then warnings, then success
    entries.sort((a, b) => {
      const order = { error: 0, warn: 1, success: 2, running: 3 };
      return (order[a.status] ?? 4) - (order[b.status] ?? 4);
    });

    const errors  = entries.filter(e => e.status === 'error');
    const warns   = entries.filter(e => e.status === 'warn');
    const success = entries.filter(e => e.status === 'success');
    const other   = entries.filter(e => !['error','warn','success'].includes(e.status));

    const statusIcon  = s => s === 'error' ? '❌' : s === 'warn' ? '⚠️' : s === 'success' ? '✅' : '⏳';
    const statusColor = s => s === 'error' ? '#ef4444' : s === 'warn' ? '#fbbf24' : s === 'success' ? '#34d399' : '#94a3b8';
    const statusLabel = s => s === 'error' ? 'ERROR' : s === 'warn' ? 'WARNING' : s === 'success' ? 'OK' : (s || 'UNKNOWN').toUpperCase();

    let html = `<div style="margin-bottom:24px">`;

    // Summary bar
    html += `<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px">
      <div style="background:rgba(220,38,38,.1);border:1px solid rgba(220,38,38,.25);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:26px;font-weight:700;color:#ef4444">${errors.length}</div>
        <div style="font-size:11px;color:#ef4444;font-weight:600;letter-spacing:.06em;margin-top:2px">ERRORS</div>
      </div>
      <div style="background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.25);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:26px;font-weight:700;color:#fbbf24">${warns.length}</div>
        <div style="font-size:11px;color:#fbbf24;font-weight:600;letter-spacing:.06em;margin-top:2px">WARNINGS</div>
      </div>
      <div style="background:rgba(52,211,153,.1);border:1px solid rgba(52,211,153,.25);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:26px;font-weight:700;color:#34d399">${success.length}</div>
        <div style="font-size:11px;color:#34d399;font-weight:600;letter-spacing:.06em;margin-top:2px">OK</div>
      </div>
      <div style="background:rgba(148,163,184,.08);border:1px solid rgba(148,163,184,.2);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:26px;font-weight:700;color:#94a3b8">${entries.length}</div>
        <div style="font-size:11px;color:#94a3b8;font-weight:600;letter-spacing:.06em;margin-top:2px">TOTAL ENGINES</div>
      </div>
    </div>`;

    html += `<div style="background:var(--surface-2,#161b2e);border:1px solid var(--border,rgba(255,255,255,.07));border-radius:12px;overflow:hidden">
      <table style="width:100%;border-collapse:collapse;font-size:13px">
        <thead>
          <tr style="background:rgba(255,255,255,.04);text-align:left">
            <th style="padding:12px 16px;color:var(--text-muted);font-weight:600;letter-spacing:.05em;font-size:11px">ENGINE</th>
            <th style="padding:12px 16px;color:var(--text-muted);font-weight:600;letter-spacing:.05em;font-size:11px">STATUS</th>
            <th style="padding:12px 16px;color:var(--text-muted);font-weight:600;letter-spacing:.05em;font-size:11px">RESULTS</th>
            <th style="padding:12px 16px;color:var(--text-muted);font-weight:600;letter-spacing:.05em;font-size:11px">DURATION</th>
            <th style="padding:12px 16px;color:var(--text-muted);font-weight:600;letter-spacing:.05em;font-size:11px">NOTES</th>
          </tr>
        </thead>
        <tbody>`;

    entries.forEach((e, i) => {
      const clr  = statusColor(e.status);
      const icon = statusIcon(e.status);
      const lbl  = statusLabel(e.status);
      const notesArr = [];
      if (e.error)             notesArr.push(`<span style="color:#ef4444">${esc(e.error)}</span>`);
      if (e.warnings && e.warnings.length) e.warnings.forEach(w => notesArr.push(`<span style="color:#fbbf24">${esc(w)}</span>`));
      if (!notesArr.length && e.status === 'success' && e.resultCount === 0) notesArr.push(`<span style="color:var(--text-muted)">No results — may need API key or target has no exposure</span>`);

      html += `<tr style="border-top:1px solid rgba(255,255,255,.04);${i % 2 === 0 ? '' : 'background:rgba(255,255,255,.015)'}">
        <td style="padding:11px 16px;font-weight:600;color:var(--text-primary)">${esc(e.name)}</td>
        <td style="padding:11px 16px">
          <span style="display:inline-flex;align-items:center;gap:5px;background:${clr}18;border:1px solid ${clr}44;border-radius:6px;padding:3px 9px;font-size:11px;font-weight:700;color:${clr};letter-spacing:.05em">
            ${icon} ${lbl}
          </span>
        </td>
        <td style="padding:11px 16px;color:var(--text-primary)">${e.resultCount !== null ? e.resultCount : '—'}</td>
        <td style="padding:11px 16px;color:var(--text-muted);font-family:monospace">${e.elapsed || '—'}</td>
        <td style="padding:11px 16px;font-size:12px">${notesArr.join('<br>') || '<span style="color:var(--text-muted)">—</span>'}</td>
      </tr>`;
    });

    html += `</tbody></table></div></div>`;
    pane.innerHTML = html;

    // Badge on the tab button
    const tabBtn = document.getElementById('tab-logs');
    if (tabBtn) {
      tabBtn.classList.remove('has-errors', 'has-warnings');
      if (errors.length > 0)     tabBtn.classList.add('has-errors');
      else if (warns.length > 0) tabBtn.classList.add('has-warnings');
    }
  }

  async function loadSchedules() {
    try {
      const res = await fetch('/api/schedules');
      if (!res.ok) return;
      const schedules = await res.json();
      renderSchedulesList(schedules);
    } catch (e) { console.error('Failed to load schedules', e); }
  }

  function renderSchedulesList(schedules) {
    if (!dom.schedulesList) return;
    if (!schedules.length) {
      dom.schedulesList.innerHTML = '<div style="padding:20px;text-align:center;opacity:.4;font-size:13px">No schedules yet</div>';
      return;
    }
    dom.schedulesList.innerHTML = schedules.map(s => `
      <div class="history-item" style="padding:12px 16px;border-bottom:1px solid var(--border-color)">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
          <div style="flex:1;min-width:0">
            <div style="font-size:13px;font-weight:600;color:var(--text-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(s.label || s.query)}</div>
            <div style="font-size:11px;color:var(--text-muted);margin-top:2px">${esc(s.query)} · ${esc(s.queryType)} · every ${s.intervalMinutes >= 1440 ? Math.round(s.intervalMinutes/1440)+'d' : s.intervalMinutes+'m'}</div>
            <div style="font-size:10px;color:var(--text-muted);margin-top:2px">Next: ${s.nextRun ? new Date(s.nextRun).toLocaleString() : '—'} · Runs: ${s.runCount || 0}</div>
            <div style="font-size:10px;margin-top:3px">
              <span style="padding:2px 6px;border-radius:4px;background:${s.lastStatus==='success'?'rgba(16,185,129,.15)':s.lastStatus==='error'?'rgba(220,38,38,.15)':'rgba(100,116,139,.15)'};color:${s.lastStatus==='success'?'#34d399':s.lastStatus==='error'?'#f87171':'#94a3b8'}">${esc(s.lastStatus||'pending')}</span>
            </div>
          </div>
          <div style="display:flex;gap:4px;flex-shrink:0">
            <button onclick="scheduleRunNow('${s.id}')" title="Run now" style="background:rgba(0,180,216,.15);border:1px solid rgba(0,180,216,.3);border-radius:6px;padding:4px 8px;cursor:pointer;color:#00b4d8;font-size:11px">▶</button>
            <button onclick="scheduleToggle('${s.id}')" title="${s.enabled?'Pause':'Enable'}" style="background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:6px;padding:4px 8px;cursor:pointer;color:var(--text-muted);font-size:11px">${s.enabled?'⏸':'▶'}</button>
            <button onclick="scheduleDelete('${s.id}')" title="Delete" style="background:rgba(220,38,38,.1);border:1px solid rgba(220,38,38,.2);border-radius:6px;padding:4px 8px;cursor:pointer;color:#f87171;font-size:11px">✕</button>
          </div>
        </div>
      </div>
    `).join('');
  }

  async function createSchedule() {
    const query    = document.getElementById('schQuery')?.value.trim();
    const queryType = document.getElementById('schType')?.value;
    const intervalMinutes = parseInt(document.getElementById('schInterval')?.value) || 60;
    const label    = document.getElementById('schLabel')?.value.trim();
    if (!query) { alert('Please enter a target'); return; }
    try {
      const res = await fetch('/api/schedules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, queryType, intervalMinutes, label }),
      });
      if (res.ok) {
        document.getElementById('schQuery').value = '';
        document.getElementById('schLabel').value = '';
        loadSchedules();
      }
    } catch (e) { console.error('Create schedule failed', e); }
  }

  window.scheduleRunNow = async function(id) {
    try {
      await fetch(`/api/schedules/${id}/run-now`, { method: 'POST' });
      alert('Scan triggered! Check history in a moment.');
    } catch (e) { console.error(e); }
  };
  window.scheduleToggle = async function(id) {
    try { await fetch(`/api/schedules/${id}/toggle`, { method: 'POST' }); loadSchedules(); } catch (e) { console.error(e); }
  };
  window.scheduleDelete = async function(id) {
    if (!confirm('Delete this schedule?')) return;
    try { await fetch(`/api/schedules/${id}`, { method: 'DELETE' }); loadSchedules(); } catch (e) { console.error(e); }
  };

  function openDocs() {
    if (!dom.docsOverlay || !dom.docsContent) return;
    dom.docsOverlay.classList.remove('hidden');
    dom.docsContent.innerHTML = buildDocsHTML();
  }

  function buildDocsHTML() {
    return `
<style>
  .docs-h1{font-size:22px;font-weight:700;color:var(--accent-primary);margin:0 0 6px}
  .docs-h2{font-size:16px;font-weight:700;color:var(--text-primary);margin:28px 0 8px;padding-bottom:5px;border-bottom:1px solid var(--border-color);display:flex;align-items:center;gap:8px}
  .docs-h3{font-size:13px;font-weight:700;color:var(--text-secondary);margin:16px 0 6px;text-transform:uppercase;letter-spacing:.04em}
  .docs-p{font-size:13px;color:var(--text-secondary);margin:0 0 10px;line-height:1.65}
  .docs-ul{font-size:13px;color:var(--text-secondary);margin:0 0 12px;padding-left:20px;line-height:1.8}
  .docs-ul li{margin-bottom:3px}
  .docs-table{width:100%;border-collapse:collapse;margin:10px 0 18px;font-size:12px}
  .docs-table th{background:var(--bg-secondary);color:var(--text-muted);padding:7px 10px;text-align:left;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.04em}
  .docs-table td{padding:7px 10px;border-bottom:1px solid var(--border-color);color:var(--text-secondary);vertical-align:top}
  .docs-table tr:last-child td{border-bottom:none}
  .docs-table tr:hover td{background:rgba(255,255,255,0.02)}
  .docs-badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-weight:600}
  .docs-badge.red{background:rgba(220,38,38,.15);color:#f87171}
  .docs-badge.yellow{background:rgba(217,119,6,.15);color:#fbbf24}
  .docs-badge.green{background:rgba(16,185,129,.15);color:#34d399}
  .docs-badge.blue{background:rgba(0,180,216,.15);color:#00b4d8}
  .docs-badge.purple{background:rgba(124,58,237,.15);color:#a78bfa}
  .docs-arch{background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:14px;font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--text-muted);white-space:pre;overflow-x:auto;margin-bottom:12px;line-height:1.6}
  .docs-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px;margin:10px 0 18px}
  .docs-card{background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:10px;padding:12px 14px}
  .docs-card-title{font-size:12px;font-weight:700;color:var(--text-primary);margin-bottom:4px}
  .docs-card-body{font-size:11px;color:var(--text-muted);line-height:1.5}
  .docs-tip{background:rgba(0,212,255,.06);border:1px solid rgba(0,212,255,.2);border-radius:8px;padding:10px 14px;font-size:12px;color:#7dd3fc;margin:0 0 14px;line-height:1.5}
  .docs-warn{background:rgba(251,191,36,.06);border:1px solid rgba(251,191,36,.2);border-radius:8px;padding:10px 14px;font-size:12px;color:#fbbf24;margin:0 0 14px;line-height:1.5}
  .docs-danger{background:rgba(239,68,68,.06);border:1px solid rgba(239,68,68,.2);border-radius:8px;padding:10px 14px;font-size:12px;color:#f87171;margin:0 0 14px;line-height:1.5}
</style>

<div class="docs-h1">CyberInt — Platform Documentation</div>
<p class="docs-p">A comprehensive, self-hosted OSINT & threat intelligence platform with a <strong>staged pipeline architecture</strong>. <strong>73+ intelligence engines</strong> are organized across <strong>9 pipeline stages</strong>, supporting <strong>10 query types</strong> and <strong>5 scan profiles</strong>. Results flow between stages — discoveries from Stage N automatically feed Stage N+1 via a shared context. Includes rule-based + AI correlation, provenance tracking, MITRE ATT&CK mapping, real-time streaming, and multi-format export.</p>

<div class="docs-h2">1. Quick Start</div>
<div class="docs-grid">
  <div class="docs-card"><div class="docs-card-title">1 — Enter a target</div><div class="docs-card-body">Type a domain, email, IP, name, company, phone, crypto address, URL, file hash, or MAC address. Select the correct type from the pill buttons.</div></div>
  <div class="docs-card"><div class="docs-card-title">2 — Choose a scan profile</div><div class="docs-card-body">Select a profile: <strong>Full Deep Scan</strong> (all 9 stages), <strong>Quick Recon</strong> (stages 1-2), <strong>Passive Only</strong> (no active probing), <strong>Vuln Focus</strong>, or <strong>Intel Focus</strong>.</div></div>
  <div class="docs-card"><div class="docs-card-title">3 — Scan</div><div class="docs-card-body">Click <strong>Scan</strong>. The pipeline executes stages in order. Each stage's engines run in parallel — discoveries (subdomains, IPs, emails) automatically feed the next stage. The Pipeline Command Center shows real-time progress.</div></div>
  <div class="docs-card"><div class="docs-card-title">4 — Explore results</div><div class="docs-card-body">Navigate tabs: Dashboard (threat score, MITRE, IOCs), Attack Surface, Intelligence, Vulnerabilities, Social & Identity, Graph, Timeline, Pipeline (stage-by-stage breakdown), Raw, Scan Diff.</div></div>
</div>

<div class="docs-h2">2. Supported Query Types</div>
<table class="docs-table">
  <tr><th>Type</th><th>Examples</th><th>Engine Count</th><th>Key Engines</th></tr>
  <tr><td><strong>Domain</strong></td><td>example.com</td><td>~45</td><td>WHOIS, DNS, Subdomains, SSL, WAF, Nmap, Shodan, CVEMap, Nuclei</td></tr>
  <tr><td><strong>Email</strong></td><td>user@example.com</td><td>~25</td><td>BreachDetector, DeHashed, EmailProbe, WhatsMyName, DarkWeb</td></tr>
  <tr><td><strong>IP Address</strong></td><td>8.8.8.8</td><td>~15</td><td>IPGeo, ShodanFree, AbuseIPDB, GreyNoise, NmapScan</td></tr>
  <tr><td><strong>Name</strong></td><td>John Doe</td><td>~20</td><td>WhatsMyName, Blackbird, SocialMedia, Google, DuckDuckGo</td></tr>
  <tr><td><strong>Company</strong></td><td>Acme Corp</td><td>~18</td><td>CertTransparency, EmailHunter, GitHubDeep, SocialMedia</td></tr>
  <tr><td><strong>Phone</strong></td><td>+1-555-123-4567</td><td>~10</td><td>PhoneLookup, CarrierLookup, EmailProbe, SocialMedia</td></tr>
  <tr><td><strong>Crypto</strong></td><td>bc1q..., 0x...</td><td>~4</td><td>CryptoTrace (blockchain.info + Etherscan)</td></tr>
  <tr><td><strong>URL</strong></td><td>https://example.com/page</td><td>~4</td><td>URLAnalyzer (urlscan.io), PhishTank</td></tr>
  <tr><td><strong>File Hash</strong></td><td>SHA256, MD5, SHA1</td><td>~3</td><td>FileHashLookup (VirusTotal + MalwareBazaar)</td></tr>
  <tr><td><strong>MAC Address</strong></td><td>00:1A:2B:3C:4D:5E</td><td>~2</td><td>MACLookup (OUI vendor identification)</td></tr>
</table>

<div class="docs-h2">3. Pipeline Architecture — How a Scan Works</div>
<p class="docs-p">CyberInt uses a <strong>staged pipeline</strong> where engines are organized into 8 ordered phases. Output from Stage N feeds Stage N+1 via a shared <strong>ScanContext</strong> object that accumulates artifacts (subdomains, IPs, emails, live URLs, technologies, CVEs, etc.) with full provenance tracking.</p>

<div class="docs-h3">The 9 Pipeline Stages</div>
<table class="docs-table">
  <tr><th>#</th><th>Stage</th><th>Purpose</th><th>Consumes</th><th>Produces</th></tr>
  <tr><td>1</td><td><strong>Reconnaissance</strong></td><td>WHOIS, DNS, certs, subdomains, passive DNS</td><td>Raw query</td><td>Subdomains, IPs, emails, DNS records</td></tr>
  <tr><td>2</td><td><strong>Enrichment</strong></td><td>Probe live hosts, detect tech/SSL/WAF, Shodan/Censys</td><td>Subdomains, IPs</td><td>Live URLs, technologies, SSL, WAF, ports, services</td></tr>
  <tr><td>3</td><td><strong>Deep Discovery</strong></td><td>Crawl live URLs, dorking, wayback, cloud enum</td><td>Live URLs, subdomains</td><td>Login URLs, API URLs, sensitive paths, more subs</td></tr>
  <tr><td>4</td><td><strong>Enumeration & Brute-Force</strong></td><td>Subdomain, directory, API, file, backup, hidden route brute-force</td><td>Discovered targets from stages 1-3</td><td>Hidden assets, directories, APIs, backup files</td></tr>
  <tr><td>5</td><td><strong>Vulnerability</strong></td><td>Nuclei, Nikto, ZAP, SQLMap, CVE mapping</td><td>Live URLs, IPs, ports, techs</td><td>Vulnerability findings, CVE IDs</td></tr>
  <tr><td>6</td><td><strong>Intelligence</strong></td><td>Breaches, HIBP, dark web, threat feeds</td><td>Emails, domain</td><td>Breach names, credentials, threat indicators</td></tr>
  <tr><td>7</td><td><strong>Social / Person</strong></td><td>WhatsMyName, Blackbird, phone lookup</td><td>Usernames, emails, phones</td><td>Social profiles, identity data</td></tr>
  <tr><td>8</td><td><strong>Correlation & Scoring</strong></td><td>Dedup, rule correlations, threat score, IOCs, MITRE, timeline, entity graph</td><td>All results</td><td>Structured intelligence</td></tr>
  <tr><td>9</td><td><strong>AI Enrichment</strong></td><td>Deep leak hunt, FP filter, vuln analysis, attack path, exec summary</td><td>All results + correlations</td><td>Final report</td></tr>
</table>

<div class="docs-h3">Stage Execution Flow</div>
<ul class="docs-ul">
  <li><strong>Within each stage:</strong> All engines run in parallel with timeouts. Results stream to the browser via SSE in real-time.</li>
  <li><strong>Between stages:</strong> The ScanContext is updated with new discoveries. An incremental dedup runs after each stage.</li>
  <li><strong>Fan-out:</strong> Later-stage engines receive all discovered artifacts. E.g., Nuclei in Stage 4 scans all live URLs found by HTTPX in Stage 2. HIBP in Stage 5 checks all emails found in Stage 1.</li>
  <li><strong>Provenance:</strong> Every artifact tracks its discovery chain (e.g., Subfinder found subdomain -> HTTPX confirmed live -> Nuclei found SQLi).</li>
</ul>

<div class="docs-h3">Scan Profiles</div>
<table class="docs-table">
  <tr><th>Profile</th><th>Stages</th><th>Description</th><th>Est. Time</th></tr>
  <tr><td><strong>Full Deep Scan</strong></td><td>1-8</td><td>Complete pipeline — all engines, all stages</td><td>15-45 min</td></tr>
  <tr><td><strong>Quick Recon</strong></td><td>1-2</td><td>Fast passive reconnaissance only</td><td>2-5 min</td></tr>
  <tr><td><strong>Passive Only</strong></td><td>1, 5, 6, 7</td><td>No active probing — stealth mode</td><td>5-15 min</td></tr>
  <tr><td><strong>Vuln Focus</strong></td><td>1, 2, 4, 7, 8</td><td>Recon + full vulnerability assessment</td><td>10-30 min</td></tr>
  <tr><td><strong>Intel Focus</strong></td><td>1, 5, 6, 7</td><td>Breaches, dark web, social intelligence</td><td>5-10 min</td></tr>
</table>

<div class="docs-h3">Crawler Mode + Pipeline</div>
<p class="docs-p">When Crawler is enabled, the pipeline runs per-target per-wave with a <strong>shared ScanContext</strong>. Wave 1 runs the full pipeline on the initial target. New targets discovered (subdomains, emails, IPs) are queued for subsequent waves. Stages 7-8 (Correlation + AI) run once at the end after all waves complete, ensuring cross-wave correlation.</p>

<div class="docs-h2">4. Platform Architecture</div>
<div class="docs-arch">Browser (Vanilla JS + SSE) ──── Pipeline Command Center (real-time stage visualization)
  |
  v
Express Server (server.js)
  |
  +-- /api/search/stream    SSE endpoint — staged pipeline execution
  +-- /api/search/crawl     Multi-wave crawler with shared ScanContext
  +-- /api/bruteforce/scan  Subdomain + directory brute-force
  +-- /api/ai/chat          AI chat with scan context
  +-- /api/ai/config        AI provider settings (Ollama / Claude)
  +-- /api/alerts           Alert rules CRUD
  +-- /api/monitors         Continuous monitoring CRUD
  +-- /api/entity-graph     Knowledge graph queries
  +-- /api/scan-diff        Scan comparison
  +-- /api/schedules        Recurring scan scheduler
  +-- /api/settings         API key management
  +-- /api/history          Scan history CRUD
  +-- /api/export/*         DOCX, JSON, CSV, STIX export
  |
  +-- lib/pipelineExecutor.js  Pipeline orchestrator (stages 1-8)
  +-- lib/scanContext.js       Shared discovery state + provenance
  +-- lib/stageRegistry.js     Stage definitions + scan profiles
  +-- lib/engineAdapter.js     Context-aware engine wrapper + fan-out
  +-- lib/engines/*.js         73+ intelligence engines (unchanged)
  +-- lib/ollamaAI.js          AI provider (Ollama + Claude API)
  +-- lib/entityGraph.js       Knowledge graph (16 entity types, 14 edge types)
  +-- lib/alertManager.js      Alert rules engine + webhook/Slack/Discord
  +-- lib/scanDiff.js          Session comparison + delta detection
  +-- lib/continuousMonitor.js Scheduled delta scans
  +-- lib/aiCorrelator.js      AI + rule-based cross-correlation
  +-- lib/aggregator.js        Session management & result aggregation
  +-- lib/deduplicator.js      Cross-engine + per-stage deduplication
  +-- lib/threatScore.js       Composite risk scoring (0-100)
  +-- lib/iocExtractor.js      IOC extraction + STIX export
  +-- lib/mitreMapper.js       MITRE ATT&CK mapping
  +-- lib/timelineBuilder.js   Chronological timeline
  +-- lib/threatProfiler.js    Intelligence profile
  +-- lib/reportGenerator.js   DOCX report (pipeline-aware)
  +-- lib/scheduler.js         Cron-style scheduled scans
  +-- lib/db.js                JSON file-based persistence
  +-- lib/resultCache.js       In-memory cache (24h TTL)
  +-- lib/crawler.js           Lead extraction + domain pinning
  +-- config/scan-profiles.json  Scan preset definitions
  |
  +-- config/                  Runtime config (auto-created, gitignored)
  +-- scan_history/            Saved results (auto-created, gitignored)</div>

<div class="docs-h2">5. Result Tabs Explained</div>
<table class="docs-table">
  <tr><th>Tab</th><th>Shows</th><th>Key Information</th></tr>
  <tr><td><strong>Dashboard</strong></td><td>Executive overview, threat score gauge, top findings</td><td>Risk breakdown, MITRE ATT&CK heatmap, IOC summary, AI executive summary, attack path overview, recommendations, pipeline summary</td></tr>
  <tr><td><strong>Attack Surface</strong></td><td>Infrastructure, DNS, subdomains, ports, technologies</td><td>Subdomain list with live/dead status, WHOIS, DNS records, SSL/TLS, WAF detection, cloud exposure, Shodan/Censys data, port scans, IP geo. Each section collapsible with detailed per-result rendering.</td></tr>
  <tr><td><strong>Intelligence</strong></td><td>Breaches, credentials, dark web, threat feeds</td><td>HIBP, COMB, DeHashed, paste exposures, dark web/Telegram mentions, email discovery, threat feeds (AbuseCH, GreyNoise, AbuseIPDB, PhishTank), Claude breach intel. Grouped by category.</td></tr>
  <tr><td><strong>Vulnerabilities</strong></td><td>CVEs, misconfigs, vuln scan findings</td><td>Security posture score, severity breakdown, AI vuln assessment, Nuclei/Nikto/ZAP/SQLMap findings, CVE exposures, subdomain takeover, correlation insights. Grouped by scanner with provenance.</td></tr>
  <tr><td><strong>Social & Identity</strong></td><td>Social profiles, username matches, identity data</td><td>WhatsMyName, Blackbird (with behavioral profile), Gravatar, email/phone social lookup, web presence. Grouped by platform category.</td></tr>
  <tr><td><strong>Graph</strong></td><td>Interactive entity relationship graph</td><td>vis-network visualization of domains, IPs, emails, services and their relationships</td></tr>
  <tr><td><strong>Timeline</strong></td><td>Chronological event history</td><td>Severity-colored timeline of all dated findings with trend analysis</td></tr>
  <tr><td><strong>Pipeline</strong></td><td>Stage-by-stage execution breakdown</td><td>Pipeline flow visualization, per-stage engine status and timing, context snapshots, provenance highlights, data flow between stages</td></tr>
  <tr><td><strong>Raw</strong></td><td>Complete JSON/table view, engine logs</td><td>Full engine output for debugging, per-engine status table with timing and error details</td></tr>
  <tr><td><strong>Scan Diff</strong></td><td>Changes since last scan of same target</td><td>New breaches, removed findings, score change delta, new subdomains/emails</td></tr>
</table>

<div class="docs-h2">6. AI Intelligence Layer</div>
<p class="docs-p">The platform supports two AI providers. Configure in <strong>Settings > AI</strong>.</p>

<div class="docs-h3">Providers</div>
<table class="docs-table">
  <tr><th>Provider</th><th>Type</th><th>Cost</th><th>Setup</th></tr>
  <tr><td><strong>Ollama</strong></td><td>Local inference</td><td>Free</td><td>Install Ollama, pull models, set URL in Settings</td></tr>
  <tr><td><strong>Claude API</strong></td><td>Anthropic cloud</td><td>Per-token</td><td>Get API key from console.anthropic.com, enter in Settings</td></tr>
</table>

<div class="docs-h3">Two-Model Architecture</div>
<p class="docs-p">The AI uses two models for different tasks:</p>
<ul class="docs-ul">
  <li><strong>Orchestration Model</strong> (fast) — Engine pre-selection, crawler wave guidance, progressive streaming insights. Recommended: <code>llama3.2:3b</code> or <code>qwen2.5:3b</code> for Ollama, or <code>Claude Haiku</code>.</li>
  <li><strong>Analysis Model</strong> (deep) — Correlation, attack paths, vulnerability assessment, executive summaries. Recommended: <code>llama3.1:8b</code> or <code>mistral:7b</code> for Ollama, or <code>Claude Sonnet</code>.</li>
</ul>

<div class="docs-h3">AI Feature Toggles</div>
<table class="docs-table">
  <tr><th>Feature</th><th>Description</th><th>Model Used</th></tr>
  <tr><td>Engine Pre-Selection</td><td>AI picks the most relevant engines for the target before scanning</td><td>Orchestration</td></tr>
  <tr><td>Crawler Orchestration</td><td>AI controls which targets to scan next in crawler mode, wave by wave</td><td>Orchestration</td></tr>
  <tr><td>Progressive Insights</td><td>Real-time AI commentary as each engine finishes</td><td>Orchestration</td></tr>
  <tr><td>Deep Correlation</td><td>AI cross-correlates all results post-scan (augments rule-based)</td><td>Analysis</td></tr>
  <tr><td>Attack Path</td><td>Step-by-step attacker playbook from collected evidence</td><td>Analysis</td></tr>
  <tr><td>FP Filtering</td><td>AI validates social/username results, removes false positives</td><td>Orchestration</td></tr>
</table>

<div class="docs-h3">AI Chat</div>
<p class="docs-p">After a scan, click the <strong>AI</strong> floating button (bottom-right). The chat has full context of all scan results. Ask things like: "What are the most critical findings?", "Is this domain compromised?", "Summarize the attack surface".</p>

<div class="docs-h2">7. Entity Knowledge Graph</div>
<p class="docs-p">The platform builds a typed knowledge graph from scan results with <strong>16 entity types</strong> and <strong>14 relationship types</strong>.</p>
<div class="docs-h3">Entity Types</div>
<p class="docs-p">domain, ip, email, subdomain, service, technology, cve, breach, social_profile, organization, phone, certificate, asn, nameserver, crypto_wallet, file_hash</p>
<div class="docs-h3">Relationship Types</div>
<p class="docs-p">resolves_to, has_subdomain, has_email, runs_service, uses_technology, has_vulnerability, breached_in, has_profile, belongs_to, has_certificate, has_nameserver, in_asn, linked_to, registered_by</p>
<div class="docs-h3">Features</div>
<ul class="docs-ul">
  <li><strong>Confidence Propagation:</strong> Confidence scores flow through edges — high-confidence DNS records boost connected entity scores</li>
  <li><strong>Attack Path Discovery:</strong> BFS from entry points (open services, leaked credentials) to high-value targets (admin panels, databases)</li>
  <li><strong>Pivot Suggestions:</strong> The graph identifies entities worth deeper investigation based on connectivity and threat signals</li>
  <li><strong>Temporal Analysis:</strong> Track how the entity graph changes across scans over time</li>
</ul>

<div class="docs-h2">8. Alerting & Monitoring</div>
<div class="docs-h3">Alert Rules (Settings > Alerts)</div>
<p class="docs-p">Create rules that trigger when scan results match conditions. Each rule has one or more conditions and one or more actions.</p>
<table class="docs-table">
  <tr><th>Condition Field</th><th>Operators</th><th>Example</th></tr>
  <tr><td>threatScore</td><td>>, <, >=, <=, ==</td><td>threatScore > 70</td></tr>
  <tr><td>newBreaches</td><td>>, >=, ==</td><td>newBreaches > 0 (vs. previous scan)</td></tr>
  <tr><td>newSubdomains</td><td>>, >=, ==</td><td>newSubdomains >= 5</td></tr>
  <tr><td>severity</td><td>==, !=</td><td>severity == CRITICAL</td></tr>
  <tr><td>any_new</td><td>(boolean)</td><td>True if results differ from previous scan</td></tr>
</table>
<table class="docs-table">
  <tr><th>Action Type</th><th>Config Required</th><th>Description</th></tr>
  <tr><td>webhook</td><td>URL, method, headers</td><td>HTTP POST/PUT to any endpoint</td></tr>
  <tr><td>slack</td><td>Incoming webhook URL</td><td>Slack message with rich blocks</td></tr>
  <tr><td>discord</td><td>Webhook URL</td><td>Discord embed with color-coded severity</td></tr>
  <tr><td>email</td><td>Recipient address</td><td>Email notification (log-based)</td></tr>
  <tr><td>console</td><td>None</td><td>Server console log</td></tr>
</table>

<div class="docs-h3">Continuous Monitoring (Settings > Monitors)</div>
<p class="docs-p">Schedule recurring lightweight scans on targets. The monitor runs delta comparisons against the last full scan and can trigger alerts on changes.</p>
<ul class="docs-ul">
  <li>Configurable interval (minutes)</li>
  <li>Runs server-side even when browser is closed</li>
  <li>Links to alert rules for automatic notifications</li>
  <li>Tracks run count and last execution time</li>
</ul>

<div class="docs-h2">9. Scan Modes & Profiles</div>
<div class="docs-h3">Pipeline Scan (Default)</div>
<p class="docs-p">Engines execute in staged order (Recon -> Enrich -> Discover -> Vuln -> Intel -> Social -> Correlate -> AI). Discoveries from earlier stages automatically feed later stages. Choose a scan profile to control which stages run.</p>
<div class="docs-h3">Scan Profiles</div>
<ul class="docs-ul">
  <li><strong>Full Deep Scan</strong> — All 9 stages, all engines. Most thorough but slowest (15-45 min).</li>
  <li><strong>Quick Recon</strong> — Stages 1-2 only. Fast passive discovery of subdomains, IPs, technologies (2-5 min).</li>
  <li><strong>Passive Only</strong> — Stages 1, 5, 6, 7. No active probing or vuln scanning. Stealth mode (5-15 min).</li>
  <li><strong>Vuln Focus</strong> — Stages 1, 2, 4, 7, 8. Recon + full vulnerability assessment (10-30 min).</li>
  <li><strong>Intel Focus</strong> — Stages 1, 5, 6, 7. Breaches, dark web, social intelligence (5-10 min).</li>
</ul>
<div class="docs-h3">Crawler Mode</div>
<p class="docs-p">Toggle <strong>Crawler</strong> before scanning. The pipeline runs per-target per-wave with a shared ScanContext. Wave 1 scans the initial target through stages 1-6, then new targets (subdomains, emails, IPs) are extracted and queued for subsequent waves. Stages 7-8 run once at the end for cross-wave correlation. Set max waves in the crawler options.</p>
<div class="docs-h3">Brute-Force Mode</div>
<p class="docs-p">Click <strong>Brute-Force</strong> in the header. Dedicated subdomain + directory brute-force with configurable wordlists, concurrency, and live progress. Results feed into a post-scan OSINT phase automatically.</p>
<div class="docs-h3">Scheduled Scans</div>
<p class="docs-p">Click <strong>Schedules</strong> in the header. Set up recurring scans (1h, 6h, 12h, daily, weekly). The scheduler runs server-side and saves results to History. Combine with alert rules for automated monitoring.</p>

<div class="docs-h2">10. Correlation & Risk Scoring</div>
<div class="docs-h3">Auto-Correlation Patterns</div>
<ul class="docs-ul">
  <li><strong>Credential Reuse:</strong> Breach data + active social accounts = stuffing attack vector</li>
  <li><strong>Active Compromise:</strong> Infostealer logs + dark web mentions = ongoing breach</li>
  <li><strong>Ransomware Targeting:</strong> Ransomware group mention + backup exposure = CRITICAL</li>
  <li><strong>Supply Chain:</strong> GitHub key leak + org data = supply chain attack surface</li>
  <li><strong>CVE + Open Ports:</strong> NVD CVEs matched to Nmap open ports = actively exploitable</li>
  <li><strong>Typosquat + Breach:</strong> Active lookalike domain + breach records = phishing campaign</li>
  <li><strong>SQLi + Data Exposure:</strong> Injectable endpoints + breach records = data exfiltration risk</li>
  <li><strong>WAF Bypass:</strong> WAF detected + known bypass CVEs = evasion opportunity</li>
</ul>
<div class="docs-h3">Threat Score (0-100)</div>
<table class="docs-table">
  <tr><th>Dimension</th><th>Weight</th><th>Signals</th></tr>
  <tr><td>Dark Web Presence</td><td>1.6x</td><td>Forum mentions, ransomware activity, data leak channels</td></tr>
  <tr><td>Credential Risk</td><td>1.5x</td><td>Breach count, exposed passwords, infostealer logs</td></tr>
  <tr><td>Vulnerability Exposure</td><td>1.5x</td><td>CVEs, Nikto findings, SQL injection, ZAP alerts</td></tr>
  <tr><td>Data Exposure</td><td>1.4x</td><td>Paste sites, GitHub leaks, public data dumps</td></tr>
  <tr><td>Typosquatting Risk</td><td>1.3x</td><td>Active lookalike domains, brand impersonation</td></tr>
  <tr><td>Attack Surface</td><td>1.2x</td><td>Open ports, exposed admin panels, API endpoints</td></tr>
  <tr><td>Infrastructure Risk</td><td>0.8x</td><td>DNS/SSL misconfigs, header issues, tech stack exposure</td></tr>
  <tr><td>Social Exposure</td><td>0.5x</td><td>Employee profiles, email patterns, org chart</td></tr>
</table>

<div class="docs-h2">11. All 73 Intelligence Engines</div>

<div class="docs-h3">Reconnaissance & DNS (13 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>WHOIS</td><td>domain</td><td>Registrar, creation/expiry dates, nameservers, registrant org</td><td>--</td></tr>
  <tr><td>DNS</td><td>domain</td><td>A, AAAA, MX, TXT, NS, CNAME, SOA + reverse DNS</td><td>--</td></tr>
  <tr><td>DNSSecurity</td><td>domain</td><td>SPF, DMARC, DKIM, DNSSEC checks -- email spoofing risk grading</td><td>--</td></tr>
  <tr><td>CertTransparency</td><td>domain, company</td><td>crt.sh certificate transparency logs -- reveals hidden subdomains</td><td>--</td></tr>
  <tr><td>WHOISHistory</td><td>domain</td><td>Historical registrar/owner changes, privacy shield detection</td><td>--</td></tr>
  <tr><td>SSLAnalyzer</td><td>domain</td><td>TLS grade (A+ to F), cert chain, cipher suites, expiry countdown, SAN list</td><td>--</td></tr>
  <tr><td>TechDetect</td><td>domain</td><td>CMS, frameworks, libraries, CDN, WAF fingerprinting + security header grade</td><td>--</td></tr>
  <tr><td>WebScraper</td><td>domain, company, name</td><td>Page metadata, links, text extraction from landing pages</td><td>--</td></tr>
  <tr><td>Wayback</td><td>domain</td><td>Internet Archive snapshots -- finds previously exposed sensitive files</td><td>--</td></tr>
  <tr><td>BGPView</td><td>domain, ip</td><td>BGP prefix/ASN neighbors, routing data, upstream providers</td><td>--</td></tr>
  <tr><td>ASNMapper</td><td>domain</td><td>Maps ASN to CIDR blocks, org info, prefix/neighbor counts</td><td>--</td></tr>
  <tr><td>IPGeo</td><td>domain, ip</td><td>Geolocation, ISP, ASN, proxy/VPN/hosting detection per IP</td><td>--</td></tr>
  <tr><td>PassiveDNS</td><td>domain</td><td>RapidDNS + CIRCL passive DNS history -- historical IP associations</td><td>--</td></tr>
</table>

<div class="docs-h3">Subdomain & Enumeration (6 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>SubdomainEnum</td><td>domain</td><td>CT logs + DNS brute-force discovery + DNS resolution verification</td><td>--</td></tr>
  <tr><td>Subfinder</td><td>domain</td><td>Passive subdomain enumeration (ProjectDiscovery)</td><td>Binary</td></tr>
  <tr><td>URLScan</td><td>domain</td><td>URLScan.io sandbox history -- page screenshots, linked resources</td><td>--</td></tr>
  <tr><td>DomainSimilarity</td><td>domain</td><td>Typosquatting/lookalike domain generation + live resolution check</td><td>--</td></tr>
  <tr><td>CloudEnum</td><td>domain</td><td>Cloud storage bucket discovery (S3, Azure, GCP)</td><td>--</td></tr>
  <tr><td>SecretScanner</td><td>domain</td><td>Scans web pages for exposed secrets, API keys, tokens</td><td>--</td></tr>
</table>

<div class="docs-h3">Infrastructure & Network (11 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>NmapScan</td><td>domain, ip</td><td>TCP port scan + optional nmap service/version detection</td><td>nmap (optional)</td></tr>
  <tr><td>WAFDetect</td><td>domain</td><td>WAF fingerprinting -- 15 signatures (Cloudflare, Akamai, AWS WAF, etc.)</td><td>--</td></tr>
  <tr><td>ShodanFree</td><td>domain, ip</td><td>Shodan InternetDB -- open ports, CVEs, tags (no key needed)</td><td>--</td></tr>
  <tr><td>Shodan</td><td>domain</td><td>Full Shodan API -- service banners, historical data, vulns</td><td>shodan key</td></tr>
  <tr><td>Censys</td><td>domain</td><td>Certificate + host search -- exposed services, TLS map</td><td>censys key</td></tr>
  <tr><td>FullHunt</td><td>domain</td><td>Attack surface discovery platform</td><td>fullhunt key</td></tr>
  <tr><td>Netlas</td><td>domain</td><td>Internet scanner data and asset discovery</td><td>netlas key</td></tr>
  <tr><td>SecurityTrails</td><td>domain</td><td>Historical DNS, IP, and domain intelligence</td><td>securitytrails key</td></tr>
  <tr><td>AbuseIPDB</td><td>domain, ip</td><td>IP abuse score + report history (1000 free checks/day)</td><td>abuseipdb key</td></tr>
  <tr><td>GreyNoise</td><td>domain, ip</td><td>Internet scanner classification -- benign vs. malicious noise</td><td>--</td></tr>
  <tr><td>MACLookup</td><td>mac</td><td>OUI vendor identification from MAC address</td><td>--</td></tr>
</table>

<div class="docs-h3">Web Probing & Crawling (4 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>HTTPXProbe</td><td>domain</td><td>Probe live hosts -- status codes, redirect chains, tech stack, response headers</td><td>httpx binary</td></tr>
  <tr><td>KatanaCrawl</td><td>domain</td><td>JS-aware deep web crawl -- endpoints, forms, sensitive paths</td><td>katana binary</td></tr>
  <tr><td>WebScreenshot</td><td>domain</td><td>Captures visual screenshot of target website</td><td>--</td></tr>
  <tr><td>MetaExtractor</td><td>domain</td><td>HEAD requests to common paths (robots.txt, sitemap.xml, etc.) for metadata</td><td>--</td></tr>
</table>

<div class="docs-h3">Vulnerability & Security (7 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>NucleiScan</td><td>domain</td><td>Template-based vuln scanning (CVEs, misconfigs, exposures) -- 8000+ templates</td><td>nuclei binary</td></tr>
  <tr><td>CVEMap</td><td>domain</td><td>Maps detected technologies to known CVEs via NVD; flags KEV entries</td><td>--</td></tr>
  <tr><td>WebSecurityScanner</td><td>domain</td><td>Probes for sensitive files, admin panels, misconfigs, missing headers</td><td>--</td></tr>
  <tr><td>Nikto</td><td>domain, ip</td><td>Web server vulnerability scanner -- misconfigs, exposed files, outdated software</td><td>nikto binary</td></tr>
  <tr><td>SQLMap</td><td>domain</td><td>SQL injection detection across discovered forms/params (detection-only)</td><td>sqlmap binary</td></tr>
  <tr><td>ZAPScan</td><td>domain</td><td>OWASP ZAP passive + active scanning -- OWASP Top 10</td><td>ZAP daemon</td></tr>
  <tr><td>PhishTank</td><td>domain, url</td><td>URLhaus + PhishTank malware/phishing URL detection</td><td>--</td></tr>
</table>

<div class="docs-h3">Breach & Dark Web (9 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>BreachDetector</td><td>email, domain, name, company, phone</td><td>Multi-source: COMB/ProxyNova, XposedOrNot analytics, HIBP, DDG dorks, DeHashed</td><td>dehashed (opt)</td></tr>
  <tr><td>DeHashed</td><td>domain, email</td><td>Credential database -- usernames, passwords, hashes, phone numbers</td><td>dehashed key</td></tr>
  <tr><td>HIBP</td><td>email</td><td>Have I Been Pwned official breach database</td><td>hibp key</td></tr>
  <tr><td>LeakCheck</td><td>email</td><td>LeakCheck.io breach records with source detail</td><td>leakcheck key</td></tr>
  <tr><td>PasteMonitor</td><td>email, domain, name, company</td><td>Pastebin, Ghostbin, and paste site monitoring for leaked data</td><td>--</td></tr>
  <tr><td>DarkWeb</td><td>all types</td><td>Dark web mentions via DDG + RansomWatch ransomware group tracker</td><td>--</td></tr>
  <tr><td>Telegram</td><td>all types</td><td>Telegram channel search for target mentions in threat actor channels</td><td>--</td></tr>
  <tr><td>GitHubDeep</td><td>domain, email, company</td><td>GitHub code search -- exposed credentials, API keys, config files</td><td>--</td></tr>
  <tr><td>GitLabSecrets</td><td>domain, email</td><td>GitLab API + Sourcegraph search for code exposure</td><td>--</td></tr>
</table>

<div class="docs-h3">Social & Identity (10 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>WhatsMyName</td><td>name, email, company, domain</td><td>Username enumeration across 300+ platforms with strict FP reduction</td><td>--</td></tr>
  <tr><td>Blackbird</td><td>name, email, company</td><td>Cross-platform account discovery with behavioral profiling</td><td>--</td></tr>
  <tr><td>SocialMedia</td><td>name, company, email</td><td>Social media presence search and profiling</td><td>--</td></tr>
  <tr><td>EmailHunter</td><td>domain, email, name</td><td>Email pattern discovery via pattern inference</td><td>--</td></tr>
  <tr><td>Hunter</td><td>domain, email</td><td>Corporate email discovery via Hunter.io API</td><td>hunter key</td></tr>
  <tr><td>EmailProbe</td><td>email, phone</td><td>Gravatar profile, social platform linking, email verification</td><td>--</td></tr>
  <tr><td>PhoneLookup</td><td>phone</td><td>Carrier, country, type, spam score for phone numbers</td><td>--</td></tr>
  <tr><td>CarrierLookup</td><td>phone</td><td>Phone number parsing -- carrier, type, country via libphonenumber</td><td>--</td></tr>
  <tr><td>SMTPProbe</td><td>email</td><td>SMTP RCPT TO email existence verification</td><td>--</td></tr>
  <tr><td>ReverseImage</td><td>email, name</td><td>Gravatar reverse image lookup -- links email to profile picture</td><td>--</td></tr>
</table>

<div class="docs-h3">Threat Intelligence (5 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>VTDeep</td><td>domain, ip</td><td>VirusTotal deep analysis -- 70+ AV engines, URL/IP/domain reputation</td><td>virustotal key</td></tr>
  <tr><td>ThreatFeed</td><td>domain</td><td>Open threat feed aggregation -- malicious activity indicators</td><td>--</td></tr>
  <tr><td>AbuseCH</td><td>domain, email, ip</td><td>URLhaus + ThreatFox IOC feeds -- malware C2 infrastructure</td><td>--</td></tr>
  <tr><td>CryptoTrace</td><td>crypto</td><td>BTC (blockchain.info) + ETH (Etherscan) wallet/transaction analysis</td><td>etherscan (opt)</td></tr>
  <tr><td>FileHashLookup</td><td>hash</td><td>VirusTotal + MalwareBazaar file hash reputation check</td><td>virustotal (opt)</td></tr>
</table>

<div class="docs-h3">Search & Dorking (4 engines)</div>
<table class="docs-table">
  <tr><th>Engine</th><th>Types</th><th>Description</th><th>Requires</th></tr>
  <tr><td>Google</td><td>name, company, domain, email, phone</td><td>Google advanced search operators for exposed data</td><td>--</td></tr>
  <tr><td>DuckDuckGo</td><td>all types</td><td>DDG search for public mentions (no CAPTCHA)</td><td>--</td></tr>
  <tr><td>DeepDork</td><td>domain, company, email, name, phone</td><td>50+ targeted Google dork queries for deep exposure discovery</td><td>--</td></tr>
  <tr><td>URLAnalyzer</td><td>domain, url</td><td>urlscan.io submission + PhishTank lookup for URL analysis</td><td>--</td></tr>
</table>

<div class="docs-h2">12. Why Engines Return 0 Results</div>
<div class="docs-tip">This is normal. Engines exit early when requirements aren't met rather than making failing requests.</div>
<table class="docs-table">
  <tr><th>Reason</th><th>Affected Engines</th><th>Fix</th></tr>
  <tr><td>No API key configured</td><td>Shodan, Censys, VirusTotal, SecurityTrails, Hunter, DeHashed, LeakCheck, FullHunt, Netlas, AbuseIPDB, HIBP</td><td>Settings > API Keys</td></tr>
  <tr><td>CLI binary not installed</td><td>Nmap, Nikto, SQLMap, Katana, Subfinder, HTTPX, Nuclei</td><td>See External Tool Setup</td></tr>
  <tr><td>Wrong query type</td><td>e.g., WAFDetect needs domain, MACLookup needs mac</td><td>Select correct type</td></tr>
  <tr><td>Target not in data source</td><td>Any engine</td><td>Normal -- target may not appear</td></tr>
  <tr><td>Rate limited / CAPTCHA</td><td>Google, some web scrapers</td><td>Wait and retry, or use DDG</td></tr>
</table>

<div class="docs-h2">13. Pipeline Command Center</div>
<p class="docs-p">During a scan, the Pipeline Command Center shows real-time stage-by-stage execution with three panels:</p>
<ul class="docs-ul">
  <li><strong>Stage Flow Bar (top):</strong> Horizontal connected nodes showing all pipeline stages. States: queued (gray), running (cyan pulse), complete (green), error (red). Shows discovery counts below each completed stage.</li>
  <li><strong>Engine Detail (left):</strong> Shows engines in the active stage with status icons (pending, running, done, error), elapsed time, and result count. Progress within stage (e.g., "4/12 engines complete").</li>
  <li><strong>Discovery Feed (right):</strong> Real-time scrolling list of artifacts as they are discovered. Color-coded by type: blue=subdomain, cyan=IP, purple=email, red=CVE. New entries animate in.</li>
  <li><strong>Live Context Stats:</strong> Counters that increment in real-time — subdomains, IPs, emails, live URLs, technologies, ports, CVEs, breaches.</li>
  <li><strong>Console Log (collapsible):</strong> Detailed per-engine logs with filter buttons (All/Success/Errors/Warnings/System).</li>
</ul>
<p class="docs-p">After the scan, the <strong>Pipeline tab</strong> in results shows the complete execution breakdown: stage-by-stage detail, engine timings, context snapshots at each stage transition, and provenance chains.</p>

<div class="docs-h2">14. Export Formats</div>
<table class="docs-table">
  <tr><th>Format</th><th>Description</th><th>Use Case</th></tr>
  <tr><td><strong>DOCX</strong></td><td>31-section professional report with exec summary, MITRE mapping, IOCs, correlation analysis</td><td>Stakeholder briefings, compliance</td></tr>
  <tr><td><strong>JSON</strong></td><td>Complete raw session data with all engine outputs</td><td>SIEM ingestion, downstream tooling</td></tr>
  <tr><td><strong>CSV</strong></td><td>Tabular findings for spreadsheet analysis</td><td>Data analysis, filtering</td></tr>
  <tr><td><strong>STIX</strong></td><td>Structured Threat Information Expression (IOCs only)</td><td>Threat intelligence sharing, CTI platforms</td></tr>
</table>

<div class="docs-h2">15. External Tool Setup</div>
<div class="docs-p"><strong>Full requirements list:</strong> See <code>REQUIREMENTS.md</code> in the project root for all npm dependencies, optional CLI tools, AI setup instructions, and API key details with signup links.</div>
<div class="docs-h3">ProjectDiscovery Suite (recommended)</div>
<div class="docs-arch">go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates</div>
<div class="docs-h3">Nmap</div>
<div class="docs-arch">brew install nmap        # macOS
apt install nmap         # Debian/Ubuntu</div>
<div class="docs-h3">Nikto</div>
<div class="docs-arch">brew install nikto       # macOS
apt install nikto        # Debian/Ubuntu</div>
<div class="docs-h3">SQLMap</div>
<div class="docs-arch">pip install sqlmap
# or: brew install sqlmap</div>
<div class="docs-h3">OWASP ZAP</div>
<div class="docs-arch"># Download from zaproxy.org, or via Docker:
docker run -u zap -p 8080:8080 owasp/zap2docker-stable \\
  zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.disablekey=true</div>
<div class="docs-h3">Ollama (for local AI)</div>
<div class="docs-arch">curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.2:3b      # Fast model
ollama pull llama3.1:8b      # Deep model</div>

<div class="docs-h2">16. API Keys Reference</div>
<div class="docs-warn">Open <strong>Settings > API Keys</strong> to configure. Keys are stored locally in <code>config/api-keys.json</code> and never transmitted to third parties.</div>
<table class="docs-table">
  <tr><th>Service</th><th>Key Field(s)</th><th>Free Tier</th><th>What It Unlocks</th></tr>
  <tr><td>Shodan</td><td>shodan</td><td>Limited</td><td>Full host scan, service banners, historical data, CVE mapping</td></tr>
  <tr><td>Censys</td><td>censys + secret</td><td>250 queries/month</td><td>Certificate + host enumeration</td></tr>
  <tr><td>Have I Been Pwned</td><td>hibp</td><td>Paid only</td><td>Official HIBP breach database</td></tr>
  <tr><td>VirusTotal</td><td>virustotal</td><td>500 req/day</td><td>70+ AV scan, URL/IP/domain reputation</td></tr>
  <tr><td>SecurityTrails</td><td>securitytrails</td><td>50 queries/month</td><td>Historical DNS and IP intelligence</td></tr>
  <tr><td>Hunter.io</td><td>hunter</td><td>25 searches/month</td><td>Corporate email discovery</td></tr>
  <tr><td>Intelligence X</td><td>intelx</td><td>Limited</td><td>Dark web and public data index</td></tr>
  <tr><td>DeHashed</td><td>dehashed + dehashed_email</td><td>Paid only</td><td>Credential database: passwords, hashes</td></tr>
  <tr><td>LeakCheck</td><td>leakcheck</td><td>Limited</td><td>Email-specific breach records</td></tr>
  <tr><td>AbuseIPDB</td><td>abuseipdb</td><td>1000 checks/day</td><td>IP reputation and abuse reports</td></tr>
  <tr><td>Etherscan</td><td>etherscan</td><td>Free</td><td>Ethereum wallet/transaction analysis</td></tr>
  <tr><td>WiGLE</td><td>wigle</td><td>Free</td><td>WiFi network OSINT lookup</td></tr>
  <tr><td>RapidAPI</td><td>rapidapi</td><td>Varies</td><td>Various API marketplace services</td></tr>
</table>

<div class="docs-h2">17. Settings Tabs Reference</div>
<table class="docs-table">
  <tr><th>Tab</th><th>Purpose</th></tr>
  <tr><td><strong>API Keys</strong></td><td>Add/edit API keys for premium engines. Shows which keys are configured and which are missing.</td></tr>
  <tr><td><strong>Timeouts</strong></td><td>Override default timeout per engine. Useful for slow networks or rate-limited APIs.</td></tr>
  <tr><td><strong>Integrations</strong></td><td>Manage external CLI tools. Install, update, and verify binary availability.</td></tr>
  <tr><td><strong>AI</strong></td><td>Choose AI provider (Ollama or Claude API), configure models, toggle AI features (pre-selection, insights, correlation, attack paths, FP filtering).</td></tr>
  <tr><td><strong>Alerts</strong></td><td>Create/edit alert rules with conditions and actions (webhook, Slack, Discord).</td></tr>
  <tr><td><strong>Monitors</strong></td><td>Set up continuous monitoring with interval-based delta scans.</td></tr>
</table>

<div class="docs-h2">18. Deploying to Another Machine / GitHub</div>
<div class="docs-h3">Push to GitHub</div>
<div class="docs-arch"># Initialize git (if not already)
cd /path/to/cyberint
git init
git add -A
git commit -m "Initial commit"

# Create repo on github.com, then:
git remote add origin https://github.com/YOUR_USERNAME/cyberint.git
git branch -M main
git push -u origin main</div>
<div class="docs-tip">The <code>.gitignore</code> excludes <code>node_modules/</code>, <code>config/</code> (API keys), and <code>scan_history/</code> automatically. Your secrets stay local.</div>

<div class="docs-h3">Install on a New Machine</div>
<div class="docs-arch"># 1. Clone
git clone https://github.com/YOUR_USERNAME/cyberint.git
cd cyberint

# 2. Install dependencies
npm install

# 3. Create config directory (auto-created on first run too)
mkdir -p config

# 4. Start
npm start
# Server starts on http://localhost:3000

# 5. (Optional) Add API keys in Settings > API Keys
# 6. (Optional) Install external tools (subfinder, nmap, etc.)
# 7. (Optional) Configure AI in Settings > AI</div>

<div class="docs-h3">Transfer Without Git (ZIP/SCP)</div>
<div class="docs-arch"># On source machine -- create archive
tar czf cyberint.tar.gz \\
  --exclude='node_modules' \\
  --exclude='config' \\
  --exclude='scan_history' \\
  --exclude='.DS_Store' \\
  cyberint/

# Transfer
scp cyberint.tar.gz user@target:/path/to/

# On target machine
tar xzf cyberint.tar.gz
cd cyberint
npm install
npm start</div>

<div class="docs-h3">Requirements</div>
<ul class="docs-ul">
  <li><strong>Node.js 18+</strong> (download from nodejs.org)</li>
  <li><strong>npm</strong> (included with Node.js)</li>
  <li>No database required (file-based storage)</li>
  <li>Works on macOS, Linux, and Windows (WSL recommended)</li>
  <li>Default port: 3000 (change with <code>PORT=8080 npm start</code>)</li>
  <li>See <code>REQUIREMENTS.md</code> for the complete list of dependencies, optional tools, and API key signup links</li>
</ul>

<div class="docs-danger"><strong>Security Notice:</strong> This platform is designed for authorized security testing, defensive security, and educational purposes only. Ensure you have proper authorization before scanning any target.</div>
`;
  }

  //  AI CHAT MODULE
  const chatState = { history: [], sessionId: null, busy: false };

  function showAIChatFab(session) {
    const fab = document.getElementById('aiChatFab');
    if (!fab || !session) return;
    chatState.sessionId = session._historyFilename || session.id;
    const subtitle = `${session.query || ''} — ${(session.results || []).filter(r => r.confidence > 0).length} findings`;
    const el = document.getElementById('aiChatSubtitle');
    if (el) el.textContent = subtitle;
    fab.classList.remove('hidden');
  }

  function openAIChat() {
    const panel = document.getElementById('aiChatPanel');
    const overlay = document.getElementById('aiChatOverlay');
    if (!panel) return;
    panel.classList.remove('hidden');
    requestAnimationFrame(() => { panel.classList.add('open'); overlay.classList.remove('hidden'); });
    document.getElementById('aiChatInput')?.focus();
  }

  function closeAIChat() {
    const panel = document.getElementById('aiChatPanel');
    const overlay = document.getElementById('aiChatOverlay');
    if (!panel) return;
    panel.classList.remove('open');
    overlay.classList.add('hidden');
    setTimeout(() => panel.classList.add('hidden'), 300);
  }

  document.getElementById('aiChatFab')?.addEventListener('click', openAIChat);
  document.getElementById('aiChatClose')?.addEventListener('click', closeAIChat);
  document.getElementById('aiChatOverlay')?.addEventListener('click', closeAIChat);

  // Auto-resize textarea
  document.getElementById('aiChatInput')?.addEventListener('input', function() {
    this.style.height = 'auto';
    this.style.height = Math.min(this.scrollHeight, 120) + 'px';
  });

  document.getElementById('aiChatInput')?.addEventListener('keydown', function(e) {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChatMessage(); }
  });
  document.getElementById('aiChatSend')?.addEventListener('click', sendChatMessage);

  window.aiChatSuggest = function(btn) {
    const input = document.getElementById('aiChatInput');
    if (input) { input.value = btn.textContent; sendChatMessage(); }
  };

  function appendChatMsg(role, content) {
    const container = document.getElementById('aiChatMessages');
    if (!container) return;

    // Remove welcome screen on first message
    const welcome = container.querySelector('.ai-chat-welcome');
    if (welcome) welcome.remove();

    const avatar = role === 'user' ? '👤' : '🤖';
    const msg = document.createElement('div');
    msg.className = `ai-msg ${role}`;
    msg.innerHTML = `
      <div class="ai-msg-avatar">${avatar}</div>
      <div class="ai-msg-bubble">${role === 'assistant' ? renderMarkdown(content) : esc(content)}</div>`;
    container.appendChild(msg);
    container.scrollTop = container.scrollHeight;
    return msg;
  }

  function appendTypingIndicator() {
    const container = document.getElementById('aiChatMessages');
    if (!container) return null;
    const el = document.createElement('div');
    el.className = 'ai-msg assistant ai-msg-typing';
    el.id = 'aiTypingIndicator';
    el.innerHTML = `<div class="ai-msg-avatar">🤖</div>
      <div class="ai-msg-bubble"><div class="ai-typing-dot"></div><div class="ai-typing-dot"></div><div class="ai-typing-dot"></div></div>`;
    container.appendChild(el);
    container.scrollTop = container.scrollHeight;
    return el;
  }

  function renderMarkdown(text) {
    if (!text) return '';
    return text
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      // code blocks
      .replace(/```[\w]*\n?([\s\S]*?)```/g, '<pre style="background:rgba(0,0,0,0.3);padding:8px 10px;border-radius:6px;overflow-x:auto;font-size:11px;margin:6px 0"><code>$1</code></pre>')
      // inline code
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      // bold
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      // italic
      .replace(/\*([^*]+)\*/g, '<em>$1</em>')
      // headers
      .replace(/^### (.+)$/gm, '<div style="font-weight:700;color:var(--text-primary);margin:8px 0 4px">$1</div>')
      .replace(/^## (.+)$/gm,  '<div style="font-weight:700;font-size:14px;color:var(--text-primary);margin:10px 0 4px;border-bottom:1px solid var(--border);padding-bottom:4px">$1</div>')
      .replace(/^# (.+)$/gm,   '<div style="font-weight:700;font-size:15px;color:var(--text-primary);margin:10px 0 5px">$1</div>')
      // lists
      .replace(/^\s*[-*•] (.+)$/gm, '<li>$1</li>')
      .replace(/(<li>[\s\S]*?<\/li>)/g, '<ul style="margin:4px 0">$1</ul>')
      // numbered lists
      .replace(/^\d+\. (.+)$/gm, '<li>$1</li>')
      // line breaks
      .replace(/\n{2,}/g, '<br><br>')
      .replace(/\n/g, '<br>');
  }

  async function sendChatMessage() {
    const input = document.getElementById('aiChatInput');
    const sendBtn = document.getElementById('aiChatSend');
    const message = input?.value.trim();
    if (!message || chatState.busy || !chatState.sessionId) return;

    input.value = '';
    input.style.height = 'auto';
    chatState.busy = true;
    if (sendBtn) sendBtn.disabled = true;

    appendChatMsg('user', message);
    const typingEl = appendTypingIndicator();

    try {
      const res = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sessionId: chatState.sessionId, message, history: chatState.history }),
      });

      let data;
      try { data = await res.json(); }
      catch (_) { throw new Error('Server returned invalid response — please restart the server and try again.'); }

      typingEl?.remove();

      if (!res.ok || data.error) {
        appendChatMsg('assistant', `⚠️ ${data.error || 'Request failed'}`);
      } else {
        chatState.history.push({ role: 'user', content: message });
        chatState.history.push({ role: 'assistant', content: data.response });
        if (chatState.history.length > 20) chatState.history = chatState.history.slice(-20);
        appendChatMsg('assistant', data.response);
      }
    } catch (e) {
      typingEl?.remove();
      appendChatMsg('assistant', `⚠️ Network error: ${e.message}`);
    } finally {
      chatState.busy = false;
      if (sendBtn) sendBtn.disabled = false;
      input?.focus();
    }
  }

  function renderTimelineTab(session) {
    const pane = document.getElementById('pane-timeline');
    if (!pane) return;
    const timeline = session.timeline;
    if (!timeline || !timeline.events || timeline.events.length === 0) {
      pane.innerHTML = '<div class="empty-state"><p>No timeline data available</p></div>';
      return;
    }
    let html = '<div class="timeline-container">';
    html += '<div style="padding:14px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:10px;margin-bottom:16px">';
    html += '<div style="font-weight:600;margin-bottom:8px">Timeline Analysis</div>';
    html += '<div style="font-size:13px;color:var(--text-secondary)">';
    html += esc(timeline.totalEvents + ' events | Trend: ' + (timeline.analysis?.trend || 'N/A') + ' | Span: ' + (timeline.analysis?.timespan || 'N/A'));
    html += '</div></div>';
    html += '<div style="position:relative;padding-left:30px;border-left:2px solid var(--border-color);margin-left:16px">';
    timeline.events.slice(0, 100).forEach(function(evt) {
      var severityColor = evt.severity === 'CRITICAL' ? '#ef4444' : evt.severity === 'HIGH' ? '#f97316' : evt.severity === 'MEDIUM' ? '#f59e0b' : '#10b981';
      html += '<div style="position:relative;margin-bottom:14px;padding:12px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:8px">';
      html += '<div style="position:absolute;left:-38px;top:14px;width:12px;height:12px;border-radius:50%;background:' + severityColor + ';border:2px solid var(--bg-primary)"></div>';
      html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">';
      html += '<span style="font-weight:600;font-size:13px;color:var(--text-primary)">' + esc(evt.title || evt.type) + '</span>';
      html += '<span style="font-size:11px;color:var(--text-muted)">' + esc(evt.date || '') + '</span>';
      html += '</div>';
      html += '<div style="font-size:12px;color:var(--text-secondary)">' + esc(evt.description || evt.detail || '') + '</div>';
      if (evt.source) html += '<div style="font-size:11px;color:var(--text-muted);margin-top:4px">Source: ' + esc(evt.source) + '</div>';
      html += '</div>';
    });
    html += '</div></div>';
    pane.innerHTML = html;
  }

  function renderAttackPathTab(session) {
    const pane = document.getElementById('pane-attackpath');
    if (!pane) return;
    let ap = session.attackPath;
    if (!ap) {
      const apResult = (session.results || []).find(function(r) { return r.type === 'ai_attack_path'; });
      if (!apResult) { pane.innerHTML = '<div class="empty-state"><p>No attack path data. Enable AI attack path in Settings.</p></div>'; return; }
      ap = apResult.data;
    }
    if (!ap || (typeof ap === 'object' && !ap.attackPath && !ap.attackFeasibility && !ap.urgentActions)) {
      pane.innerHTML = '<div class="empty-state"><p>No attack path data. Enable AI attack path in Settings.</p></div>';
      return;
    }
    var feasColor = ap.attackFeasibility === 'TRIVIAL' ? '#ef4444' : ap.attackFeasibility === 'EASY' ? '#f97316' : ap.attackFeasibility === 'MODERATE' ? '#f59e0b' : '#10b981';
    let html = '<div>';

    html += '<div style="padding:16px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:10px;margin-bottom:16px">';
    html += '<div style="display:flex;align-items:center;gap:12px;margin-bottom:10px">';
    html += '<span style="font-size:20px">&#9876;&#65039;</span>';
    html += '<div><div style="font-weight:700;font-size:15px">Attack Feasibility: <span style="color:' + feasColor + '">' + esc(ap.attackFeasibility || 'UNKNOWN') + '</span></div>';
    if (ap.estimatedTime) html += '<div style="font-size:12px;color:var(--text-muted);margin-top:2px">&#9201; Estimated attack time: <strong>' + esc(ap.estimatedTime) + '</strong></div>';
    html += '</div></div>';
    if (ap.impactAssessment) html += '<div style="font-size:13px;color:var(--text-secondary);line-height:1.6;margin-top:8px">' + esc(ap.impactAssessment) + '</div>';
    html += '</div>';

    var steps = ap.attackPath || [];
    if (steps.length > 0) {
      html += '<div style="font-weight:600;font-size:14px;margin-bottom:12px">Attack Chain (' + steps.length + ' steps)</div>';
      steps.forEach(function(step, i) {
        var sevColor = step.severity === 'CRITICAL' ? '#ef4444' : step.severity === 'HIGH' ? '#f97316' : step.severity === 'MEDIUM' ? '#eab308' : '#64748b';
        html += '<div class="attack-step" style="border-left:3px solid ' + sevColor + '">';
        html += '<div class="attack-step-num" style="background:' + feasColor + '20;color:' + feasColor + '">' + (i + 1) + '</div>';
        html += '<div style="flex:1">';
        // Phase + severity badge
        html += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">';
        if (step.phase) html += '<span style="font-size:10px;font-weight:700;color:' + sevColor + ';text-transform:uppercase;letter-spacing:.04em">' + esc(step.phase) + '</span>';
        if (step.severity) html += '<span class="severity-badge ' + (step.severity || '').toLowerCase() + '" style="font-size:10px">' + esc(step.severity) + '</span>';
        if (step.tool) html += '<span style="font-size:10px;padding:1px 6px;border-radius:4px;background:rgba(0,180,216,0.1);color:var(--accent-cyan);font-family:var(--font-mono)">' + esc(step.tool) + '</span>';
        html += '</div>';
        // Action (main text)
        html += '<div style="font-weight:600;font-size:13px;color:var(--text-primary)">' + esc(step.action || step.description || 'Step ' + (i + 1)) + '</div>';
        // Evidence
        if (step.evidence) html += '<div style="font-size:12px;color:var(--text-muted);margin-top:4px;font-style:italic">Evidence: ' + esc(step.evidence) + '</div>';
        html += '</div></div>';
      });
    }

    var urgent = ap.urgentActions || ap.recommendations || [];
    if (urgent.length > 0) {
      html += '<div style="font-weight:600;font-size:14px;margin:20px 0 10px;color:#ef4444">&#128680; Urgent Defensive Actions</div>';
      urgent.forEach(function(action) {
        html += '<div style="padding:10px 14px;background:rgba(239,68,68,0.07);border:1px solid rgba(239,68,68,0.15);border-left:3px solid rgba(239,68,68,0.5);border-radius:8px;margin-bottom:8px;font-size:13px;color:var(--text-secondary)">' + esc(action) + '</div>';
      });
    }

    html += '</div>';
    pane.innerHTML = html;
  }

  function renderDiffTab(session) {
    const pane = document.getElementById('pane-diff');
    if (!pane) return;
    if (!session._diff) { pane.innerHTML = '<div class="empty-state"><p>No comparison data. Run a scan on a previously scanned target to see changes.</p></div>'; return; }
    const diff = session._diff;
    let html = '<div>';
    html += '<div style="padding:14px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:10px;margin-bottom:16px">';
    html += '<div style="font-weight:600;margin-bottom:8px">Scan Comparison</div>';
    var sc = diff.scoreChange || 0;
    var scColor = sc > 0 ? '#ef4444' : sc < 0 ? '#10b981' : 'var(--text-muted)';
    html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px">';
    html += '<div style="text-align:center"><div class="diff-score-change" style="color:' + scColor + '">' + (sc > 0 ? '+' : '') + sc + '</div><div style="font-size:11px;color:var(--text-muted)">Score Change</div></div>';
    html += '<div style="text-align:center"><div style="font-size:20px;font-weight:700;color:#ef4444">+' + (diff.summary?.newBreaches || 0) + '</div><div style="font-size:11px;color:var(--text-muted)">New Breaches</div></div>';
    html += '<div style="text-align:center"><div style="font-size:20px;font-weight:700;color:#3b82f6">+' + (diff.summary?.newSubdomains || 0) + '</div><div style="font-size:11px;color:var(--text-muted)">New Subdomains</div></div>';
    html += '<div style="text-align:center"><div style="font-size:20px;font-weight:700;color:#f59e0b">+' + (diff.summary?.newEmails || 0) + '</div><div style="font-size:11px;color:var(--text-muted)">New Emails</div></div>';
    html += '</div></div>';
    if (diff.added && diff.added.length > 0) {
      html += '<div style="font-weight:600;font-size:14px;margin-bottom:10px;color:#10b981">+ ' + diff.added.length + ' New Findings</div>';
      diff.added.slice(0, 50).forEach(function(r) {
        html += '<div class="diff-added"><span style="font-weight:600">[' + esc(r.source) + ']</span> ' + esc(r.type) + ' — ' + esc(r.data?.email || r.data?.domain || r.data?.ip || r.data?.name || '') + '</div>';
      });
    }
    if (diff.removed && diff.removed.length > 0) {
      html += '<div style="font-weight:600;font-size:14px;margin:14px 0 10px;color:#ef4444">- ' + diff.removed.length + ' Removed</div>';
      diff.removed.slice(0, 20).forEach(function(r) {
        html += '<div class="diff-removed"><span style="font-weight:600">[' + esc(r.source) + ']</span> ' + esc(r.type) + '</div>';
      });
    }
    html += '</div>';
    pane.innerHTML = html;
  }

  window.pivotSearch = function(query, type) {
    if (!query || !type) return;
    document.querySelectorAll('.type-btn').forEach(function(b) { b.classList.remove('active'); });
    var typeBtn = document.getElementById('type-' + type);
    if (typeBtn) typeBtn.classList.add('active');
    state.currentType = type;
    dom.searchInput.value = query;
    dom.searchInput.placeholder = PLACEHOLDERS[type] || '';
    startSearch();
  };

  var stixBtn = document.getElementById('exportStixBtn');
  if (stixBtn) stixBtn.addEventListener('click', function() {
    if (!state.currentSession) return;
    var s = typeof state.currentSession === 'object' ? state.currentSession : state.sessions[state.currentSession];
    if (!s) return;
    var sid = s._historyFilename || s.id;
    window.open('/api/iocs/' + sid + '/stix', '_blank');
  });

  window.testClaudeConnection = async function() {
    var resultEl = document.getElementById('claudeTestResult');
    var key = document.getElementById('claudeApiKey')?.value;
    if (!key) { if (resultEl) resultEl.textContent = 'Enter an API key first'; return; }
    if (resultEl) resultEl.textContent = 'Testing...';
    try {
      var res = await fetch('/api/ai/test-claude', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apiKey: key }) });
      var data = await res.json();
      if (resultEl) resultEl.innerHTML = data.ok ? 'Connected! Models: ' + (data.models?.join(', ') || 'available') : 'Error: ' + data.error;
    } catch (e) { if (resultEl) resultEl.textContent = 'Error: ' + e.message; }
  };

  async function loadAlerts() {
    var body = document.getElementById('alertsBody');
    if (!body) return;
    try {
      var res = await fetch('/api/alerts');
      var rules = await res.json();
      if (!rules || rules.length === 0) { body.innerHTML = '<div class="empty-state"><p>No alert rules configured</p></div>'; return; }
      var html = '';
      rules.forEach(function(r) {
        html += '<div class="alert-rule-card">';
        html += '<div style="display:flex;justify-content:space-between;align-items:center">';
        html += '<div class="alert-name">' + esc(r.name) + '</div>';
        html += '<button onclick="toggleAlert(\'' + r.id + '\')" style="background:none;border:1px solid var(--border-color);border-radius:6px;padding:4px 10px;cursor:pointer;font-size:11px;color:var(--text-primary)">' + (r.enabled ? 'Disable' : 'Enable') + '</button>';
        html += '</div>';
        html += '<div class="alert-conditions">' + r.conditions.map(function(c) { return c.field + ' ' + c.operator + ' ' + c.value; }).join(' AND ') + '</div>';
        html += '<div class="alert-actions">' + (r.actions || []).map(function(a) { return '<span class="alert-action-chip ' + a.type + '">' + a.type + '</span>'; }).join('') + '</div>';
        html += '</div>';
      });
      body.innerHTML = html;
    } catch (e) { body.innerHTML = '<div class="empty-state"><p>Failed to load alerts</p></div>'; }
  }
  window.toggleAlert = async function(id) {
    await fetch('/api/alerts/' + id + '/toggle', { method: 'PATCH' });
    loadAlerts();
  };

  async function loadMonitors() {
    var body = document.getElementById('monitorsBody');
    if (!body) return;
    try {
      var res = await fetch('/api/monitors');
      var monitors = await res.json();
      if (!monitors || monitors.length === 0) { body.innerHTML = '<div class="empty-state"><p>No monitors configured</p></div>'; return; }
      var html = '';
      monitors.forEach(function(m) {
        html += '<div class="monitor-card">';
        html += '<div><div class="monitor-target">' + esc(m.query) + ' (' + m.type + ')</div>';
        html += '<div class="monitor-meta">Every ' + m.intervalMinutes + 'min | Runs: ' + (m.runCount || 0) + '</div></div>';
        html += '<div class="monitor-status"><span class="dot ' + (m.active ? 'active' : 'paused') + '"></span>' + (m.active ? 'Active' : 'Paused') + '</div>';
        html += '</div>';
      });
      body.innerHTML = html;
    } catch (e) { body.innerHTML = '<div class="empty-state"><p>Failed to load monitors</p></div>'; }
  }

  // Load alerts/monitors/new tabs when settings tabs are clicked
  document.querySelectorAll('.settings-tab').forEach(function(tab) {
    tab.addEventListener('click', function() {
      if (tab.dataset.tab === 'alerts') loadAlerts();
      if (tab.dataset.tab === 'monitors') loadMonitors();
      if (tab.dataset.tab === 'users') loadUsersTab();
      if (tab.dataset.tab === 'branding') loadBrandingTab();
    });
  });

  // Hide Users tab for non-admin users
  (function hideUsersTabIfNotAdmin() {
    const currentUser = getCurrentUser();
    if (!currentUser || currentUser.role !== 'admin') {
      const usersTabBtn = document.querySelector('.settings-tab[data-tab="users"]');
      if (usersTabBtn) usersTabBtn.style.display = 'none';
    }
  })();

  async function loadBrandingTab() {
    try {
      const res = await fetch('/api/branding');
      const b = await res.json();
      const nameEl = document.getElementById('brandingCompanyName');
      const tagEl = document.getElementById('brandingTagline');
      if (nameEl) nameEl.value = b.companyName || '';
      if (tagEl) tagEl.value = b.tagline || '';
      if (b.logoPath) {
        const preview = document.getElementById('brandingLogoPreview');
        if (preview) preview.innerHTML = '<span style="font-size:12px;color:#22c55e">Logo uploaded</span>';
      }
    } catch {}
  }

  var brandingSaveBtn = document.getElementById('brandingSaveBtn');
  if (brandingSaveBtn) {
    brandingSaveBtn.addEventListener('click', async function() {
      var statusEl = document.getElementById('brandingStatus');
      try {
        // Save text fields
        await apiFetch('/api/branding', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            companyName: document.getElementById('brandingCompanyName').value,
            tagline: document.getElementById('brandingTagline').value,
          }),
        });

        // Upload logo if selected
        var fileInput = document.getElementById('brandingLogoFile');
        if (fileInput && fileInput.files.length > 0) {
          var formData = new FormData();
          formData.append('logo', fileInput.files[0]);
          await apiFetch('/api/branding/logo', { method: 'POST', body: formData });
        }

        if (statusEl) { statusEl.textContent = 'Saved!'; statusEl.style.color = '#22c55e'; }
      } catch (e) {
        if (statusEl) { statusEl.textContent = 'Error: ' + e.message; statusEl.style.color = '#ef4444'; }
      }
    });
  }

  // AUTH WRAPPER — Auto-attach tokens to all API calls
  function apiFetch(url, opts = {}) {
    const token = localStorage.getItem('cyberint_token');
    if (token) {
      opts.headers = opts.headers || {};
      if (typeof opts.headers === 'object' && !(opts.headers instanceof Headers)) {
        opts.headers['Authorization'] = 'Bearer ' + token;
        opts.headers['X-User-Id'] = (JSON.parse(localStorage.getItem('cyberint_user') || '{}')).id || 'admin';
      }
    }
    return fetch(url, opts);
  }

  function getCurrentUser() {
    try { return JSON.parse(localStorage.getItem('cyberint_user') || 'null'); } catch { return null; }
  }

  function logout() {
    localStorage.removeItem('cyberint_token');
    localStorage.removeItem('cyberint_user');
    window.location.href = '/login.html';
  }

  // Add user menu to header if authenticated
  function renderUserMenu() {
    const user = getCurrentUser();
    if (!user) return;
    const headerRight = document.querySelector('.header-right');
    if (!headerRight || document.getElementById('userMenuBtn')) return;

    const btn = document.createElement('button');
    btn.className = 'header-btn';
    btn.id = 'userMenuBtn';
    btn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span>${escHtml(user.username)} (${user.role})</span>`;
    btn.title = 'Account';
    headerRight.appendChild(btn);

    const logoutBtn = document.createElement('button');
    logoutBtn.className = 'header-btn';
    logoutBtn.innerHTML = '<span style="font-size:11px">Logout</span>';
    logoutBtn.onclick = logout;
    headerRight.appendChild(logoutBtn);
  }

  // DASHBOARD LANDING PAGE
  let dashboardRendered = false;

  function renderDashboard() {
    let dashSection = document.getElementById('dashboardSection');
    if (!dashSection) {
      dashSection = document.createElement('section');
      dashSection.id = 'dashboardSection';
      dashSection.className = 'dashboard-section';
      document.querySelector('.main').prepend(dashSection);
    }

    dashSection.innerHTML = '<div style="text-align:center;padding:40px;color:var(--text-muted)">Loading dashboard...</div>';

    apiFetch('/api/dashboard/stats').then(r => r.json()).then(data => {
      dashSection.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px">
          <div>
            <h2 style="font-size:22px;font-weight:700;color:var(--text-primary);margin:0">Dashboard</h2>
            <p style="font-size:13px;color:var(--text-muted);margin:4px 0 0">Platform overview and recent activity</p>
          </div>
          <button class="action-btn primary" id="dashNewScan" style="font-size:13px">+ New Scan</button>
        </div>

        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px" class="dash-stats">
          <div class="stat-card"><div class="stat-info"><span class="stat-value">${data.totalScans}</span><span class="stat-label">Total Scans</span></div></div>
          <div class="stat-card"><div class="stat-info"><span class="stat-value">${data.avgScore}</span><span class="stat-label">Avg Score</span></div></div>
          <div class="stat-card"><div class="stat-info"><span class="stat-value">${data.healthSummary.healthy}/${data.healthSummary.total}</span><span class="stat-label">Engines OK</span></div></div>
          <div class="stat-card"><div class="stat-info"><span class="stat-value">${data.triageStats.confirmed}</span><span class="stat-label">Confirmed</span></div></div>
        </div>

        <div style="display:grid;grid-template-columns:2fr 1fr;gap:16px;margin-bottom:20px">
          <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px">
            <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Recent Scans</h3>
            <div id="dashRecentScans">${renderDashRecentScans(data.recentScans)}</div>
          </div>
          <div>
            <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px;margin-bottom:14px">
              <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Engine Health</h3>
              <div style="display:flex;flex-wrap:wrap;gap:8px">
                <span style="font-size:12px;color:#22c55e">${data.healthSummary.healthy} healthy</span>
                <span style="font-size:12px;color:#eab308">${data.healthSummary.degraded} degraded</span>
                <span style="font-size:12px;color:#ef4444">${data.healthSummary.error} error</span>
                <span style="font-size:12px;color:#f97316">${data.healthSummary.noKey} no key</span>
              </div>
            </div>
            <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px;margin-bottom:14px">
              <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Top Targets</h3>
              ${data.topTargets.map(t => `<div style="font-size:12px;color:var(--text-secondary);padding:3px 0">${escHtml(t.query)} <span style="color:var(--text-muted)">(${t.count}x)</span></div>`).join('')}
            </div>
            <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px">
              <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Risk Distribution</h3>
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;font-size:12px">
                <span style="color:#22c55e">Low: ${data.scoreDist.low}</span>
                <span style="color:#eab308">Medium: ${data.scoreDist.medium}</span>
                <span style="color:#f97316">High: ${data.scoreDist.high}</span>
                <span style="color:#ef4444">Critical: ${data.scoreDist.critical}</span>
              </div>
            </div>
          </div>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
          <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px">
            <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Recent Activity</h3>
            <div style="max-height:200px;overflow-y:auto">${renderDashAudit(data.recentAudit)}</div>
          </div>
          <div style="background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;padding:16px">
            <h3 style="font-size:14px;font-weight:600;color:var(--text-primary);margin:0 0 12px">Quick Actions</h3>
            <div style="display:flex;flex-direction:column;gap:8px">
              <button class="action-btn" onclick="document.getElementById('dashboardSection').style.display='none';document.getElementById('searchSection').classList.remove('hidden')" style="font-size:12px;text-align:left">New Scan</button>
              <button class="action-btn" onclick="showBatchUpload()" style="font-size:12px;text-align:left">Batch Scan (CSV Upload)</button>
              <button class="action-btn" onclick="showEngineHealthModal()" style="font-size:12px;text-align:left">Engine Health</button>
              <button class="action-btn" onclick="showAuditLogModal()" style="font-size:12px;text-align:left">Audit Log</button>
              <button class="action-btn" onclick="showScanCompare()" style="font-size:12px;text-align:left">Compare Scans</button>
            </div>
          </div>
        </div>
      `;

      document.getElementById('dashNewScan').onclick = () => {
        dashSection.style.display = 'none';
        dom.searchSection.classList.remove('hidden');
      };

      dashboardRendered = true;
    }).catch(() => {
      dashSection.innerHTML = '<div style="text-align:center;padding:40px;color:var(--text-muted)">Dashboard unavailable</div>';
    });
  }

  function renderDashRecentScans(scans) {
    if (!scans || scans.length === 0) return '<div style="font-size:12px;color:var(--text-muted)">No scans yet</div>';
    return scans.map(s => {
      const scoreColor = s.score >= 80 ? '#ef4444' : s.score >= 60 ? '#f97316' : s.score >= 30 ? '#eab308' : '#22c55e';
      return `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border-color);cursor:pointer" class="dash-scan-item" data-id="${s.id}">
        <div>
          <div style="font-size:13px;font-weight:500;color:var(--text-primary)">${escHtml(s.query)}</div>
          <div style="font-size:11px;color:var(--text-muted)">${s.type} · ${timeAgo(s.date)}</div>
        </div>
        <div style="font-size:14px;font-weight:700;color:${scoreColor}">${s.score}</div>
      </div>`;
    }).join('');
  }

  function renderDashAudit(entries) {
    if (!entries || entries.length === 0) return '<div style="font-size:12px;color:var(--text-muted)">No activity</div>';
    return entries.map(e => `
      <div style="padding:4px 0;font-size:11px;color:var(--text-secondary);border-bottom:1px solid rgba(255,255,255,0.03)">
        <span style="color:var(--accent-cyan)">${escHtml(e.action)}</span>
        ${e.query ? ' · ' + escHtml(e.query) : ''}
        <span style="color:var(--text-muted);float:right">${timeAgo(e.timestamp)}</span>
      </div>
    `).join('');
  }

  // Show dashboard on logo click
  function initDashboard() {
    const logo = document.querySelector('.logo');
    if (logo) {
      logo.style.cursor = 'pointer';
      logo.addEventListener('click', () => {
        dom.searchSection.classList.add('hidden');
        dom.resultsSection.classList.add('hidden');
        const dashSection = document.getElementById('dashboardSection');
        if (dashSection) {
          dashSection.style.display = '';
          renderDashboard();
        } else {
          renderDashboard();
        }
      });
    }
  }

  // TRIAGE — Confirm/FP/Investigate buttons on results
  window.triageResult = async function(key, status) {
    const note = status === 'false_positive' ? prompt('Reason for false positive (optional):') || '' : '';
    await apiFetch('/api/triage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key, status, note }),
    });
    // Update UI
    const btns = document.querySelectorAll(`[data-triage-key="${CSS.escape(key)}"]`);
    btns.forEach(el => {
      el.querySelectorAll('.triage-btn').forEach(b => b.classList.remove('active'));
      const activeBtn = el.querySelector(`[data-triage="${status}"]`);
      if (activeBtn) activeBtn.classList.add('active');
    });
  };

  function triageButtons(resultKey, currentStatus) {
    const statuses = [
      { id: 'confirmed', label: 'Confirm', color: '#22c55e' },
      { id: 'false_positive', label: 'FP', color: '#ef4444' },
      { id: 'needs_investigation', label: 'Investigate', color: '#f59e0b' },
    ];
    return `<div class="triage-controls" data-triage-key="${escHtml(resultKey)}" style="display:flex;gap:4px;margin-top:6px">
      ${statuses.map(s => `<button class="triage-btn${currentStatus === s.id ? ' active' : ''}" data-triage="${s.id}" onclick="triageResult('${escHtml(resultKey)}','${s.id}')" style="font-size:10px;padding:2px 8px;border-radius:4px;border:1px solid ${s.color}40;color:${s.color};background:${currentStatus === s.id ? s.color + '20' : 'transparent'};cursor:pointer">${s.label}</button>`).join('')}
    </div>`;
  }

  // SCAN COMPARISON / DIFF
  window.showScanCompare = async function() {
    let overlay = document.getElementById('scanCompareOverlay');
    if (overlay) overlay.remove();

    overlay = document.createElement('div');
    overlay.id = 'scanCompareOverlay';
    overlay.className = 'settings-overlay';
    overlay.innerHTML = `
      <div class="settings-modal" style="max-width:800px;max-height:85vh">
        <div class="settings-header">
          <h2>Compare Scans</h2>
          <button class="settings-close" onclick="document.getElementById('scanCompareOverlay').remove()"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
        </div>
        <div style="padding:16px 20px;display:flex;gap:12px;border-bottom:1px solid var(--border-color)">
          <select id="diffScan1" style="flex:1;background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:8px;color:var(--text-primary);font-size:12px"></select>
          <span style="color:var(--text-muted);align-self:center">vs</span>
          <select id="diffScan2" style="flex:1;background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:8px;color:var(--text-primary);font-size:12px"></select>
          <button class="action-btn primary" id="diffCompareBtn" style="font-size:12px">Compare</button>
        </div>
        <div class="settings-body" style="overflow-y:auto;max-height:60vh;padding:16px 20px" id="diffResultBody">
          <div style="color:var(--text-muted);font-size:13px;text-align:center;padding:30px">Select two scans and click Compare</div>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);
    overlay.onclick = (e) => { if (e.target === overlay) overlay.remove(); };

    // Load history into selects
    try {
      const res = await fetch('/api/history');
      const history = await res.json();
      const opts = history.map(h => `<option value="${h.id}">${escHtml(h.query)} (${h.type}) — ${new Date(h.timestamp).toLocaleDateString()} — Score: ${h.score}</option>`).join('');
      document.getElementById('diffScan1').innerHTML = opts;
      document.getElementById('diffScan2').innerHTML = opts;
      if (history.length > 1) document.getElementById('diffScan2').selectedIndex = 1;
    } catch {}

    document.getElementById('diffCompareBtn').onclick = async () => {
      const id1 = document.getElementById('diffScan1').value;
      const id2 = document.getElementById('diffScan2').value;
      if (!id1 || !id2) return;
      const body = document.getElementById('diffResultBody');
      body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted)">Comparing...</div>';
      try {
        const res = await fetch(`/api/scan-diff/compare?id1=${encodeURIComponent(id1)}&id2=${encodeURIComponent(id2)}`);
        const diff = await res.json();
        body.innerHTML = renderDiffResults(diff);
      } catch (e) {
        body.innerHTML = '<div style="color:#ef4444;padding:20px">Comparison failed</div>';
      }
    };
  };

  function renderDiffResults(diff) {
    let html = `
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px">
        <div style="background:rgba(34,197,94,0.1);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#22c55e">${diff.summary.totalAdded}</div>
          <div style="font-size:11px;color:var(--text-muted)">New Findings</div>
        </div>
        <div style="background:rgba(239,68,68,0.1);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#ef4444">${diff.summary.totalRemoved}</div>
          <div style="font-size:11px;color:var(--text-muted)">Removed</div>
        </div>
        <div style="background:rgba(234,179,8,0.1);border-radius:8px;padding:12px;text-align:center">
          <div style="font-size:24px;font-weight:700;color:#eab308">${diff.summary.totalModified}</div>
          <div style="font-size:11px;color:var(--text-muted)">Modified</div>
        </div>
      </div>`;

    if (diff.scoreChange !== 0) {
      const dir = diff.scoreChange > 0 ? 'increased' : 'decreased';
      const color = diff.scoreChange > 0 ? '#ef4444' : '#22c55e';
      html += `<div style="padding:10px;background:rgba(255,255,255,0.03);border-radius:8px;margin-bottom:12px;font-size:13px">Threat score <strong style="color:${color}">${dir}</strong> from ${diff.previousScore} to ${diff.currentScore} (${diff.scoreChange > 0 ? '+' : ''}${diff.scoreChange})</div>`;
    }

    if (diff.summary.newBreaches) html += `<div style="font-size:12px;color:#ef4444;margin-bottom:4px">${diff.summary.newBreaches} new breach(es)</div>`;
    if (diff.summary.newVulnerabilities) html += `<div style="font-size:12px;color:#f97316;margin-bottom:4px">${diff.summary.newVulnerabilities} new vulnerability(ies)</div>`;
    if (diff.summary.newSubdomains) html += `<div style="font-size:12px;color:#22c55e;margin-bottom:4px">${diff.summary.newSubdomains} new subdomain(s)</div>`;
    if (diff.summary.newEmails) html += `<div style="font-size:12px;color:#3b82f6;margin-bottom:4px">${diff.summary.newEmails} new email(s)</div>`;

    if (diff.added.length > 0) {
      html += `<h4 style="font-size:13px;color:var(--text-primary);margin:16px 0 8px">New Findings (${diff.added.length})</h4>`;
      html += diff.added.slice(0, 20).map(r => `<div style="padding:6px 10px;border-left:3px solid #22c55e;margin-bottom:4px;font-size:12px;background:rgba(34,197,94,0.05);border-radius:0 4px 4px 0"><span style="color:var(--text-muted)">${escHtml(r.source)}</span> · ${escHtml(r.type)} · ${escHtml(r.data?.email || r.data?.domain || r.data?.ip || r.data?.title || '')}</div>`).join('');
      if (diff.added.length > 20) html += `<div style="font-size:11px;color:var(--text-muted);padding:4px">...and ${diff.added.length - 20} more</div>`;
    }

    if (diff.removed.length > 0) {
      html += `<h4 style="font-size:13px;color:var(--text-primary);margin:16px 0 8px">Removed (${diff.removed.length})</h4>`;
      html += diff.removed.slice(0, 10).map(r => `<div style="padding:6px 10px;border-left:3px solid #ef4444;margin-bottom:4px;font-size:12px;background:rgba(239,68,68,0.05);border-radius:0 4px 4px 0;text-decoration:line-through;opacity:0.7"><span style="color:var(--text-muted)">${escHtml(r.source)}</span> · ${escHtml(r.type)}</div>`).join('');
    }

    return html;
  }

  // BATCH SCANNING
  window.showBatchUpload = function() {
    let overlay = document.getElementById('batchOverlay');
    if (overlay) overlay.remove();

    overlay = document.createElement('div');
    overlay.id = 'batchOverlay';
    overlay.className = 'settings-overlay';
    overlay.innerHTML = `
      <div class="settings-modal" style="max-width:700px;max-height:85vh">
        <div class="settings-header">
          <h2>Batch Scan</h2>
          <button class="settings-close" onclick="document.getElementById('batchOverlay').remove()"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
        </div>
        <div style="padding:20px">
          <div style="margin-bottom:16px">
            <div style="font-size:13px;color:var(--text-primary);font-weight:600;margin-bottom:8px">Upload CSV or paste targets</div>
            <div style="font-size:11px;color:var(--text-muted);margin-bottom:10px">CSV format: <code>query,type</code> (one per line). Types: domain, email, ip, name, company</div>
            <textarea id="batchCsvInput" style="width:100%;height:120px;background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:10px;color:var(--text-primary);font-size:12px;font-family:monospace;resize:vertical" placeholder="query,type\nexample.com,domain\nuser@test.com,email\n192.168.1.1,ip"></textarea>
          </div>
          <div style="display:flex;gap:8px;margin-bottom:8px">
            <label style="font-size:12px;color:var(--text-muted)">Or upload CSV:</label>
            <input type="file" id="batchFileInput" accept=".csv,.txt" style="font-size:12px">
          </div>
          <input type="text" id="batchLabel" placeholder="Batch label (optional)" style="width:100%;background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:8px 10px;color:var(--text-primary);font-size:13px;margin-bottom:12px">
          <button class="action-btn primary" id="batchCreateBtn" style="width:100%;font-size:13px;padding:10px">Create & Start Batch</button>
          <div id="batchStatus" style="margin-top:12px;font-size:12px;color:var(--text-muted)"></div>
        </div>
        <div style="padding:0 20px 20px;max-height:300px;overflow-y:auto" id="batchListContainer">
          <h3 style="font-size:13px;font-weight:600;color:var(--text-primary);margin-bottom:8px">Previous Batches</h3>
          <div id="batchList" style="font-size:12px;color:var(--text-muted)">Loading...</div>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);
    overlay.onclick = (e) => { if (e.target === overlay) overlay.remove(); };

    // Load file
    document.getElementById('batchFileInput').onchange = (e) => {
      const file = e.target.files[0];
      if (file) {
        const reader = new FileReader();
        reader.onload = (ev) => { document.getElementById('batchCsvInput').value = ev.target.result; };
        reader.readAsText(file);
      }
    };

    // Create batch
    document.getElementById('batchCreateBtn').onclick = async () => {
      const csv = document.getElementById('batchCsvInput').value;
      const label = document.getElementById('batchLabel').value;
      const statusEl = document.getElementById('batchStatus');
      if (!csv.trim()) { statusEl.textContent = 'Please enter or upload CSV data'; return; }

      statusEl.textContent = 'Creating batch...';
      try {
        const res = await apiFetch('/api/batch/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ csv, label }),
        });
        const batch = await res.json();
        if (batch.error) { statusEl.textContent = 'Error: ' + batch.error; return; }

        statusEl.innerHTML = `Batch created: ${batch.totalCount} targets. <strong>Starting...</strong>`;

        // Start
        await apiFetch(`/api/batch/${batch.id}/start`, { method: 'POST' });
        statusEl.innerHTML = `Batch running — ${batch.totalCount} targets. Check batch list for progress.`;
        loadBatchList();
      } catch (e) {
        statusEl.textContent = 'Error: ' + e.message;
      }
    };

    loadBatchList();
  };

  async function loadBatchList() {
    const container = document.getElementById('batchList');
    if (!container) return;
    try {
      const res = await apiFetch('/api/batch');
      const batches = await res.json();
      if (!batches.length) { container.innerHTML = 'No batches yet'; return; }
      container.innerHTML = batches.map(b => {
        const statusColor = b.status === 'completed' ? '#22c55e' : b.status === 'running' ? '#3b82f6' : b.status === 'cancelled' ? '#ef4444' : '#64748b';
        return `<div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border-color)">
          <div>
            <div style="font-size:13px;font-weight:500;color:var(--text-primary)">${escHtml(b.label)}</div>
            <div style="font-size:11px;color:var(--text-muted)">${b.completedCount}/${b.totalCount} targets · ${timeAgo(b.createdAt)}</div>
          </div>
          <span style="font-size:11px;font-weight:600;color:${statusColor};text-transform:uppercase">${b.status}</span>
        </div>`;
      }).join('');
    } catch { container.innerHTML = 'Failed to load'; }
  }

  // ENGINE HEALTH MODAL
  window.showEngineHealthModal = async function() {
    let overlay = document.getElementById('engineHealthOverlay');
    if (overlay) overlay.remove();

    overlay = document.createElement('div');
    overlay.id = 'engineHealthOverlay';
    overlay.className = 'settings-overlay';
    overlay.innerHTML = `
      <div class="settings-modal" style="max-width:850px;max-height:85vh">
        <div class="settings-header">
          <h2>Engine Health Dashboard</h2>
          <button class="settings-close" onclick="document.getElementById('engineHealthOverlay').remove()"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
        </div>
        <div class="settings-body" style="overflow-y:auto;max-height:70vh;padding:16px 20px" id="engineHealthBody">
          <div style="text-align:center;padding:30px;color:var(--text-muted)">Loading engine health data...</div>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);
    overlay.onclick = (e) => { if (e.target === overlay) overlay.remove(); };

    try {
      const res = await fetch('/api/engines/health');
      const engines = await res.json();
      const body = document.getElementById('engineHealthBody');

      const statusIcon = (s) => {
        if (s === 'healthy') return '<span style="color:#22c55e">●</span>';
        if (s === 'degraded') return '<span style="color:#eab308">●</span>';
        if (s === 'error') return '<span style="color:#ef4444">●</span>';
        if (s === 'no_key') return '<span style="color:#f97316">●</span>';
        return '<span style="color:#64748b">○</span>';
      };

      const categories = {};
      engines.forEach(e => {
        if (!categories[e.category]) categories[e.category] = [];
        categories[e.category].push(e);
      });

      let html = `<div style="display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:20px;text-align:center">
        <div style="background:rgba(34,197,94,0.1);border-radius:8px;padding:10px"><div style="font-size:20px;font-weight:700;color:#22c55e">${engines.filter(e=>e.status==='healthy').length}</div><div style="font-size:10px;color:var(--text-muted)">Healthy</div></div>
        <div style="background:rgba(234,179,8,0.1);border-radius:8px;padding:10px"><div style="font-size:20px;font-weight:700;color:#eab308">${engines.filter(e=>e.status==='degraded').length}</div><div style="font-size:10px;color:var(--text-muted)">Degraded</div></div>
        <div style="background:rgba(239,68,68,0.1);border-radius:8px;padding:10px"><div style="font-size:20px;font-weight:700;color:#ef4444">${engines.filter(e=>e.status==='error').length}</div><div style="font-size:10px;color:var(--text-muted)">Error</div></div>
        <div style="background:rgba(249,115,22,0.1);border-radius:8px;padding:10px"><div style="font-size:20px;font-weight:700;color:#f97316">${engines.filter(e=>e.status==='no_key').length}</div><div style="font-size:10px;color:var(--text-muted)">No Key</div></div>
        <div style="background:rgba(100,116,139,0.1);border-radius:8px;padding:10px"><div style="font-size:20px;font-weight:700;color:#64748b">${engines.filter(e=>e.status==='untested'||e.status==='unknown').length}</div><div style="font-size:10px;color:var(--text-muted)">Untested</div></div>
      </div>`;

      for (const [cat, engines2] of Object.entries(categories)) {
        html += `<h3 style="font-size:13px;font-weight:600;color:var(--text-primary);margin:16px 0 8px;text-transform:uppercase;letter-spacing:.05em">${cat}</h3>`;
        html += `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px">`;
        engines2.forEach(e => {
          html += `<div style="background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:8px;padding:10px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
              <span style="font-size:12px;font-weight:600;color:var(--text-primary)">${statusIcon(e.status)} ${escHtml(e.name)}</span>
              ${e.isCLI ? '<span style="font-size:9px;padding:1px 4px;background:rgba(124,58,237,0.2);color:#a78bfa;border-radius:3px">CLI</span>' : ''}
            </div>
            <div style="font-size:10px;color:var(--text-muted)">
              ${e.totalRuns > 0 ? `${e.successRate}% success · ${e.avgResponseMs}ms avg · ${e.totalRuns} runs` : 'No data'}
              ${e.keyStatus === 'missing' ? '<br><span style="color:#f97316">API key missing</span>' : ''}
              ${e.lastError ? '<br><span style="color:#ef4444">Last: ' + escHtml(String(e.lastError).substring(0, 50)) + '</span>' : ''}
            </div>
          </div>`;
        });
        html += `</div>`;
      }

      body.innerHTML = html;
    } catch (e) {
      document.getElementById('engineHealthBody').innerHTML = '<div style="color:#ef4444;padding:20px">Failed to load health data</div>';
    }
  };

  // AUDIT LOG MODAL
  window.showAuditLogModal = async function() {
    let overlay = document.getElementById('auditLogOverlay');
    if (overlay) overlay.remove();

    overlay = document.createElement('div');
    overlay.id = 'auditLogOverlay';
    overlay.className = 'settings-overlay';
    overlay.innerHTML = `
      <div class="settings-modal" style="max-width:800px;max-height:85vh">
        <div class="settings-header">
          <h2>Audit Log</h2>
          <button class="settings-close" onclick="document.getElementById('auditLogOverlay').remove()"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
        </div>
        <div style="padding:12px 20px;border-bottom:1px solid var(--border-color);display:flex;gap:8px">
          <select id="auditFilterAction" style="background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:6px;padding:6px;color:var(--text-primary);font-size:12px">
            <option value="">All Actions</option>
            <option value="scan_started">Scans</option>
            <option value="export_docx">Exports</option>
            <option value="login">Logins</option>
            <option value="triage_update">Triage</option>
            <option value="batch_started">Batches</option>
          </select>
          <button class="action-btn" id="auditRefreshBtn" style="font-size:11px">Refresh</button>
        </div>
        <div class="settings-body" style="overflow-y:auto;max-height:65vh;padding:12px 20px" id="auditLogBody">
          <div style="text-align:center;padding:30px;color:var(--text-muted)">Loading...</div>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);
    overlay.onclick = (e) => { if (e.target === overlay) overlay.remove(); };

    async function loadAuditLog() {
      const action = document.getElementById('auditFilterAction').value;
      const body = document.getElementById('auditLogBody');
      try {
        const url = '/api/audit' + (action ? '?action=' + action : '') + '&limit=200';
        const res = await fetch(url);
        const entries = await res.json();
        if (!entries.length) { body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted)">No entries</div>'; return; }
        body.innerHTML = `<table style="width:100%;font-size:12px;border-collapse:collapse">
          <tr style="border-bottom:1px solid var(--border-color)"><th style="text-align:left;padding:6px;color:var(--text-muted)">Time</th><th style="text-align:left;padding:6px;color:var(--text-muted)">Action</th><th style="text-align:left;padding:6px;color:var(--text-muted)">User</th><th style="text-align:left;padding:6px;color:var(--text-muted)">Details</th></tr>
          ${entries.map(e => `<tr style="border-bottom:1px solid rgba(255,255,255,0.03)">
            <td style="padding:6px;color:var(--text-muted);white-space:nowrap">${timeAgo(e.timestamp)}</td>
            <td style="padding:6px;color:var(--accent-cyan)">${escHtml(e.action)}</td>
            <td style="padding:6px;color:var(--text-secondary)">${escHtml(e.userId || '-')}</td>
            <td style="padding:6px;color:var(--text-secondary)">${escHtml(e.query || (e.meta ? JSON.stringify(e.meta).substring(0, 60) : '-'))}</td>
          </tr>`).join('')}
        </table>`;
      } catch { body.innerHTML = '<div style="color:#ef4444">Failed to load</div>'; }
    }

    loadAuditLog();
    document.getElementById('auditRefreshBtn').onclick = loadAuditLog;
    document.getElementById('auditFilterAction').onchange = loadAuditLog;
  };

  // USER MANAGEMENT (in Settings)
  function _userRoleBadge(role) {
    const colors = {
      admin: 'background:rgba(239,68,68,0.15);color:#f87171',
      analyst: 'background:rgba(59,130,246,0.15);color:#60a5fa',
      viewer: 'background:rgba(100,116,139,0.15);color:#94a3b8',
    };
    return `<span style="font-size:11px;padding:2px 8px;border-radius:4px;font-weight:600;${colors[role] || colors.viewer}">${escHtml(role)}</span>`;
  }

  async function loadUsersTab() {
    const body = document.getElementById('usersBody');
    if (!body) return;
    const currentUser = getCurrentUser();
    const isAdmin = currentUser && currentUser.role === 'admin';
    try {
      const res = await apiFetch('/api/auth/users');
      if (!res.ok) {
        if (res.status === 401) {
          body.innerHTML = '<div style="color:#f59e0b;padding:12px">Session expired. <a href="/login.html" style="color:#22d3ee;text-decoration:underline">Please log in again</a>.</div>';
        } else {
          body.innerHTML = '<div style="color:#ef4444;padding:12px">Access denied or failed to load users (HTTP ' + res.status + ').</div>';
        }
        return;
      }
      const users = await res.json();

      // User table
      let html = `<table style="width:100%;border-collapse:collapse;font-size:13px">
        <thead>
          <tr style="border-bottom:2px solid var(--border-color);text-align:left">
            <th style="padding:8px 12px;font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Username</th>
            <th style="padding:8px 12px;font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Role</th>
            <th style="padding:8px 12px;font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px">Created</th>
            ${isAdmin ? '<th style="padding:8px 12px;font-size:11px;font-weight:600;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.5px;text-align:right">Actions</th>' : ''}
          </tr>
        </thead>
        <tbody>`;

      users.forEach(u => {
        const isSelf = currentUser && u.id === currentUser.id;
        html += `<tr id="user-row-${u.id}" style="border-bottom:1px solid var(--border-color)">
          <td style="padding:10px 12px">
            <span style="font-weight:600;color:var(--text-primary)">${escHtml(u.username)}</span>
            ${isSelf ? '<span style="font-size:10px;color:var(--text-muted);margin-left:6px">(you)</span>' : ''}
          </td>
          <td style="padding:10px 12px">${_userRoleBadge(u.role)}</td>
          <td style="padding:10px 12px;font-size:11px;color:var(--text-muted)">${u.createdAt ? new Date(u.createdAt).toLocaleDateString() : '--'}</td>
          ${isAdmin ? `<td style="padding:10px 12px;text-align:right">
            <button class="action-btn" onclick="editUser('${u.id}')" style="font-size:11px;padding:3px 10px;margin-right:4px;border:1px solid var(--border-color);border-radius:4px;background:var(--bg-secondary);color:var(--text-primary);cursor:pointer">Edit</button>
            <button class="action-btn" onclick="deleteUser('${u.id}', '${escHtml(u.username)}')" style="font-size:11px;padding:3px 10px;border:1px solid rgba(239,68,68,0.3);border-radius:4px;background:rgba(239,68,68,0.1);color:#f87171;cursor:pointer${isSelf ? ';opacity:0.4;pointer-events:none' : ''}">Delete</button>
          </td>` : ''}
        </tr>
        <tr id="user-edit-${u.id}" style="display:none">
          <td colspan="${isAdmin ? 4 : 3}" style="padding:0">
            <div style="padding:12px;background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:6px;margin:4px 0 8px">
              <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                <div style="flex:1;min-width:120px">
                  <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">Username</label>
                  <input type="text" id="editUsername-${u.id}" value="${escHtml(u.username)}" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:4px;padding:5px 8px;color:var(--text-primary);font-size:12px">
                </div>
                <div style="min-width:100px">
                  <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">Role</label>
                  <select id="editRole-${u.id}" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:4px;padding:5px 8px;color:var(--text-primary);font-size:12px">
                    <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>Admin</option>
                    <option value="analyst" ${u.role === 'analyst' ? 'selected' : ''}>Analyst</option>
                    <option value="viewer" ${u.role === 'viewer' ? 'selected' : ''}>Viewer</option>
                  </select>
                </div>
                <div style="flex:1;min-width:120px">
                  <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">New Password <span style="opacity:0.6">(blank = keep)</span></label>
                  <input type="password" id="editPassword-${u.id}" placeholder="Leave blank to keep" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:4px;padding:5px 8px;color:var(--text-primary);font-size:12px">
                </div>
                <div style="display:flex;gap:4px;align-items:flex-end;padding-top:14px">
                  <button class="action-btn primary" onclick="saveUserEdit('${u.id}')" style="font-size:11px;padding:5px 12px;border-radius:4px;cursor:pointer">Save</button>
                  <button class="action-btn" onclick="cancelUserEdit('${u.id}')" style="font-size:11px;padding:5px 12px;border:1px solid var(--border-color);border-radius:4px;background:var(--bg-secondary);color:var(--text-primary);cursor:pointer">Cancel</button>
                </div>
              </div>
            </div>
          </td>
        </tr>`;
      });

      html += '</tbody></table>';

      // Add New User form (admin only)
      if (isAdmin) {
        html += `<div style="margin-top:20px;padding:14px;background:var(--bg-secondary);border-radius:8px;border:1px solid var(--border-color)">
          <div style="font-size:12px;font-weight:600;color:var(--text-muted);margin-bottom:10px;text-transform:uppercase;letter-spacing:0.5px">Add New User</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">
            <div style="flex:1;min-width:120px">
              <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">Username</label>
              <input type="text" id="newUsername" placeholder="Username" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:6px;padding:6px 10px;color:var(--text-primary);font-size:12px">
            </div>
            <div style="flex:1;min-width:120px">
              <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">Password</label>
              <input type="password" id="newPassword" placeholder="Password" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:6px;padding:6px 10px;color:var(--text-primary);font-size:12px">
            </div>
            <div style="min-width:100px">
              <label style="font-size:10px;color:var(--text-muted);display:block;margin-bottom:2px">Role</label>
              <select id="newRole" style="width:100%;background:var(--bg-primary);border:1px solid var(--border-color);border-radius:6px;padding:6px;color:var(--text-primary);font-size:12px">
                <option value="analyst">Analyst</option>
                <option value="viewer">Viewer</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <button class="action-btn primary" onclick="createNewUser()" style="font-size:11px;padding:6px 16px">Add User</button>
          </div>
        </div>`;
      }

      body.innerHTML = html;
    } catch (e) { console.error('loadUsersTab error:', e); body.innerHTML = '<div style="color:#ef4444;padding:12px">Failed to load users: ' + (e.message || e) + '</div>'; }
  }

  window.createNewUser = async function() {
    const username = document.getElementById('newUsername').value;
    const password = document.getElementById('newPassword').value;
    const role = document.getElementById('newRole').value;
    if (!username || !password) return alert('Username and password required');
    try {
      const res = await apiFetch('/api/auth/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, role }),
      });
      const data = await res.json();
      if (data.error) return alert(data.error);
      document.getElementById('newUsername').value = '';
      document.getElementById('newPassword').value = '';
      loadUsersTab();
    } catch (e) { alert('Failed: ' + e.message); }
  };

  window.editUser = function(id) {
    // Hide any other open edit rows first
    document.querySelectorAll('[id^="user-edit-"]').forEach(r => r.style.display = 'none');
    const editRow = document.getElementById('user-edit-' + id);
    if (editRow) editRow.style.display = 'table-row';
  };

  window.cancelUserEdit = function(id) {
    const editRow = document.getElementById('user-edit-' + id);
    if (editRow) editRow.style.display = 'none';
  };

  window.saveUserEdit = async function(id) {
    const username = document.getElementById('editUsername-' + id).value.trim();
    const role = document.getElementById('editRole-' + id).value;
    const password = document.getElementById('editPassword-' + id).value;
    if (!username) return alert('Username is required');
    const updates = { username, role };
    if (password) updates.password = password;
    try {
      const res = await apiFetch('/api/auth/users/' + id, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updates),
      });
      const data = await res.json();
      if (data.error) return alert(data.error);
      // If user edited themselves, update local storage
      const currentUser = getCurrentUser();
      if (currentUser && currentUser.id === id) {
        currentUser.username = data.user.username;
        currentUser.role = data.user.role;
        localStorage.setItem('cyberint_user', JSON.stringify(currentUser));
      }
      loadUsersTab();
    } catch (e) { alert('Failed: ' + e.message); }
  };

  window.deleteUser = async function(id, username) {
    const currentUser = getCurrentUser();
    if (currentUser && currentUser.id === id) return alert('You cannot delete your own account.');
    if (!confirm('Delete user "' + username + '"? This cannot be undone.')) return;
    try {
      const res = await apiFetch('/api/auth/users/' + id, { method: 'DELETE' });
      const data = await res.json();
      if (data.error) return alert(data.error);
      loadUsersTab();
    } catch (e) { alert('Failed: ' + e.message); }
  };

  // ENHANCED INIT — Dashboard first, then search
  const origInit = init;
  init = function() {
    origInit();
    renderUserMenu();
    initDashboard();

    // Show dashboard on load (hide search initially)
    dom.searchSection.classList.add('hidden');
    renderDashboard();
  };

  init();

  // INTERACTIVE BACKGROUND — Mouse-following glow
  (function initMouseGlow() {
    var glow = document.getElementById('bgMouseGlow');
    if (!glow) return;
    var active = false;
    document.addEventListener('mousemove', function(e) {
      if (!active) { glow.classList.add('active'); active = true; }
      glow.style.left = e.clientX + 'px';
      glow.style.top = e.clientY + 'px';
    });
    document.addEventListener('mouseleave', function() {
      glow.classList.remove('active');
      active = false;
    });
  })();
})();
