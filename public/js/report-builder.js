// OSINT Report Builder — Standalone Page JS
// Drag-and-drop report composer with section config

(function () {
  'use strict';

  // SECTION TYPE REGISTRY
  const SECTION_TYPES = [
    { id: 'cover', name: 'Cover Page', icon: '\u{1F4C4}', category: 'content', description: 'Report title, logo, date, analyst' },
    { id: 'executive_summary', name: 'Executive Summary', icon: '\u{1F4CB}', category: 'content', description: 'High-level overview and key findings' },
    { id: 'methodology', name: 'Methodology', icon: '\u{1F52C}', category: 'content', description: 'Assessment methodology and scope' },
    { id: 'critical_findings', name: 'Critical Findings', icon: '\u{1F6A8}', category: 'data', description: 'Top findings by severity' },
    { id: 'attack_surface', name: 'Attack Surface', icon: '\u{1F310}', category: 'data', description: 'Subdomains, ports, technologies' },
    { id: 'vulnerabilities', name: 'Vulnerabilities', icon: '\u26A0\uFE0F', category: 'data', description: 'CVEs, misconfigurations, scan results' },
    { id: 'threat_intel', name: 'Threat Intelligence', icon: '\u{1F575}\uFE0F', category: 'data', description: 'Breaches, dark web, threat feeds' },
    { id: 'digital_identity', name: 'Digital Identity', icon: '\u{1F464}', category: 'data', description: 'Social profiles, emails, usernames' },
    { id: 'enumeration', name: 'Enumeration Results', icon: '\u{1F50D}', category: 'data', description: 'Brute force, directory findings' },
    { id: 'custom_text', name: 'Custom Text', icon: '\u270F\uFE0F', category: 'custom', description: 'Add your own text content', multi: true },
    { id: 'custom_image', name: 'Custom Image', icon: '\u{1F5BC}\uFE0F', category: 'custom', description: 'Upload an image', multi: true },
    { id: 'ioc_table', name: 'IOC Table', icon: '\u{1F3AF}', category: 'data', description: 'Indicators of compromise' },
    { id: 'mitre_mapping', name: 'MITRE ATT&CK', icon: '\u{1F5FA}\uFE0F', category: 'data', description: 'Tactics and techniques mapping' },
    { id: 'timeline', name: 'Timeline', icon: '\u{1F4C5}', category: 'data', description: 'Chronological event view' },
    { id: 'recommendations', name: 'Recommendations', icon: '\u2705', category: 'content', description: 'Remediation suggestions' },
    { id: 'closing', name: 'Closing Page', icon: '\u{1F4CE}', category: 'content', description: 'Disclaimer and footer' },
  ];

  const SECTION_MAP = {};
  SECTION_TYPES.forEach(s => { SECTION_MAP[s.id] = s; });

  // DEFAULT TEMPLATES (built-in, not saved to server)
  const DEFAULT_TEMPLATES = [
    {
      name: 'Full Report',
      builtIn: true,
      sections: ['cover', 'executive_summary', 'methodology', 'critical_findings', 'attack_surface',
        'vulnerabilities', 'threat_intel', 'digital_identity', 'enumeration', 'ioc_table',
        'mitre_mapping', 'timeline', 'recommendations', 'closing'],
    },
    {
      name: 'Executive Brief',
      builtIn: true,
      sections: ['cover', 'executive_summary', 'critical_findings', 'recommendations', 'closing'],
    },
    {
      name: 'Vulnerability Assessment',
      builtIn: true,
      sections: ['cover', 'methodology', 'vulnerabilities', 'attack_surface', 'ioc_table', 'recommendations', 'closing'],
    },
    {
      name: 'Threat Intelligence',
      builtIn: true,
      sections: ['cover', 'executive_summary', 'threat_intel', 'digital_identity', 'timeline', 'recommendations', 'closing'],
    },
  ];

  // STATE
  const state = {
    sessionId: null,
    sessionData: null,
    canvasSections: [],
    selectedSection: null,
    templates: [],
    currentTemplate: null,
    uploadedImages: {},
    isDragging: false,
  };

  let instanceCounter = 0;
  let autoSaveTimer = null;

  // DOM REFERENCES
  const dom = {};

  function cacheDom() {
    dom.palette = document.getElementById('sectionPalette');
    dom.canvas = document.getElementById('reportCanvas');
    dom.canvasEmpty = document.getElementById('canvasEmpty');
    dom.properties = document.getElementById('propertiesPanel');
    dom.propertiesContent = document.getElementById('propertiesContent');
    dom.propertiesEmpty = document.getElementById('propertiesEmpty');
    dom.templateSelect = document.getElementById('templateSelect');
    dom.templateSaveBtn = document.getElementById('templateSaveBtn');
    dom.templateDeleteBtn = document.getElementById('templateDeleteBtn');
    dom.exportBtn = document.getElementById('exportBtn');
    dom.backBtn = document.getElementById('backBtn');
    dom.exportOverlay = document.getElementById('exportOverlay');
    dom.exportProgress = document.getElementById('exportProgress');
    dom.exportStatus = document.getElementById('exportStatus');
    dom.errorState = document.getElementById('errorState');
    dom.builderMain = document.getElementById('builderMain');
    dom.sessionInfo = document.getElementById('sessionInfo');
  }

  // INITIALIZATION
  async function init() {
    cacheDom();

    const params = new URLSearchParams(window.location.search);
    state.sessionId = params.get('session');

    if (!state.sessionId) {
      showError('No session ID provided. Please launch the report builder from a completed scan.');
      return;
    }

    try {
      showLoading(true);
      const [sessionRes, templatesRes] = await Promise.all([
        fetch(`/api/report-builder/session/${state.sessionId}`),
        fetch('/api/report-builder/templates').catch(() => ({ ok: false })),
      ]);

      if (!sessionRes.ok) {
        // Fallback: try the standard session endpoint
        const fallbackRes = await fetch(`/api/session/${state.sessionId}`);
        if (!fallbackRes.ok) {
          const historyRes = await fetch(`/api/history/${state.sessionId}`);
          if (!historyRes.ok) {
            showError('Session not found. It may have expired or the scan is still in progress.');
            return;
          }
          state.sessionData = await historyRes.json();
        } else {
          state.sessionData = await fallbackRes.json();
        }
      } else {
        state.sessionData = await sessionRes.json();
      }

      if (templatesRes.ok) {
        try {
          state.templates = await templatesRes.json();
          if (!Array.isArray(state.templates)) state.templates = [];
        } catch { state.templates = []; }
      }

      renderPalette();
      populateTemplateSelect();
      bindEvents();
      restoreAutoSave();
      startAutoSave();
      updateSessionInfo();
      showLoading(false);
    } catch (err) {
      console.error('Report builder init failed:', err);
      showError('Failed to initialize report builder: ' + err.message);
    }
  }

  function showLoading(show) {
    const loader = document.getElementById('builderLoader');
    if (loader) loader.style.display = show ? 'flex' : 'none';
    if (dom.builderMain) dom.builderMain.style.display = show ? 'none' : '';
  }

  function showError(message) {
    showLoading(false);
    if (dom.errorState) {
      dom.errorState.style.display = 'flex';
      dom.errorState.innerHTML = `
        <div class="error-icon">\u26A0\uFE0F</div>
        <h2>Report Builder Error</h2>
        <p>${escapeHtml(message)}</p>
        <button class="rb-btn rb-btn-primary" onclick="window.history.back()">Go Back</button>
      `;
    }
    if (dom.builderMain) dom.builderMain.style.display = 'none';
  }

  function updateSessionInfo() {
    if (!dom.sessionInfo || !state.sessionData) return;
    const s = state.sessionData;
    const query = s.query || 'Unknown';
    const type = s.queryType || s.type || 'unknown';
    const count = (s.results || []).length;
    const score = s.threatScore?.score || 0;
    const level = s.threatScore?.riskLevel || 'LOW';
    dom.sessionInfo.innerHTML = `
      <span class="session-query">${escapeHtml(query)}</span>
      <span class="session-type">${escapeHtml(type)}</span>
      <span class="session-results">${count} results</span>
      <span class="session-score score-${level.toLowerCase()}">${score}/100 ${level}</span>
    `;
  }

  // PALETTE RENDERING
  function renderPalette() {
    if (!dom.palette) return;

    const categories = {
      content: { label: 'Content', items: [] },
      data: { label: 'Data Sections', items: [] },
      custom: { label: 'Custom', items: [] },
    };

    SECTION_TYPES.forEach(sec => {
      if (categories[sec.category]) {
        categories[sec.category].items.push(sec);
      }
    });

    let html = '';
    for (const [catKey, cat] of Object.entries(categories)) {
      html += `<div class="palette-category">`;
      html += `<div class="palette-category-label">${escapeHtml(cat.label)}</div>`;
      cat.items.forEach(sec => {
        const added = !sec.multi && state.canvasSections.some(cs => cs.typeId === sec.id);
        html += `
          <div class="palette-item ${added ? 'palette-item-dimmed' : ''}"
               data-type-id="${sec.id}"
               ${added ? 'title="Already added"' : `title="${escapeHtml(sec.description)}"`}>
            <span class="palette-icon">${sec.icon}</span>
            <span class="palette-name">${escapeHtml(sec.name)}</span>
            ${added ? '<span class="palette-check">\u2713</span>' : ''}
          </div>
        `;
      });
      html += `</div>`;
    }

    dom.palette.innerHTML = html;
  }

  // CANVAS MANAGEMENT
  function generateInstanceId(typeId) {
    instanceCounter++;
    return `${typeId}_${Date.now()}_${instanceCounter}`;
  }

  function addSection(typeId) {
    const secType = SECTION_MAP[typeId];
    if (!secType) return;

    // Non-multi sections can only be added once
    if (!secType.multi && state.canvasSections.some(cs => cs.typeId === typeId)) {
      return;
    }

    const instanceId = generateInstanceId(typeId);
    const section = {
      id: typeId,
      typeId,
      instanceId,
      config: getDefaultConfig(typeId),
      selectedItems: null,
    };

    state.canvasSections.push(section);
    renderCanvas();
    renderPalette();
    selectSection(instanceId);
  }

  function removeSection(instanceId) {
    const idx = state.canvasSections.findIndex(s => s.instanceId === instanceId);
    if (idx === -1) return;
    state.canvasSections.splice(idx, 1);

    if (state.selectedSection === instanceId) {
      state.selectedSection = null;
      renderPropertiesEmpty();
    }

    renderCanvas();
    renderPalette();
  }

  function selectSection(instanceId) {
    state.selectedSection = instanceId;
    renderCanvas();
    renderProperties(instanceId);
  }

  function getDefaultConfig(typeId) {
    const s = state.sessionData;
    const query = s?.query || 'Target';

    switch (typeId) {
      case 'cover':
        return {
          title: 'OSINT Intelligence Report',
          subtitle: `Assessment for ${query}`,
          analyst: '',
          date: new Date().toISOString().split('T')[0],
          companyName: '',
          logo: null,
        };
      case 'executive_summary':
        return {
          autoGenerate: true,
          content: extractAISummary() || '',
        };
      case 'methodology':
        return {
          content: `This assessment was conducted using automated OSINT (Open Source Intelligence) collection and analysis techniques. The methodology follows industry-standard practices including:\n\n` +
            `1. Passive Reconnaissance - Domain registration, DNS records, certificate transparency logs\n` +
            `2. Active Enumeration - Subdomain discovery, port scanning, technology fingerprinting\n` +
            `3. Breach Intelligence - Dark web monitoring, credential databases, paste sites\n` +
            `4. Vulnerability Assessment - CVE mapping, misconfiguration detection, security header analysis\n` +
            `5. Threat Correlation - Cross-referencing findings across sources, confidence scoring\n\n` +
            `All testing was performed from external perspective without authenticated access. Findings are scored by confidence level and severity.`,
        };
      case 'critical_findings':
        return {
          severityFilters: { CRITICAL: true, HIGH: true, MEDIUM: false, LOW: false, INFO: false },
          confidenceThreshold: 50,
          selectedIds: null,
        };
      case 'vulnerabilities':
        return {
          severityFilters: { CRITICAL: true, HIGH: true, MEDIUM: true, LOW: false, INFO: false },
          confidenceThreshold: 30,
          selectedIds: null,
        };
      case 'attack_surface':
        return {
          subsections: {
            subdomains: true, dns: true, ports: true,
            technologies: true, ssl: true, waf: true, cloud: true,
          },
          selectedIds: null,
        };
      case 'threat_intel':
        return {
          subsections: {
            breaches: true, credentials: true, darkweb: true, pastes: true, threatfeeds: true,
          },
          selectedIds: null,
        };
      case 'digital_identity':
        return {
          subsections: {
            social: true, emails: true, usernames: true, phones: true,
          },
          selectedIds: null,
        };
      case 'enumeration':
        return {
          subsections: {
            subdomain: true, directory: true, file: true, api: true, backup: true, vhost: true,
          },
          statusFilters: { 200: true, 301: true, 403: false, other: false },
          selectedIds: null,
        };
      case 'custom_text':
        return { title: 'Custom Section', content: '' };
      case 'custom_image':
        return { caption: '', width: 'full', imageData: null };
      case 'ioc_table':
        return {
          typeFilters: { ips: true, domains: true, urls: true, hashes: true, emails: true },
          selectedIds: null,
        };
      case 'mitre_mapping':
        return { enabledTactics: null };
      case 'timeline':
        return { dateRange: { start: '', end: '' }, eventTypes: null };
      case 'recommendations':
        return {
          content: extractRecommendations(),
          priorities: { CRITICAL: true, HIGH: true, MEDIUM: true, LOW: false },
        };
      case 'closing':
        return {
          disclaimer: `CONFIDENTIAL - This report contains sensitive security information intended solely for the authorized recipient. ` +
            `The findings and recommendations herein are based on automated OSINT collection at a point in time and may not reflect the current state. ` +
            `Unauthorized disclosure, copying, or distribution of this report is strictly prohibited. ` +
            `The assessor assumes no liability for actions taken based on these findings.`,
          watermark: true,
        };
      default:
        return {};
    }
  }

  // CANVAS RENDERING
  function renderCanvas() {
    if (!dom.canvas) return;

    if (state.canvasSections.length === 0) {
      dom.canvas.innerHTML = '';
      if (dom.canvasEmpty) dom.canvasEmpty.style.display = 'flex';
      return;
    }

    if (dom.canvasEmpty) dom.canvasEmpty.style.display = 'none';

    const html = state.canvasSections.map((sec, index) => {
      const secType = SECTION_MAP[sec.typeId] || { icon: '?', name: sec.typeId, description: '' };
      const isSelected = state.selectedSection === sec.instanceId;
      const itemCount = getItemCount(sec);
      const badge = itemCount !== null ? `<span class="card-badge">${itemCount} items</span>` : '';

      return `
        <div class="canvas-card ${isSelected ? 'canvas-card-selected' : ''}"
             data-instance="${sec.instanceId}" data-index="${index}" draggable="true">
          <div class="card-drag-handle" title="Drag to reorder">\u22EE\u22EE</div>
          <div class="card-body">
            <span class="card-icon">${secType.icon}</span>
            <div class="card-info">
              <div class="card-title">${escapeHtml(sec.config.title || secType.name)}</div>
              <div class="card-desc">${escapeHtml(secType.description)}</div>
            </div>
            ${badge}
          </div>
          <div class="card-actions">
            <button class="card-btn configure" title="Configure" data-instance="${sec.instanceId}">\u2699</button>
            <button class="card-btn remove" title="Remove" data-instance="${sec.instanceId}">\u00D7</button>
          </div>
        </div>
      `;
    }).join('');

    dom.canvas.innerHTML = html;
    bindCanvasEvents();
  }

  function getItemCount(sec) {
    if (!state.sessionData) return null;
    const results = state.sessionData.results || [];

    switch (sec.typeId) {
      case 'critical_findings':
      case 'vulnerabilities': {
        const items = getFilteredVulnResults(sec);
        return items.length;
      }
      case 'attack_surface': return getAttackSurfaceResults().length;
      case 'threat_intel': return getBreachResults().length;
      case 'digital_identity': return getDigitalIdentityResults().length;
      case 'enumeration': return getEnumerationResults().length;
      case 'ioc_table': return getIOCItems().length;
      case 'mitre_mapping': return getMitreItems().length;
      case 'timeline': return getTimelineItems().length;
      default: return null;
    }
  }

  // CANVAS DRAG AND DROP
  let dragSourceIndex = null;
  let dragOverIndex = null;

  function bindCanvasEvents() {
    const cards = dom.canvas.querySelectorAll('.canvas-card');

    cards.forEach(card => {
      // Click to select
      card.addEventListener('click', (e) => {
        if (e.target.closest('.card-btn.remove')) return;
        selectSection(card.dataset.instance);
      });

      // Remove button
      card.querySelector('.card-btn.remove')?.addEventListener('click', (e) => {
        e.stopPropagation();
        removeSection(card.dataset.instance);
      });

      // Configure button
      card.querySelector('.card-btn.configure')?.addEventListener('click', (e) => {
        e.stopPropagation();
        selectSection(card.dataset.instance);
      });

      // Drag events
      card.addEventListener('dragstart', handleDragStart);
      card.addEventListener('dragend', handleDragEnd);
      card.addEventListener('dragover', handleDragOver);
      card.addEventListener('dragenter', handleDragEnter);
      card.addEventListener('dragleave', handleDragLeave);
      card.addEventListener('drop', handleDrop);
    });
  }

  function handleDragStart(e) {
    state.isDragging = true;
    dragSourceIndex = parseInt(e.currentTarget.dataset.index);
    e.currentTarget.classList.add('canvas-card-dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', dragSourceIndex.toString());
  }

  function handleDragEnd(e) {
    state.isDragging = false;
    dragSourceIndex = null;
    dragOverIndex = null;
    e.currentTarget.classList.remove('canvas-card-dragging');
    dom.canvas.querySelectorAll('.canvas-card').forEach(c => {
      c.classList.remove('drag-over-top', 'drag-over-bottom', 'canvas-card-dragging');
    });
  }

  function handleDragOver(e) {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';

    const card = e.currentTarget;
    const rect = card.getBoundingClientRect();
    const midY = rect.top + rect.height / 2;

    card.classList.remove('drag-over-top', 'drag-over-bottom');
    if (e.clientY < midY) {
      card.classList.add('drag-over-top');
    } else {
      card.classList.add('drag-over-bottom');
    }
  }

  function handleDragEnter(e) {
    e.preventDefault();
    dragOverIndex = parseInt(e.currentTarget.dataset.index);
  }

  function handleDragLeave(e) {
    e.currentTarget.classList.remove('drag-over-top', 'drag-over-bottom');
  }

  function handleDrop(e) {
    e.preventDefault();
    e.stopPropagation();

    const targetCard = e.currentTarget;
    targetCard.classList.remove('drag-over-top', 'drag-over-bottom');

    const fromIndex = parseInt(e.dataTransfer.getData('text/plain'));
    let toIndex = parseInt(targetCard.dataset.index);

    if (isNaN(fromIndex) || isNaN(toIndex) || fromIndex === toIndex) return;

    const rect = targetCard.getBoundingClientRect();
    const midY = rect.top + rect.height / 2;
    const insertAfter = e.clientY >= midY;

    // Remove item from original position
    const [movedItem] = state.canvasSections.splice(fromIndex, 1);

    // Calculate new index after removal
    let newIndex = toIndex;
    if (fromIndex < toIndex) newIndex--;
    if (insertAfter) newIndex++;

    // Clamp
    newIndex = Math.max(0, Math.min(state.canvasSections.length, newIndex));

    state.canvasSections.splice(newIndex, 0, movedItem);
    renderCanvas();

    // Re-select the moved item
    if (state.selectedSection === movedItem.instanceId) {
      selectSection(movedItem.instanceId);
    }
  }

  // PROPERTIES PANEL
  function renderPropertiesEmpty() {
    if (dom.propertiesContent) dom.propertiesContent.innerHTML = '';
    if (dom.propertiesEmpty) dom.propertiesEmpty.style.display = 'flex';
  }

  function renderProperties(instanceId) {
    const sec = state.canvasSections.find(s => s.instanceId === instanceId);
    if (!sec) { renderPropertiesEmpty(); return; }

    if (dom.propertiesEmpty) dom.propertiesEmpty.style.display = 'none';
    if (!dom.propertiesContent) return;

    const secType = SECTION_MAP[sec.typeId] || {};
    let html = `<div class="props-header">
      <span class="props-icon">${secType.icon || ''}</span>
      <span class="props-title">${escapeHtml(secType.name || sec.typeId)}</span>
    </div>`;

    switch (sec.typeId) {
      case 'cover': html += renderCoverProps(sec); break;
      case 'executive_summary': html += renderExecSummaryProps(sec); break;
      case 'methodology': html += renderMethodologyProps(sec); break;
      case 'critical_findings': html += renderCriticalFindingsProps(sec); break;
      case 'vulnerabilities': html += renderVulnerabilitiesProps(sec); break;
      case 'attack_surface': html += renderAttackSurfaceProps(sec); break;
      case 'threat_intel': html += renderThreatIntelProps(sec); break;
      case 'digital_identity': html += renderDigitalIdentityProps(sec); break;
      case 'enumeration': html += renderEnumerationProps(sec); break;
      case 'custom_text': html += renderCustomTextProps(sec); break;
      case 'custom_image': html += renderCustomImageProps(sec); break;
      case 'ioc_table': html += renderIOCTableProps(sec); break;
      case 'mitre_mapping': html += renderMitreProps(sec); break;
      case 'timeline': html += renderTimelineProps(sec); break;
      case 'recommendations': html += renderRecommendationsProps(sec); break;
      case 'closing': html += renderClosingProps(sec); break;
      default: html += '<p class="props-empty-text">No configuration available.</p>';
    }

    dom.propertiesContent.innerHTML = html;
    bindPropertiesEvents(sec);
  }

  function renderCoverProps(sec) {
    const c = sec.config;
    return `
      <div class="props-group">
        <label class="props-label">Report Title</label>
        <input type="text" class="props-input" data-field="title" value="${escapeAttr(c.title)}" />
      </div>
      <div class="props-group">
        <label class="props-label">Subtitle</label>
        <input type="text" class="props-input" data-field="subtitle" value="${escapeAttr(c.subtitle)}" />
      </div>
      <div class="props-group">
        <label class="props-label">Analyst Name</label>
        <input type="text" class="props-input" data-field="analyst" value="${escapeAttr(c.analyst)}" placeholder="Your name" />
      </div>
      <div class="props-group">
        <label class="props-label">Date</label>
        <input type="date" class="props-input" data-field="date" value="${escapeAttr(c.date)}" />
      </div>
      <div class="props-group">
        <label class="props-label">Company Name</label>
        <input type="text" class="props-input" data-field="companyName" value="${escapeAttr(c.companyName)}" placeholder="Company / Organization" />
      </div>
      <div class="props-group">
        <label class="props-label">Logo</label>
        <div class="props-dropzone" id="logoDropzone">
          ${c.logo ? `<img src="${c.logo}" class="props-logo-preview" alt="Logo" />` : '<span class="dropzone-text">Drag & drop or click to upload logo</span>'}
          <input type="file" accept="image/*" class="props-file-input" data-field="logo" id="logoFileInput" />
        </div>
      </div>
    `;
  }

  function renderExecSummaryProps(sec) {
    const c = sec.config;
    const aiSummary = extractAISummary();
    return `
      <div class="props-group">
        <label class="props-toggle-row">
          <input type="checkbox" class="props-checkbox" data-field="autoGenerate" ${c.autoGenerate ? 'checked' : ''} />
          <span>Auto-generate from AI analysis</span>
        </label>
        ${aiSummary ? '<p class="props-hint">AI summary available from scan results.</p>' : '<p class="props-hint props-hint-warn">No AI summary found in session data.</p>'}
      </div>
      <div class="props-group">
        <label class="props-label">Summary Content</label>
        <textarea class="props-textarea props-textarea-large" data-field="content" placeholder="Enter executive summary...">${escapeHtml(c.content)}</textarea>
      </div>
    `;
  }

  function renderMethodologyProps(sec) {
    return `
      <div class="props-group">
        <label class="props-label">Methodology Description</label>
        <textarea class="props-textarea props-textarea-large" data-field="content" placeholder="Describe the assessment methodology...">${escapeHtml(sec.config.content)}</textarea>
      </div>
    `;
  }

  function renderCriticalFindingsProps(sec) {
    return renderVulnSectionProps(sec, true);
  }

  function renderVulnerabilitiesProps(sec) {
    return renderVulnSectionProps(sec, false);
  }

  function renderVulnSectionProps(sec, criticalOnly) {
    const c = sec.config;
    const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
    const items = getFilteredVulnResults(sec);

    let html = `
      <div class="props-group">
        <label class="props-label">Severity Filter</label>
        <div class="props-pills">
          ${severities.map(sev => `
            <button class="props-pill ${c.severityFilters[sev] ? 'props-pill-active' : ''}"
                    data-severity="${sev}" data-pill-type="severity">
              ${sev}
            </button>
          `).join('')}
        </div>
      </div>
      <div class="props-group">
        <label class="props-label">Confidence Threshold: <span id="confValue">${c.confidenceThreshold}%</span></label>
        <input type="range" class="props-slider" data-field="confidenceThreshold"
               min="0" max="100" value="${c.confidenceThreshold}" />
      </div>
      <div class="props-group">
        <div class="props-list-header">
          <span>${items.length} matching results</span>
          <div>
            <button class="props-mini-btn" data-action="selectAll">Select All</button>
            <button class="props-mini-btn" data-action="deselectAll">Deselect All</button>
          </div>
        </div>
        <div class="props-item-list">
    `;

    items.forEach(item => {
      const id = getResultId(item);
      const checked = !c.selectedIds || c.selectedIds.includes(id);
      const sev = item.data?.severity || 'INFO';
      const title = item.data?.title || item.data?.description || item.type || 'Finding';
      const conf = Math.round((item.confidence || 0) * 100);
      html += `
        <label class="props-item-row">
          <input type="checkbox" class="props-item-check" data-result-id="${escapeAttr(id)}" ${checked ? 'checked' : ''} />
          <span class="severity-badge sev-${sev.toLowerCase()}">${sev}</span>
          <span class="props-item-title">${escapeHtml(truncate(title, 60))}</span>
          <span class="props-item-source">${escapeHtml(item.source || '')}</span>
          <span class="props-item-conf">${conf}%</span>
        </label>
      `;
    });

    html += `</div></div>`;
    return html;
  }

  function renderAttackSurfaceProps(sec) {
    const c = sec.config;
    const subsections = {
      subdomains: 'Subdomains',
      dns: 'DNS Records',
      ports: 'Ports',
      technologies: 'Technologies',
      ssl: 'SSL/TLS',
      waf: 'WAF',
      cloud: 'Cloud Assets',
    };

    let html = `<div class="props-group">
      <label class="props-label">Sub-sections</label>
      <div class="props-toggles">
    `;
    for (const [key, label] of Object.entries(subsections)) {
      const items = getAttackSurfaceBySubsection(key);
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-subsection-check" data-subsection="${key}" ${c.subsections[key] ? 'checked' : ''} />
          <span>${label} (${items.length})</span>
        </label>
      `;
    }
    html += `</div></div>`;

    // Scrollable results list
    const allItems = getAttackSurfaceResults();
    html += renderItemChecklist(sec, allItems, 'attack_surface');
    return html;
  }

  function renderThreatIntelProps(sec) {
    const c = sec.config;
    const subsections = {
      breaches: 'Breaches',
      credentials: 'Credentials',
      darkweb: 'Dark Web',
      pastes: 'Pastes',
      threatfeeds: 'Threat Feeds',
    };

    let html = `<div class="props-group">
      <label class="props-label">Sub-sections</label>
      <div class="props-toggles">
    `;
    for (const [key, label] of Object.entries(subsections)) {
      const items = getThreatIntelBySubsection(key);
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-subsection-check" data-subsection="${key}" ${c.subsections[key] ? 'checked' : ''} />
          <span>${label} (${items.length})</span>
        </label>
      `;
    }
    html += `</div></div>`;

    const allItems = getBreachResults();
    html += renderItemChecklist(sec, allItems, 'threat_intel');
    return html;
  }

  function renderDigitalIdentityProps(sec) {
    const c = sec.config;
    const subsections = {
      social: 'Social Profiles',
      emails: 'Emails',
      usernames: 'Usernames',
      phones: 'Phones',
    };

    let html = `<div class="props-group">
      <label class="props-label">Sub-sections</label>
      <div class="props-toggles">
    `;
    for (const [key, label] of Object.entries(subsections)) {
      const items = getIdentityBySubsection(key);
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-subsection-check" data-subsection="${key}" ${c.subsections[key] ? 'checked' : ''} />
          <span>${label} (${items.length})</span>
        </label>
      `;
    }
    html += `</div></div>`;

    const allItems = getDigitalIdentityResults();
    html += renderItemChecklist(sec, allItems, 'digital_identity');
    return html;
  }

  function renderEnumerationProps(sec) {
    const c = sec.config;
    const subsections = {
      subdomain: 'Subdomain',
      directory: 'Directory',
      file: 'File',
      api: 'API',
      backup: 'Backup',
      vhost: 'VHost',
    };
    const statusCodes = ['200', '301', '403', 'other'];

    let html = `<div class="props-group">
      <label class="props-label">Brute Force Modes</label>
      <div class="props-toggles">
    `;
    for (const [key, label] of Object.entries(subsections)) {
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-subsection-check" data-subsection="${key}" ${c.subsections[key] ? 'checked' : ''} />
          <span>${label}</span>
        </label>
      `;
    }
    html += `</div></div>`;

    html += `<div class="props-group">
      <label class="props-label">Status Filter</label>
      <div class="props-pills">
        ${statusCodes.map(code => `
          <button class="props-pill ${c.statusFilters[code] ? 'props-pill-active' : ''}"
                  data-status="${code}" data-pill-type="status">
            ${code}
          </button>
        `).join('')}
      </div>
    </div>`;

    const allItems = getEnumerationResults();
    html += renderItemChecklist(sec, allItems, 'enumeration');
    return html;
  }

  function renderCustomTextProps(sec) {
    const c = sec.config;
    return `
      <div class="props-group">
        <label class="props-label">Section Title</label>
        <input type="text" class="props-input" data-field="title" value="${escapeAttr(c.title)}" />
      </div>
      <div class="props-group">
        <label class="props-label">Content</label>
        <div class="props-toolbar">
          <button class="props-toolbar-btn" data-format="bold" title="Bold"><b>B</b></button>
          <button class="props-toolbar-btn" data-format="italic" title="Italic"><i>I</i></button>
          <button class="props-toolbar-btn" data-format="heading" title="Heading">H</button>
          <button class="props-toolbar-btn" data-format="bullet" title="Bullet List">\u2022</button>
        </div>
        <textarea class="props-textarea props-textarea-large" data-field="content" id="customTextArea" placeholder="Enter your content...">${escapeHtml(c.content)}</textarea>
      </div>
    `;
  }

  function renderCustomImageProps(sec) {
    const c = sec.config;
    const widths = ['full', 'half', 'quarter'];
    return `
      <div class="props-group">
        <label class="props-label">Image</label>
        <div class="props-dropzone" id="imageDropzone">
          ${c.imageData ? `<img src="${c.imageData}" class="props-image-preview" alt="Uploaded" />` : '<span class="dropzone-text">Drag & drop or click to upload image</span>'}
          <input type="file" accept="image/*" class="props-file-input" data-field="imageData" id="imageFileInput" />
        </div>
      </div>
      <div class="props-group">
        <label class="props-label">Caption</label>
        <input type="text" class="props-input" data-field="caption" value="${escapeAttr(c.caption)}" placeholder="Image caption..." />
      </div>
      <div class="props-group">
        <label class="props-label">Width</label>
        <div class="props-pills">
          ${widths.map(w => `
            <button class="props-pill ${c.width === w ? 'props-pill-active' : ''}"
                    data-width="${w}" data-pill-type="width">
              ${w.charAt(0).toUpperCase() + w.slice(1)}
            </button>
          `).join('')}
        </div>
      </div>
    `;
  }

  function renderIOCTableProps(sec) {
    const c = sec.config;
    const types = { ips: 'IPs', domains: 'Domains', urls: 'URLs', hashes: 'Hashes', emails: 'Emails' };

    let html = `<div class="props-group">
      <label class="props-label">IOC Types</label>
      <div class="props-pills">
        ${Object.entries(types).map(([key, label]) => `
          <button class="props-pill ${c.typeFilters[key] ? 'props-pill-active' : ''}"
                  data-ioc-type="${key}" data-pill-type="iocType">
            ${label}
          </button>
        `).join('')}
      </div>
    </div>`;

    const allItems = getIOCItems();
    html += renderItemChecklist(sec, allItems, 'ioc_table');
    return html;
  }

  function renderMitreProps(sec) {
    const c = sec.config;
    const mitre = getMitreItems();
    const tactics = [...new Set(mitre.map(m => m.tactic || m.data?.tactic).filter(Boolean))];

    let html = `<div class="props-group">
      <label class="props-label">Tactics (${tactics.length} found)</label>
      <div class="props-toggles">
    `;
    tactics.forEach(tactic => {
      const enabled = !c.enabledTactics || c.enabledTactics.includes(tactic);
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-tactic-check" data-tactic="${escapeAttr(tactic)}" ${enabled ? 'checked' : ''} />
          <span>${escapeHtml(tactic)}</span>
        </label>
      `;
    });
    html += `</div></div>`;

    if (mitre.length === 0) {
      html += '<p class="props-hint props-hint-warn">No MITRE ATT&CK mappings found in session data.</p>';
    } else {
      html += `<p class="props-hint">${mitre.length} technique(s) mapped.</p>`;
    }

    return html;
  }

  function renderTimelineProps(sec) {
    const c = sec.config;
    const events = getTimelineItems();

    const eventTypes = [...new Set(events.map(e => e.type || e.data?.type || 'event').filter(Boolean))];

    let html = `
      <div class="props-group">
        <label class="props-label">Date Range</label>
        <div class="props-date-range">
          <input type="date" class="props-input props-input-half" data-field="dateRange.start" value="${escapeAttr(c.dateRange.start)}" placeholder="Start" />
          <span class="props-range-sep">to</span>
          <input type="date" class="props-input props-input-half" data-field="dateRange.end" value="${escapeAttr(c.dateRange.end)}" placeholder="End" />
        </div>
      </div>
      <div class="props-group">
        <label class="props-label">Event Types</label>
        <div class="props-toggles">
    `;
    eventTypes.forEach(et => {
      const enabled = !c.eventTypes || c.eventTypes.includes(et);
      html += `
        <label class="props-toggle-row">
          <input type="checkbox" class="props-event-check" data-event-type="${escapeAttr(et)}" ${enabled ? 'checked' : ''} />
          <span>${escapeHtml(et)}</span>
        </label>
      `;
    });
    html += `</div></div>`;

    if (events.length === 0) {
      html += '<p class="props-hint props-hint-warn">No timeline events found in session data.</p>';
    } else {
      html += `<p class="props-hint">${events.length} event(s) found.</p>`;
    }

    return html;
  }

  function renderRecommendationsProps(sec) {
    const c = sec.config;
    const priorities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

    return `
      <div class="props-group">
        <label class="props-label">Priority Filter</label>
        <div class="props-pills">
          ${priorities.map(p => `
            <button class="props-pill ${c.priorities[p] ? 'props-pill-active' : ''}"
                    data-priority="${p}" data-pill-type="priority">
              ${p}
            </button>
          `).join('')}
        </div>
      </div>
      <div class="props-group">
        <label class="props-label">Recommendations</label>
        <textarea class="props-textarea props-textarea-large" data-field="content" placeholder="Enter recommendations...">${escapeHtml(c.content)}</textarea>
      </div>
    `;
  }

  function renderClosingProps(sec) {
    const c = sec.config;
    return `
      <div class="props-group">
        <label class="props-label">Disclaimer Text</label>
        <textarea class="props-textarea props-textarea-large" data-field="disclaimer" placeholder="Enter disclaimer...">${escapeHtml(c.disclaimer)}</textarea>
      </div>
      <div class="props-group">
        <label class="props-toggle-row">
          <input type="checkbox" class="props-checkbox" data-field="watermark" ${c.watermark ? 'checked' : ''} />
          <span>"Confidential" Watermark</span>
        </label>
      </div>
    `;
  }

  function renderItemChecklist(sec, items, sectionType) {
    const c = sec.config;
    let html = `
      <div class="props-group">
        <div class="props-list-header">
          <span>${items.length} items</span>
          <div>
            <button class="props-mini-btn" data-action="selectAll">Select All</button>
            <button class="props-mini-btn" data-action="deselectAll">Deselect All</button>
          </div>
        </div>
        <div class="props-item-list">
    `;

    items.forEach(item => {
      const id = getResultId(item);
      const checked = !c.selectedIds || c.selectedIds.includes(id);
      const title = getItemDisplayTitle(item);
      const source = item.source || '';
      html += `
        <label class="props-item-row">
          <input type="checkbox" class="props-item-check" data-result-id="${escapeAttr(id)}" ${checked ? 'checked' : ''} />
          <span class="props-item-title">${escapeHtml(truncate(title, 70))}</span>
          <span class="props-item-source">${escapeHtml(source)}</span>
        </label>
      `;
    });

    html += `</div></div>`;
    return html;
  }

  // PROPERTIES EVENT BINDING
  function bindPropertiesEvents(sec) {
    if (!dom.propertiesContent) return;
    const content = dom.propertiesContent;

    // Text inputs
    content.querySelectorAll('.props-input[data-field]').forEach(input => {
      input.addEventListener('input', () => {
        const field = input.dataset.field;
        if (field.includes('.')) {
          const parts = field.split('.');
          if (!sec.config[parts[0]]) sec.config[parts[0]] = {};
          sec.config[parts[0]][parts[1]] = input.value;
        } else {
          sec.config[field] = input.value;
        }
        // Re-render canvas to update titles
        if (field === 'title') renderCanvas();
      });
    });

    // Textareas
    content.querySelectorAll('.props-textarea[data-field]').forEach(ta => {
      ta.addEventListener('input', () => {
        sec.config[ta.dataset.field] = ta.value;
      });
    });

    // Checkboxes (config fields)
    content.querySelectorAll('.props-checkbox[data-field]').forEach(cb => {
      cb.addEventListener('change', () => {
        sec.config[cb.dataset.field] = cb.checked;
        // For auto-generate, pre-fill content
        if (cb.dataset.field === 'autoGenerate' && cb.checked) {
          const summary = extractAISummary();
          if (summary) {
            sec.config.content = summary;
            renderProperties(sec.instanceId);
          }
        }
      });
    });

    // Severity pills
    content.querySelectorAll('.props-pill[data-pill-type="severity"]').forEach(pill => {
      pill.addEventListener('click', () => {
        const sev = pill.dataset.severity;
        sec.config.severityFilters[sev] = !sec.config.severityFilters[sev];
        renderProperties(sec.instanceId);
        renderCanvas();
      });
    });

    // Status pills (enumeration)
    content.querySelectorAll('.props-pill[data-pill-type="status"]').forEach(pill => {
      pill.addEventListener('click', () => {
        const status = pill.dataset.status;
        sec.config.statusFilters[status] = !sec.config.statusFilters[status];
        renderProperties(sec.instanceId);
      });
    });

    // IOC type pills
    content.querySelectorAll('.props-pill[data-pill-type="iocType"]').forEach(pill => {
      pill.addEventListener('click', () => {
        const iocType = pill.dataset.iocType;
        sec.config.typeFilters[iocType] = !sec.config.typeFilters[iocType];
        renderProperties(sec.instanceId);
      });
    });

    // Width pills (custom image)
    content.querySelectorAll('.props-pill[data-pill-type="width"]').forEach(pill => {
      pill.addEventListener('click', () => {
        sec.config.width = pill.dataset.width;
        renderProperties(sec.instanceId);
      });
    });

    // Priority pills
    content.querySelectorAll('.props-pill[data-pill-type="priority"]').forEach(pill => {
      pill.addEventListener('click', () => {
        const priority = pill.dataset.priority;
        sec.config.priorities[priority] = !sec.config.priorities[priority];
        renderProperties(sec.instanceId);
      });
    });

    // Confidence slider
    const slider = content.querySelector('.props-slider[data-field="confidenceThreshold"]');
    if (slider) {
      slider.addEventListener('input', () => {
        sec.config.confidenceThreshold = parseInt(slider.value);
        const label = content.querySelector('#confValue');
        if (label) label.textContent = slider.value + '%';
      });
      slider.addEventListener('change', () => {
        renderProperties(sec.instanceId);
        renderCanvas();
      });
    }

    // Subsection checkboxes
    content.querySelectorAll('.props-subsection-check').forEach(cb => {
      cb.addEventListener('change', () => {
        sec.config.subsections[cb.dataset.subsection] = cb.checked;
        renderProperties(sec.instanceId);
        renderCanvas();
      });
    });

    // Tactic checkboxes (MITRE)
    content.querySelectorAll('.props-tactic-check').forEach(cb => {
      cb.addEventListener('change', () => {
        if (!sec.config.enabledTactics) {
          const mitre = getMitreItems();
          sec.config.enabledTactics = [...new Set(mitre.map(m => m.tactic || m.data?.tactic).filter(Boolean))];
        }
        const tactic = cb.dataset.tactic;
        if (cb.checked) {
          if (!sec.config.enabledTactics.includes(tactic)) sec.config.enabledTactics.push(tactic);
        } else {
          sec.config.enabledTactics = sec.config.enabledTactics.filter(t => t !== tactic);
        }
      });
    });

    // Event type checkboxes (Timeline)
    content.querySelectorAll('.props-event-check').forEach(cb => {
      cb.addEventListener('change', () => {
        if (!sec.config.eventTypes) {
          const events = getTimelineItems();
          sec.config.eventTypes = [...new Set(events.map(e => e.type || e.data?.type || 'event').filter(Boolean))];
        }
        const et = cb.dataset.eventType;
        if (cb.checked) {
          if (!sec.config.eventTypes.includes(et)) sec.config.eventTypes.push(et);
        } else {
          sec.config.eventTypes = sec.config.eventTypes.filter(t => t !== et);
        }
      });
    });

    // Select All / Deselect All
    content.querySelectorAll('.props-mini-btn[data-action]').forEach(btn => {
      btn.addEventListener('click', () => {
        const checks = content.querySelectorAll('.props-item-check');
        const selectAll = btn.dataset.action === 'selectAll';
        const ids = [];
        checks.forEach(cb => {
          cb.checked = selectAll;
          if (selectAll) ids.push(cb.dataset.resultId);
        });
        sec.config.selectedIds = selectAll ? null : [];
        renderCanvas();
      });
    });

    // Individual item checkboxes
    content.querySelectorAll('.props-item-check').forEach(cb => {
      cb.addEventListener('change', () => {
        const allChecks = content.querySelectorAll('.props-item-check');
        const checkedIds = [];
        allChecks.forEach(c => { if (c.checked) checkedIds.push(c.dataset.resultId); });

        // If all are checked, set to null (means "all")
        if (checkedIds.length === allChecks.length) {
          sec.config.selectedIds = null;
        } else {
          sec.config.selectedIds = checkedIds;
        }
        renderCanvas();
      });
    });

    // File inputs (logo, custom image)
    content.querySelectorAll('.props-file-input').forEach(input => {
      const dropzone = input.closest('.props-dropzone');
      if (dropzone) {
        dropzone.addEventListener('click', (e) => {
          if (e.target === input) return;
          input.click();
        });
        dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dropzone-active'); });
        dropzone.addEventListener('dragleave', () => { dropzone.classList.remove('dropzone-active'); });
        dropzone.addEventListener('drop', (e) => {
          e.preventDefault();
          dropzone.classList.remove('dropzone-active');
          if (e.dataTransfer.files.length > 0) {
            handleFileUpload(input.dataset.field, e.dataTransfer.files[0], sec);
          }
        });
      }
      input.addEventListener('change', () => {
        if (input.files.length > 0) {
          handleFileUpload(input.dataset.field, input.files[0], sec);
        }
      });
    });

    // Formatting toolbar for custom text
    content.querySelectorAll('.props-toolbar-btn[data-format]').forEach(btn => {
      btn.addEventListener('click', () => {
        const ta = content.querySelector('#customTextArea');
        if (!ta) return;
        applyTextFormat(ta, btn.dataset.format);
        sec.config.content = ta.value;
      });
    });
  }

  function handleFileUpload(field, file, sec) {
    if (!file || !file.type.startsWith('image/')) return;

    const reader = new FileReader();
    reader.onload = (e) => {
      const dataUrl = e.target.result;
      if (field === 'logo') {
        sec.config.logo = dataUrl;
        state.uploadedImages['cover_logo'] = dataUrl;
      } else if (field === 'imageData') {
        sec.config.imageData = dataUrl;
        state.uploadedImages[sec.instanceId] = dataUrl;
      }
      renderProperties(sec.instanceId);

      // Also upload to server for DOCX embedding
      uploadImageToServer(file, sec.instanceId);
    };
    reader.readAsDataURL(file);
  }

  async function uploadImageToServer(file, instanceId) {
    try {
      const formData = new FormData();
      formData.append('image', file);
      formData.append('instanceId', instanceId);
      await fetch('/api/report-builder/upload-image', {
        method: 'POST',
        body: formData,
      });
    } catch (err) {
      console.warn('Image upload to server failed (will use base64 fallback):', err);
    }
  }

  function applyTextFormat(textarea, format) {
    const start = textarea.selectionStart;
    const end = textarea.selectionEnd;
    const text = textarea.value;
    const selected = text.substring(start, end);
    let replacement = '';

    switch (format) {
      case 'bold':
        replacement = `**${selected || 'bold text'}**`;
        break;
      case 'italic':
        replacement = `_${selected || 'italic text'}_`;
        break;
      case 'heading':
        replacement = `\n## ${selected || 'Heading'}\n`;
        break;
      case 'bullet':
        replacement = selected
          ? selected.split('\n').map(line => `- ${line}`).join('\n')
          : '- List item';
        break;
      default:
        return;
    }

    textarea.value = text.substring(0, start) + replacement + text.substring(end);
    textarea.focus();
    textarea.selectionStart = start;
    textarea.selectionEnd = start + replacement.length;
  }

  // RESULT DATA EXTRACTION HELPERS
  function getResults() {
    return state.sessionData?.results || [];
  }

  function getResultId(result) {
    if (result._rbId) return result._rbId;
    const parts = [result.source || '', result.type || ''];
    if (result.data?.title) parts.push(result.data.title);
    else if (result.data?.email) parts.push(result.data.email);
    else if (result.data?.url) parts.push(result.data.url);
    else if (result.data?.domain) parts.push(result.data.domain);
    else if (result.data?.ip) parts.push(result.data.ip);
    else if (result.data?.breachName) parts.push(result.data.breachName);
    else if (result.data?.platform) parts.push(result.data.platform);
    else if (result.data?.description) parts.push(result.data.description.substring(0, 50));
    else parts.push(JSON.stringify(result.data || {}).substring(0, 40));
    return parts.join('::');
  }

  function getItemDisplayTitle(item) {
    const d = item.data || {};
    return d.title || d.description || d.breachName || d.email || d.url ||
      d.domain || d.ip || d.platform || d.username || d.path ||
      d.hash || d.name || item.type || 'Unknown';
  }

  const VULN_TYPES = [
    'cve_findings', 'cve_summary', 'nuclei_vuln', 'nikto_finding', 'zap_finding',
    'sqlmap_vuln', 'subdomain_takeover', 'ai_vulnerability', 'vulnerabilities',
    'ssl_issue', 'security_header_issue', 'misconfig',
  ];

  function getVulnResults() {
    return getResults().filter(r => VULN_TYPES.includes(r.type) || (r.data?.severity && r.data?.severity !== 'INFO'));
  }

  function getFilteredVulnResults(sec) {
    const c = sec.config;
    const vulns = getVulnResults();
    return vulns.filter(r => {
      const sev = (r.data?.severity || 'INFO').toUpperCase();
      if (!c.severityFilters[sev]) return false;
      const conf = (r.confidence || 0) * 100;
      if (conf < c.confidenceThreshold) return false;
      return true;
    });
  }

  const BREACH_TYPES = [
    'confirmed_breach', 'breach_mention', 'breach_source_hit', 'hibp_breaches',
    'dehashed_result', 'leakcheck_result', 'credential_leak', 'dark_web_mention',
    'dark_web_hit', 'telegram_mention', 'paste_found', 'code_exposure',
    'urlhaus_host', 'threatfox_iocs', 'threatfeed_hit', 'ransomware_mention',
    'claude_breach_intel', 'claude_related_leak', 'claude_leak_risk',
    'claude_download_intel', 'claude_leak_intel',
  ];

  function getBreachResults() {
    return getResults().filter(r => BREACH_TYPES.includes(r.type));
  }

  function getThreatIntelBySubsection(subsection) {
    const results = getResults();
    switch (subsection) {
      case 'breaches':
        return results.filter(r => ['confirmed_breach', 'breach_mention', 'breach_source_hit', 'hibp_breaches',
          'claude_breach_intel', 'claude_related_leak', 'claude_leak_risk'].includes(r.type));
      case 'credentials':
        return results.filter(r => ['dehashed_result', 'leakcheck_result', 'credential_leak',
          'claude_download_intel', 'claude_leak_intel'].includes(r.type));
      case 'darkweb':
        return results.filter(r => ['dark_web_mention', 'dark_web_hit', 'telegram_mention', 'ransomware_mention'].includes(r.type));
      case 'pastes':
        return results.filter(r => ['paste_found', 'code_exposure'].includes(r.type));
      case 'threatfeeds':
        return results.filter(r => ['urlhaus_host', 'threatfox_iocs', 'threatfeed_hit'].includes(r.type));
      default:
        return [];
    }
  }

  const ATTACK_SURFACE_TYPES = [
    'subdomain', 'cert_transparency', 'dns_record', 'dns_bruteforce',
    'host_scan', 'exposed_host', 'port_scan', 'nmap_result',
    'technology_stack', 'tech_detection', 'ssl_certificate', 'ssl_issue',
    'waf_detection', 'waf_result', 'cloud_asset', 'security_headers',
    'dns_security_summary', 'internetdb_scan', 'censys_exposure',
    'certificates', 'cert_summary', 'interesting_subdomains',
    'subdomain_bruteforce', 'geolocation', 'asn_summary', 'bgp_info',
  ];

  function getAttackSurfaceResults() {
    return getResults().filter(r => ATTACK_SURFACE_TYPES.includes(r.type));
  }

  function getAttackSurfaceBySubsection(subsection) {
    const results = getResults();
    switch (subsection) {
      case 'subdomains':
        return results.filter(r => ['subdomain', 'cert_transparency', 'subdomain_bruteforce', 'cert_summary', 'interesting_subdomains'].includes(r.type));
      case 'dns':
        return results.filter(r => ['dns_record', 'dns_bruteforce', 'dns_security_summary'].includes(r.type));
      case 'ports':
        return results.filter(r => ['host_scan', 'exposed_host', 'port_scan', 'nmap_result', 'internetdb_scan'].includes(r.type));
      case 'technologies':
        return results.filter(r => ['technology_stack', 'tech_detection', 'security_headers'].includes(r.type));
      case 'ssl':
        return results.filter(r => ['ssl_certificate', 'ssl_issue', 'certificates'].includes(r.type));
      case 'waf':
        return results.filter(r => ['waf_detection', 'waf_result'].includes(r.type));
      case 'cloud':
        return results.filter(r => ['cloud_asset', 'censys_exposure', 'geolocation', 'asn_summary', 'bgp_info'].includes(r.type));
      default:
        return [];
    }
  }

  const IDENTITY_TYPES = [
    'social_profile', 'username_match', 'email_social_hit', 'phone_social_hit',
    'discovered_email', 'predicted_email', 'email_presence',
    'gravatar_profile', 'linked_account', 'enumeration_summary',
    'behavioral_profile', 'employee_profile', 'linkedin_profile',
    'company_page', 'employee_summary', 'github_exposure',
    'github_deep_summary', 'wayback_exposure',
  ];

  function getDigitalIdentityResults() {
    return getResults().filter(r => IDENTITY_TYPES.includes(r.type));
  }

  function getIdentityBySubsection(subsection) {
    const results = getResults();
    switch (subsection) {
      case 'social':
        return results.filter(r => ['social_profile', 'username_match', 'gravatar_profile', 'linked_account',
          'behavioral_profile', 'employee_profile', 'linkedin_profile', 'company_page'].includes(r.type));
      case 'emails':
        return results.filter(r => ['discovered_email', 'predicted_email', 'email_presence', 'email_social_hit'].includes(r.type));
      case 'usernames':
        return results.filter(r => ['username_match', 'enumeration_summary', 'github_exposure', 'github_deep_summary'].includes(r.type));
      case 'phones':
        return results.filter(r => ['phone_social_hit'].includes(r.type));
      default:
        return [];
    }
  }

  const ENUM_TYPES = [
    'subdomain_bruteforce', 'directory_bruteforce', 'api_bruteforce',
    'backup_bruteforce', 'file_bruteforce', 'vhost_bruteforce',
    'bruteforce_summary', 'hidden_route',
  ];

  function getEnumerationResults() {
    return getResults().filter(r => ENUM_TYPES.includes(r.type) || r.source === 'BruteForce');
  }

  function getIOCItems() {
    const session = state.sessionData;
    if (!session) return [];

    // Try cached IOCs from session
    if (session.iocs) {
      const items = [];
      const iocs = session.iocs;
      if (iocs.ips) iocs.ips.forEach(ip => items.push({ type: 'ip', value: ip, data: { ip }, source: 'IOC' }));
      if (iocs.domains) iocs.domains.forEach(d => items.push({ type: 'domain', value: d, data: { domain: d }, source: 'IOC' }));
      if (iocs.urls) iocs.urls.forEach(u => items.push({ type: 'url', value: u, data: { url: u }, source: 'IOC' }));
      if (iocs.hashes) iocs.hashes.forEach(h => items.push({ type: 'hash', value: h, data: { hash: h }, source: 'IOC' }));
      if (iocs.emails) iocs.emails.forEach(e => items.push({ type: 'email', value: e, data: { email: e }, source: 'IOC' }));
      return items;
    }

    // Fallback: extract from results
    const items = [];
    const seen = new Set();
    getResults().forEach(r => {
      const d = r.data || {};
      if (d.ip && !seen.has(d.ip)) { seen.add(d.ip); items.push({ type: 'ip', value: d.ip, data: d, source: r.source }); }
      if (d.domain && !seen.has(d.domain)) { seen.add(d.domain); items.push({ type: 'domain', value: d.domain, data: d, source: r.source }); }
      if (d.url && !seen.has(d.url)) { seen.add(d.url); items.push({ type: 'url', value: d.url, data: d, source: r.source }); }
      if (d.hash && !seen.has(d.hash)) { seen.add(d.hash); items.push({ type: 'hash', value: d.hash, data: d, source: r.source }); }
      if (d.email && !seen.has(d.email)) { seen.add(d.email); items.push({ type: 'email', value: d.email, data: d, source: r.source }); }
    });
    return items;
  }

  function getMitreItems() {
    const session = state.sessionData;
    if (!session) return [];
    if (session.mitre?.techniques) return session.mitre.techniques;
    if (session.mitre?.tactics) {
      const items = [];
      for (const [tactic, techniques] of Object.entries(session.mitre.tactics)) {
        (Array.isArray(techniques) ? techniques : []).forEach(t => {
          items.push({ tactic, technique: t.technique || t.name || t, id: t.id || '', data: t });
        });
      }
      return items;
    }
    return [];
  }

  function getTimelineItems() {
    const session = state.sessionData;
    if (!session) return [];
    if (session.timeline?.events) return session.timeline.events;
    if (Array.isArray(session.timeline)) return session.timeline;
    return [];
  }

  function extractAISummary() {
    const session = state.sessionData;
    if (!session) return '';

    // Check for AI analysis results
    const aiResults = (session.results || []).filter(r =>
      r.type === 'ai_correlation_insight' || r.type === 'ai_analysis' || r.type === 'ai_summary'
    );
    if (aiResults.length > 0) {
      return aiResults.map(r => r.data?.summary || r.data?.insight || '').filter(Boolean).join('\n\n');
    }

    // Check session-level AI summary
    if (session.aiSummary) return session.aiSummary;
    if (session.ai_summary) return session.ai_summary;

    return '';
  }

  function extractRecommendations() {
    const session = state.sessionData;
    if (!session) return '';

    const recs = session.threatScore?.recommendations || [];
    if (recs.length > 0) {
      return recs.map((r, i) => `${i + 1}. ${typeof r === 'string' ? r : r.text || r.description || JSON.stringify(r)}`).join('\n');
    }

    return '';
  }

  // TEMPLATE MANAGEMENT
  function populateTemplateSelect() {
    if (!dom.templateSelect) return;

    let html = '<option value="">-- Select Template --</option>';
    html += '<optgroup label="Built-in Templates">';
    DEFAULT_TEMPLATES.forEach(t => {
      html += `<option value="builtin:${t.name}">${t.name}</option>`;
    });
    html += '</optgroup>';

    if (state.templates.length > 0) {
      html += '<optgroup label="Saved Templates">';
      state.templates.forEach(t => {
        const name = typeof t === 'string' ? t : t.name;
        html += `<option value="saved:${name}">${name}</option>`;
      });
      html += '</optgroup>';
    }

    dom.templateSelect.innerHTML = html;
  }

  function loadTemplate(template) {
    state.canvasSections = [];
    instanceCounter = 0;

    const sectionIds = template.sections || [];
    sectionIds.forEach(secId => {
      const typeId = typeof secId === 'string' ? secId : secId.typeId;
      const secType = SECTION_MAP[typeId];
      if (!secType) return;

      const instanceId = generateInstanceId(typeId);
      const config = (typeof secId === 'object' && secId.config)
        ? { ...getDefaultConfig(typeId), ...secId.config }
        : getDefaultConfig(typeId);

      state.canvasSections.push({
        id: typeId,
        typeId,
        instanceId,
        config,
        selectedItems: (typeof secId === 'object' && secId.selectedItems) || null,
      });
    });

    state.selectedSection = null;
    renderCanvas();
    renderPalette();
    renderPropertiesEmpty();
  }

  async function saveTemplate(name) {
    if (!name || !name.trim()) return;
    name = name.trim();

    const templateData = {
      name,
      sections: state.canvasSections.map(s => ({
        typeId: s.typeId,
        config: s.config,
        selectedItems: s.selectedItems,
      })),
    };

    try {
      const res = await fetch('/api/report-builder/templates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(templateData),
      });

      if (res.ok) {
        const existing = state.templates.findIndex(t => (t.name || t) === name);
        if (existing >= 0) {
          state.templates[existing] = templateData;
        } else {
          state.templates.push(templateData);
        }
        populateTemplateSelect();
        showToast('Template saved successfully');
      } else {
        showToast('Failed to save template', 'error');
      }
    } catch (err) {
      console.error('Save template failed:', err);
      showToast('Failed to save template: ' + err.message, 'error');
    }
  }

  async function deleteTemplate(name) {
    if (!name) return;

    try {
      const res = await fetch(`/api/report-builder/templates/${encodeURIComponent(name)}`, {
        method: 'DELETE',
      });

      if (res.ok) {
        state.templates = state.templates.filter(t => (t.name || t) !== name);
        populateTemplateSelect();
        showToast('Template deleted');
      } else {
        showToast('Failed to delete template', 'error');
      }
    } catch (err) {
      console.error('Delete template failed:', err);
      showToast('Failed to delete template: ' + err.message, 'error');
    }
  }

  // EXPORT (DOCX GENERATION)
  async function exportReport() {
    if (state.canvasSections.length === 0) {
      showToast('Add sections to the canvas before exporting', 'error');
      return;
    }

    const coverSection = state.canvasSections.find(s => s.typeId === 'cover');
    const coverConfig = coverSection?.config || {};

    const payload = {
      sessionId: state.sessionId,
      sections: state.canvasSections.map(s => ({
        typeId: s.typeId,
        config: s.config,
        selectedItems: s.config.selectedIds || null,
      })),
      branding: {
        logo: state.uploadedImages['cover_logo'] || coverConfig.logo || null,
        companyName: coverConfig.companyName || '',
      },
    };

    showExportOverlay(true);
    updateExportStatus('Generating report...');

    try {
      const res = await fetch('/api/report-builder/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error || `Server returned ${res.status}`);
      }

      updateExportStatus('Downloading...');

      const blob = await res.blob();
      const filename = `OSINT_Report_${state.sessionData?.query || 'report'}_${Date.now()}.docx`
        .replace(/[^a-zA-Z0-9._-]/g, '_');

      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      updateExportStatus('Report downloaded successfully!');
      setTimeout(() => showExportOverlay(false), 2000);
    } catch (err) {
      console.error('Export failed:', err);
      updateExportStatus('Export failed: ' + err.message);
      setTimeout(() => showExportOverlay(false), 4000);
    }
  }

  function showExportOverlay(show) {
    if (dom.exportOverlay) {
      dom.exportOverlay.style.display = show ? 'flex' : 'none';
    }
  }

  function updateExportStatus(message) {
    if (dom.exportStatus) dom.exportStatus.textContent = message;
  }

  // AUTO-SAVE / RESTORE
  function getStorageKey() {
    return `rb_autosave_${state.sessionId}`;
  }

  function startAutoSave() {
    if (autoSaveTimer) clearInterval(autoSaveTimer);
    autoSaveTimer = setInterval(() => {
      try {
        const data = {
          canvasSections: state.canvasSections,
          uploadedImages: state.uploadedImages,
          timestamp: Date.now(),
        };
        localStorage.setItem(getStorageKey(), JSON.stringify(data));
      } catch (e) {
        // localStorage might be full or unavailable
      }
    }, 10000); // Every 10 seconds
  }

  function restoreAutoSave() {
    try {
      const saved = localStorage.getItem(getStorageKey());
      if (!saved) return;

      const data = JSON.parse(saved);
      // Only restore if saved within last 24 hours
      if (Date.now() - data.timestamp > 86400000) {
        localStorage.removeItem(getStorageKey());
        return;
      }

      if (data.canvasSections && data.canvasSections.length > 0) {
        state.canvasSections = data.canvasSections;
        state.uploadedImages = data.uploadedImages || {};
        // Restore instance counter
        instanceCounter = data.canvasSections.reduce((max, s) => {
          const parts = s.instanceId.split('_');
          const num = parseInt(parts[parts.length - 1]) || 0;
          return Math.max(max, num);
        }, 0);
        renderCanvas();
        renderPalette();
        showToast('Previous session restored');
      }
    } catch (e) {
      // Corrupt data, ignore
    }
  }

  function clearAutoSave() {
    try { localStorage.removeItem(getStorageKey()); } catch (e) { /* ignore */ }
  }

  // GLOBAL EVENT BINDINGS
  function bindEvents() {
    // Palette clicks
    if (dom.palette) {
      dom.palette.addEventListener('click', (e) => {
        const item = e.target.closest('.palette-item');
        if (!item || item.classList.contains('palette-item-dimmed')) return;
        addSection(item.dataset.typeId);
      });
    }

    // Template select
    if (dom.templateSelect) {
      dom.templateSelect.addEventListener('change', () => {
        const val = dom.templateSelect.value;
        if (!val) return;

        if (val.startsWith('builtin:')) {
          const name = val.substring(8);
          const tmpl = DEFAULT_TEMPLATES.find(t => t.name === name);
          if (tmpl) {
            loadTemplate(tmpl);
            state.currentTemplate = name;
          }
        } else if (val.startsWith('saved:')) {
          const name = val.substring(6);
          const tmpl = state.templates.find(t => (t.name || t) === name);
          if (tmpl && tmpl.sections) {
            loadTemplate(tmpl);
            state.currentTemplate = name;
          }
        }
      });
    }

    // Save template
    if (dom.templateSaveBtn) {
      dom.templateSaveBtn.addEventListener('click', () => {
        const name = prompt('Enter template name:');
        if (name) saveTemplate(name);
      });
    }

    // Delete template
    if (dom.templateDeleteBtn) {
      dom.templateDeleteBtn.addEventListener('click', () => {
        const val = dom.templateSelect?.value;
        if (!val || val.startsWith('builtin:')) {
          showToast('Cannot delete built-in templates', 'error');
          return;
        }
        if (val.startsWith('saved:')) {
          const name = val.substring(6);
          if (confirm(`Delete template "${name}"?`)) {
            deleteTemplate(name);
          }
        }
      });
    }

    // Export
    if (dom.exportBtn) {
      dom.exportBtn.addEventListener('click', exportReport);
    }

    // Back button
    if (dom.backBtn) {
      dom.backBtn.addEventListener('click', () => {
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = state.sessionId ? `/?session=${state.sessionId}` : '/';
        }
      });
    }

    // Click outside canvas cards to deselect
    if (dom.canvas) {
      dom.canvas.addEventListener('click', (e) => {
        if (e.target === dom.canvas) {
          state.selectedSection = null;
          renderCanvas();
          renderPropertiesEmpty();
        }
      });
    }

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      // Delete selected section
      if ((e.key === 'Delete' || e.key === 'Backspace') && state.selectedSection) {
        // Don't capture if user is typing in an input
        if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
        removeSection(state.selectedSection);
      }

      // Ctrl+S to export
      if ((e.ctrlKey || e.metaKey) && e.key === 's') {
        e.preventDefault();
        exportReport();
      }

      // Escape to deselect
      if (e.key === 'Escape' && state.selectedSection) {
        state.selectedSection = null;
        renderCanvas();
        renderPropertiesEmpty();
      }
    });

    // Cleanup on unload
    window.addEventListener('beforeunload', () => {
      if (autoSaveTimer) clearInterval(autoSaveTimer);
      // Do a final save
      try {
        const data = {
          canvasSections: state.canvasSections,
          uploadedImages: state.uploadedImages,
          timestamp: Date.now(),
        };
        localStorage.setItem(getStorageKey(), JSON.stringify(data));
      } catch (e) { /* ignore */ }
    });
  }

  // UTILITIES
  function escapeHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  function escapeAttr(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  function truncate(str, max) {
    if (!str) return '';
    return str.length > max ? str.substring(0, max) + '...' : str;
  }

  function showToast(message, type) {
    type = type || 'success';
    const existing = document.querySelector('.rb-toast');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.className = `rb-toast rb-toast-${type}`;
    toast.textContent = message;
    document.body.appendChild(toast);

    requestAnimationFrame(() => { toast.classList.add('rb-toast-visible'); });
    setTimeout(() => {
      toast.classList.remove('rb-toast-visible');
      setTimeout(() => toast.remove(), 300);
    }, 3000);
  }

  // EXPOSE PUBLIC API (for potential external use)
  window.ReportBuilder = {
    getState: () => state,
    addSection,
    removeSection,
    exportReport,
    loadTemplate,
    clearAutoSave,
  };

  // BOOT
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
