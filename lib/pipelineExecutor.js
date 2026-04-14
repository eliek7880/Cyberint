'use strict';

const { ScanContext } = require('./scanContext');
const { getStagesForQuery, getPipelineSummary } = require('./stageRegistry');
const { runEngineWithContext, EngineHealthTracker } = require('./engineAdapter');
const { deduplicateResults, generateCorrelations } = require('./deduplicator');
const { validateCVEs } = require('./cveValidator');
const { validateWithAI } = require('./aiCveValidator');

// These are loaded dynamically since they may not all exist
let calculateThreatScore, extractIOCs, buildThreatProfile, mapToATTACK, buildTimeline;
let buildEntityGraph, toVisualization;
let runFullCorrelation;
let loadAIConfig, claudeDeepLeakHunt, filterFalsePositives, analyzeVulnerabilities;
let generateAttackPath, generateExecutiveSummary;
let scanDiff, alertManager, db;

function initDependencies(deps) {
    calculateThreatScore = deps.calculateThreatScore;
    extractIOCs = deps.extractIOCs;
    buildThreatProfile = deps.buildThreatProfile;
    mapToATTACK = deps.mapToATTACK;
    buildTimeline = deps.buildTimeline;
    buildEntityGraph = deps.buildEntityGraph || (() => ({ nodes: [], edges: [] }));
    toVisualization = deps.toVisualization || (g => g);
    runFullCorrelation = deps.runFullCorrelation;
    loadAIConfig = deps.loadAIConfig;
    claudeDeepLeakHunt = deps.claudeDeepLeakHunt;
    filterFalsePositives = deps.filterFalsePositives;
    analyzeVulnerabilities = deps.analyzeVulnerabilities;
    generateAttackPath = deps.generateAttackPath;
    generateExecutiveSummary = deps.generateExecutiveSummary;
    scanDiff = deps.scanDiff;
    alertManager = deps.alertManager;
    db = deps.db;
}

// Global health tracker (persists across scans)
const engineHealth = new EngineHealthTracker();

function ts() { return new Date().toISOString(); }

//  runEngineStages — Runs stages 1–6 for a single target

/**
 * Run engine stages (1-6) for a given target.
 * Results accumulate into the provided ScanContext.
 *
 * @param {string} target - The query target
 * @param {string} targetType - Query type (domain, ip, email, etc.)
 * @param {ScanContext} ctx - Shared context (mutated in place)
 * @param {Object} options
 * @param {string} [options.profileId='full'] - Scan profile
 * @param {Map} options.engineFnMap - Map of engineFnName → function
 * @param {Function} options.send - SSE send function
 * @param {Object} [options.aggregator] - Aggregator for backwards compat
 * @param {string} [options.sessionId] - Session ID
 * @param {Object} [options.progress] - Mutable { completed, total } for cross-wave tracking
 * @param {string} [options.stagePrefix=''] - Prefix for stage IDs (e.g. 'w1' for wave 1)
 * @returns {{ stageCount: number }}
 */
async function runEngineStages(target, targetType, ctx, options) {
    const { profileId = 'full', skipStages = [], engineFnMap, send, aggregator, sessionId, progress, stagePrefix = '' } = options;
    const skipSet = new Set(skipStages);
    const stages = getStagesForQuery(targetType, profileId).filter(s => !s.builtIn && !skipSet.has(s.id));

    for (const stage of stages) {
        const effectiveId = stagePrefix ? `${stagePrefix}_${stage.id}` : stage.id;

        // Check if optional stage should be skipped (all engines have conditions that return false)
        if (stage.optional && stage.engines.length > 0) {
            const runnableEngines = stage.engines.filter(e => {
                if (!e.condition) return true; // no condition = always runnable
                try {
                    return e.condition(ctx);
                } catch (condErr) {
                    // Fail-open: if condition check throws, assume engine should run
                    console.warn(`[pipeline] Engine condition check failed for ${e.name}, defaulting to run:`, condErr.message);
                    send('log', { level: 'warning', message: `   ⚠ ${e.name} condition check failed (${condErr.message}), will run anyway`, timestamp: ts() });
                    return true;
                }
            });
            if (runnableEngines.length === 0) {
                send('stage_skip', {
                    stageId: effectiveId,
                    name: stage.name,
                    order: stage.order,
                    reason: 'all engine conditions explicitly returned false',
                    timestamp: ts(),
                });
                send('log', {
                    level: 'detail',
                    message: `   ⊘ Skipping optional stage ${stage.order}: ${stage.name} (explicitly disabled)`,
                    timestamp: ts(),
                });
                continue;
            }
        }

        ctx.startStage(effectiveId);

        send('stage_start', {
            stageId: effectiveId,
            name: stage.name,
            order: stage.order,
            description: stage.description,
            engines: stage.engines.map(e => e.name),
            engineCount: stage.engines.length,
            contextStats: ctx.getContextStats(),
            timestamp: ts(),
        });

        send('log', {
            level: 'info',
            message: `━━━ STAGE ${stage.order}: ${stage.name.toUpperCase()} ━━━ ${stage.engines.length} engine(s)`,
            timestamp: ts(),
        });

        // Run all engines in this stage in parallel
        const enginePromises = stage.engines.map(async (engineDef) => {
            const fnRef = engineFnMap.get(engineDef.fn);
            if (!fnRef) {
                send('engine_skip', { name: engineDef.name, stage: effectiveId, reason: 'function not found' });
                return;
            }

            const result = await runEngineWithContext(
                engineDef, target, targetType, ctx, fnRef, effectiveId, send, engineHealth
            );

            // Also add to aggregator for backwards compat
            if (aggregator && sessionId && result.results.length > 0) {
                aggregator.addResults(sessionId, result.results);
            }

            if (progress) {
                progress.completed++;
                // In multi-wave scans, completed can exceed initial total — cap at 100%
                const pct = progress.total > 0 ? Math.min(100, Math.round((progress.completed / progress.total) * 100)) : 0;
                send('pipeline_progress', {
                    currentStage: effectiveId,
                    stageName: stage.name,
                    completedEngines: progress.completed,
                    totalEngines: Math.max(progress.total, progress.completed),
                    percent: pct,
                });
            }
        });

        await Promise.all(enginePromises);

        // Incremental dedup after each stage
        const stageResults = ctx.stageResults.get(effectiveId) || [];
        if (stageResults.length > 10) {
            const dedupedAll = deduplicateResults([...ctx.allResults]);
            const removed = ctx.allResults.length - dedupedAll.length;
            if (removed > 0) {
                ctx.allResults = dedupedAll;
                send('log', { level: 'detail', message: `   Dedup: removed ${removed} duplicate(s) after ${stage.name}`, timestamp: ts() });
            }
        }

        ctx.endStage(effectiveId);

        const stageStats = ctx.getStageStats(effectiveId);
        send('stage_complete', {
            stageId: effectiveId,
            name: stage.name,
            order: stage.order,
            discoveries: stageStats.discoveries,
            resultCount: stageStats.resultCount,
            duration: stageStats.duration,
            contextStats: ctx.getContextStats(),
            timestamp: ts(),
        });

        send('context_update', ctx.getContextStats());

        // Log stage discoveries
        const disc = stageStats.discoveries;
        const parts = [];
        if (disc.subdomains) parts.push(`${disc.subdomains} subdomains`);
        if (disc.ips) parts.push(`${disc.ips} IPs`);
        if (disc.emails) parts.push(`${disc.emails} emails`);
        if (disc.liveUrls) parts.push(`${disc.liveUrls} live URLs`);
        if (disc.technologies) parts.push(`${disc.technologies} technologies`);
        if (disc.cves) parts.push(`${disc.cves} CVEs`);
        if (disc.breaches) parts.push(`${disc.breaches} breaches`);
        if (disc.ports) parts.push(`${disc.ports} ports`);
        if (parts.length > 0) {
            send('log', { level: 'success', message: `   ✓ ${stage.name}: ${parts.join(', ')}`, timestamp: ts() });
        }
    }

    return { stageCount: stages.length };
}

//  runCorrelationStage — Stage 7: Correlation & Scoring

/**
 * Run Stage 7: dedup, correlation, threat score, IOCs, MITRE, timeline, graph.
 * @param {ScanContext} ctx
 * @param {Object} session - Session object (from ctx.toSession())
 * @param {Object} options - { send }
 * @returns {Object} session (mutated)
 */
async function runCorrelationStage(ctx, session, options) {
    const { send } = options;

    ctx.startStage('correlate');
    send('stage_start', {
        stageId: 'correlate', name: 'Correlation & Scoring', order: 7,
        description: 'Cross-reference findings and calculate threat score',
        engines: ['Dedup', 'CVEValidator', 'AIVulnValidator', 'Correlator', 'ThreatScore', 'IOCs', 'MITRE', 'Timeline', 'ThreatProfile', 'EntityGraph'],
        engineCount: 10, contextStats: ctx.getContextStats(), timestamp: ts(),
    });
    send('log', { level: 'info', message: '━━━ STAGE 7: CORRELATION & SCORING ━━━', timestamp: ts() });

    // 7a. Final deduplication
    send('engine_start', { name: 'Dedup', stage: 'correlate' });
    const beforeCount = session.results.length;
    session.results = deduplicateResults(session.results);
    ctx.allResults = session.results;
    send('engine_complete', { name: 'Dedup', stage: 'correlate', count: beforeCount - session.results.length, duration: 0 });
    send('log', { level: 'info', message: `   Dedup: ${beforeCount} → ${session.results.length} results (removed ${beforeCount - session.results.length})`, timestamp: ts() });

    // 7a.5. CVE Cross-Correlation Validation
    send('engine_start', { name: 'CVEValidator', stage: 'correlate' });
    try {
        const preValidate = session.results.length;
        session.results = validateCVEs(session.results);
        ctx.allResults = session.results;
        const summary = session.results.find(r => r.type === 'cve_validation_summary');
        const fpCount = summary?.data?.possibleFalsePositives || 0;
        const confirmed = summary?.data?.confirmedCVEs || 0;
        send('log', { level: 'info', message: `   CVE Validation: ${confirmed} confirmed, ${fpCount} possible FPs flagged`, timestamp: ts() });
    } catch (e) {
        send('log', { level: 'warning', message: `   ⚠ CVE validation failed: ${e.message}`, timestamp: ts() });
    }
    send('engine_complete', { name: 'CVEValidator', stage: 'correlate' });

    // 7a.7. AI-Powered Vulnerability Validation (Phase 2)
    send('engine_start', { name: 'AIVulnValidator', stage: 'correlate' });
    try {
        const aiValStart = Date.now();
        session.results = await validateWithAI(session.results, ctx, { send });
        ctx.allResults = session.results;
        const aiValSummary = session.results.find(r => r.type === 'ai_vuln_validation_summary');
        if (aiValSummary) {
            const ad = aiValSummary.data;
            send('log', { level: 'info', message: `   AI Vuln Validation: ${ad.confirmed} confirmed, ${ad.falsePositives} FP, ${ad.uncertain} uncertain (${Date.now() - aiValStart}ms)`, timestamp: ts() });
        }
    } catch (e) {
        send('log', { level: 'warning', message: `   ⚠ AI Vuln Validation failed: ${e.message}`, timestamp: ts() });
    }
    send('engine_complete', { name: 'AIVulnValidator', stage: 'correlate' });

    // 7b. Full Correlation (AI + Rules)
    send('engine_start', { name: 'Correlator', stage: 'correlate' });
    try {
        const corrResult = await runFullCorrelation(session.results, ctx.query, ctx.queryType, send);
        if (corrResult.correlations.length > 0) {
            session.results.push(...corrResult.correlations);
            ctx.allResults.push(...corrResult.correlations);
            send('log', { level: 'warning', message: `   ${corrResult.correlations.length} correlation insight(s) (${corrResult.aiUsed ? 'AI + rules' : 'rules'})`, timestamp: ts() });
        }
        if (corrResult.keyFindings?.length) session.aiKeyFindings = corrResult.keyFindings;
    } catch (e) {
        send('log', { level: 'warning', message: `   ⚠ Correlation failed: ${e.message}`, timestamp: ts() });
    }
    send('engine_complete', { name: 'Correlator', stage: 'correlate' });

    // 7c. Threat Score
    send('engine_start', { name: 'ThreatScore', stage: 'correlate' });
    try {
        session.threatScore = calculateThreatScore(session);
        send('log', { level: 'info', message: `   Threat Score: ${session.threatScore.score}/100 [${session.threatScore.riskLevel}]`, timestamp: ts() });
    } catch (e) {
        session.threatScore = { score: 0, riskLevel: 'LOW', factors: [], recommendations: [] };
    }
    send('engine_complete', { name: 'ThreatScore', stage: 'correlate' });

    // 7d. IOC Extraction
    send('engine_start', { name: 'IOCs', stage: 'correlate' });
    try {
        session.iocs = extractIOCs(session.results);
        send('log', { level: 'info', message: `   IOCs: ${session.iocs.summary.totalIOCs} total (${session.iocs.summary.bySeverity?.CRITICAL || 0} critical)`, timestamp: ts() });
    } catch (e) {
        session.iocs = { summary: { totalIOCs: 0, bySeverity: {} } };
    }
    send('engine_complete', { name: 'IOCs', stage: 'correlate' });

    // 7e. MITRE ATT&CK Mapping
    send('engine_start', { name: 'MITRE', stage: 'correlate' });
    try {
        session.mitre = mapToATTACK(session.results);
        send('log', { level: 'info', message: `   MITRE: ${session.mitre.totalTechniques} techniques across ${session.mitre.coveredTactics} tactics`, timestamp: ts() });
    } catch (e) {
        session.mitre = { totalTechniques: 0, coveredTactics: 0, killChain: [] };
    }
    send('engine_complete', { name: 'MITRE', stage: 'correlate' });

    // 7f. Timeline
    send('engine_start', { name: 'Timeline', stage: 'correlate' });
    try {
        session.timeline = buildTimeline(session.results, ctx.query);
        send('log', { level: 'info', message: `   Timeline: ${session.timeline.totalEvents} events`, timestamp: ts() });
    } catch (e) {
        session.timeline = { totalEvents: 0, events: [] };
    }
    send('engine_complete', { name: 'Timeline', stage: 'correlate' });

    // 7g. Threat Profile
    send('engine_start', { name: 'ThreatProfile', stage: 'correlate' });
    try {
        session.threatProfile = buildThreatProfile(session);
    } catch (e) {
        session.threatProfile = { stats: { criticalFindings: 0, highFindings: 0, enginesCovered: 0 }, correlations: [] };
    }
    send('engine_complete', { name: 'ThreatProfile', stage: 'correlate' });

    // 7h. Entity Graph
    send('engine_start', { name: 'EntityGraph', stage: 'correlate' });
    try {
        const graph = buildEntityGraph(session.results, ctx.query, ctx.queryType);
        session.entityGraph = { nodeCount: graph.nodes?.length || 0, edgeCount: graph.edges?.length || 0 };
    } catch {}
    send('engine_complete', { name: 'EntityGraph', stage: 'correlate' });

    ctx.endStage('correlate');
    send('stage_complete', {
        stageId: 'correlate', name: 'Correlation & Scoring', order: 7,
        discoveries: {}, resultCount: session.results.length,
        duration: ctx.stageTimings.get('correlate')?.duration || 0,
        contextStats: ctx.getContextStats(), timestamp: ts(),
    });

    return session;
}

//  runAIStage — Stage 8: AI Enrichment (optional)

/**
 * Run Stage 8: AI-powered analysis and enrichment.
 * @param {ScanContext} ctx
 * @param {Object} session
 * @param {Object} options - { send }
 * @returns {Object} session (mutated)
 */
async function runAIStage(ctx, session, options) {
    const { send } = options;
    const aiCfg = loadAIConfig();
    const aiEnabled = aiCfg.enabled && (aiCfg.analysisModel || aiCfg.orchestrationModel || aiCfg.model || aiCfg.claudeApiKey);

    if (!aiEnabled) return session;

    ctx.startStage('ai_enrich');
    send('stage_start', {
        stageId: 'ai_enrich', name: 'AI Analysis', order: 8,
        description: 'AI-powered analysis and report generation',
        engines: ['DeepLeakHunt', 'FPFilter', 'VulnAnalysis', 'AttackPath', 'ExecSummary'],
        engineCount: 5, contextStats: ctx.getContextStats(), timestamp: ts(),
    });
    send('log', { level: 'info', message: '━━━ STAGE 8: AI ANALYSIS ━━━', timestamp: ts() });

    // 8a. Claude Deep Leak Hunt
    if ((aiCfg.provider === 'claude' || aiCfg.provider === 'hybrid') && aiCfg.claudeApiKey) {
        send('engine_start', { name: 'DeepLeakHunt', stage: 'ai_enrich' });
        try {
            const deepResults = await claudeDeepLeakHunt(session.results, ctx.query, ctx.queryType, send);
            if (deepResults.length > 0) {
                session.results.push(...deepResults);
                const confirmed = deepResults.filter(r => r.data?.hasConfirmedDownloads).length;
                send('log', { level: 'warning', message: `   Deep Leak Hunt: ${deepResults.length} breach(es), ${confirmed} with downloads`, timestamp: ts() });
            }
        } catch (e) {
            send('log', { level: 'warning', message: `   ⚠ Deep Leak Hunt failed: ${e.message}`, timestamp: ts() });
        }
        send('engine_complete', { name: 'DeepLeakHunt', stage: 'ai_enrich' });
    }

    // 8b. False Positive Filtering
    if (aiCfg.fpFiltering) {
        send('engine_start', { name: 'FPFilter', stage: 'ai_enrich' });
        try {
            const before = session.results.length;
            session.results = await filterFalsePositives(aiCfg, session.results, ctx.query, ctx.queryType);
            const removed = before - session.results.length;
            if (removed > 0) send('log', { level: 'info', message: `   AI removed ${removed} false positive(s)`, timestamp: ts() });
        } catch {}
        send('engine_complete', { name: 'FPFilter', stage: 'ai_enrich' });
    }

    // 8c. Vulnerability Analysis
    const hasVulns = session.results.some(r =>
        ['WebSecurityScanner', 'Nikto', 'SQLMap', 'ZAPScan', 'Nuclei', 'NmapScan'].includes(r.source) ||
        ['cve_findings', 'kev_alert'].includes(r.type)
    );
    if (hasVulns) {
        send('engine_start', { name: 'VulnAnalysis', stage: 'ai_enrich' });
        try {
            const va = await analyzeVulnerabilities(aiCfg, session.results, ctx.query, ctx.queryType);
            if (va) {
                session.results.push({
                    source: 'AI-Correlator', type: 'ai_vuln_assessment', confidence: 0.92,
                    data: { ...va, severity: va.overallRisk, link: '' }
                });
            }
        } catch {}
        send('engine_complete', { name: 'VulnAnalysis', stage: 'ai_enrich' });
    }

    // 8d. Attack Path
    if (aiCfg.attackPath) {
        send('engine_start', { name: 'AttackPath', stage: 'ai_enrich' });
        try {
            const ap = await generateAttackPath(aiCfg, session.results, ctx.query, ctx.queryType);
            if (ap) {
                session.attackPath = ap;
                session.results.push({
                    source: 'AI-Correlator', type: 'ai_attack_path', confidence: 0.9,
                    data: { ...ap, severity: (ap.attackFeasibility === 'TRIVIAL' || ap.attackFeasibility === 'EASY') ? 'CRITICAL' : 'HIGH', link: '' }
                });
            }
        } catch {}
        send('engine_complete', { name: 'AttackPath', stage: 'ai_enrich' });
    }

    // 8e. Executive Summary
    send('engine_start', { name: 'ExecSummary', stage: 'ai_enrich' });
    try {
        const es = await generateExecutiveSummary(aiCfg, session.results, ctx.query, ctx.queryType, session.threatScore);
        if (es) {
            session.results.unshift({
                source: 'AI-Correlation', type: 'ai_executive_summary', confidence: 0.95,
                data: { ...es, severity: es.riskLevel, link: '' }
            });
        }
    } catch {}
    send('engine_complete', { name: 'ExecSummary', stage: 'ai_enrich' });

    ctx.endStage('ai_enrich');
    send('stage_complete', {
        stageId: 'ai_enrich', name: 'AI Analysis', order: 8,
        discoveries: {}, resultCount: session.results.length,
        duration: ctx.stageTimings.get('ai_enrich')?.duration || 0,
        contextStats: ctx.getContextStats(), timestamp: ts(),
    });

    return session;
}

//  finalizePipelineSession — Build final session object

/**
 * Attach pipeline metadata, rebuild summary, run alerts/diff.
 * @param {ScanContext} ctx
 * @param {Object} session
 * @param {Object} options - { send, resultCache }
 * @returns {Object} session
 */
function finalizePipelineSession(ctx, session, options) {
    const { resultCache } = options;

    // Attach pipeline metadata
    session.pipeline = {
        stages: [],
        discoveryLog: ctx.discoveryLog,
        contextStats: ctx.getContextStats(),
        provenanceEnabled: true,
    };
    for (const [stageId, timing] of ctx.stageTimings) {
        session.pipeline.stages.push({
            id: stageId,
            timing,
            resultCount: (ctx.stageResults.get(stageId) || []).length,
            discoveries: ctx.getStageDiscoveries(stageId),
        });
    }

    // Rebuild summary from full results
    const finalCtx = new ScanContext(ctx.query, ctx.queryType);
    finalCtx.ingestResults(session.results, 'final', 'summary');
    session.summary = {
        totalResults: session.results.length,
        emails: [...finalCtx.emails],
        phones: [...finalCtx.phones],
        domains: [...finalCtx.subdomains],
        subdomains: [...finalCtx.subdomains],
        ips: [...finalCtx.ips],
        usernames: [...finalCtx.usernames],
        technologies: [...finalCtx.technologies],
        breaches: session.summary?.breaches || [],
        socialProfiles: session.summary?.socialProfiles || [],
        vulnerabilities: session.summary?.vulnerabilities || [],
        certificates: session.summary?.certificates || 0,
        correlations: session.summary?.correlations || [],
        exposedAssets: session.summary?.exposedAssets || [],
    };

    // Populate breaches from results
    const breachMap = new Map();
    for (const r of session.results) {
        const d = r.data || {};
        if (r.type === 'confirmed_breach' || r.type === 'leak_detail') {
            const key = (d.breachName || d.breachTitle || '').toLowerCase();
            if (key && !breachMap.has(key)) {
                breachMap.set(key, {
                    name: d.breachName || d.breachTitle, title: d.breachTitle || d.breachName,
                    date: d.breachDate || d.date, severity: d.severity, pwnCount: d.pwnCount,
                    dataClasses: d.dataClasses || d.dataTypes || [],
                });
            }
        }
        if (r.type === 'username_match' || r.type === 'social_profile') {
            session.summary.socialProfiles.push({ platform: d.platform, url: d.url, username: d.username, category: d.category });
        }
    }
    session.summary.breaches = [...breachMap.values()];

    // Alerts & diff
    try {
        if (db) {
            const prev = db.getPreviousReport(ctx.query, ctx.queryType);
            if (prev && scanDiff) {
                session._diff = scanDiff.diffSessions(session, prev);
            }
            if (alertManager) {
                const alerts = alertManager.evaluateAlerts(session, prev);
                if (alerts.length > 0) alertManager.executeActions(alerts, session).catch(() => {});
            }
        }
    } catch {}

    // Cache
    if (resultCache) resultCache.set(ctx.query, ctx.queryType, session);

    return session;
}

//  executePipeline — Full convenience wrapper

/**
 * Execute the full pipeline: engine stages → correlation → AI → finalize.
 *
 * @param {string} query - Search target
 * @param {string} queryType - Query type (domain, ip, email, etc.)
 * @param {Object} options
 * @param {string} options.profileId - Scan profile ID
 * @param {Map} options.engineFnMap - Map of engineFnName → actual function
 * @param {Function} options.send - SSE send function: (event, data) => void
 * @param {Object} options.aggregator - Aggregator instance
 * @param {string} options.sessionId - Session ID
 * @param {Object} options.resultCache - Result cache instance
 * @returns {Object} session
 */
async function executePipeline(query, queryType, options) {
    const { profileId, engineFnMap, send, aggregator, sessionId, resultCache } = options;

    const ctx = new ScanContext(query, queryType);
    const stages = getStagesForQuery(queryType, profileId);
    const totalEngines = stages.reduce((sum, s) => sum + s.engines.length, 0);
    const progress = { completed: 0, total: totalEngines };

    // Send pipeline init
    send('pipeline_init', {
        query,
        queryType,
        profileId: profileId || 'full',
        stages: getPipelineSummary(queryType, profileId),
        totalEngines,
        timestamp: ts(),
    });

    // Also send legacy 'init' for backwards compat
    send('init', {
        sessionId,
        query,
        type: queryType,
        engineCount: totalEngines,
        engines: stages.flatMap(s => s.engines.map(e => e.name)),
    });

    await runEngineStages(query, queryType, ctx, {
        profileId,
        engineFnMap,
        send,
        aggregator,
        sessionId,
        progress,
    });

    let session = ctx.toSession();
    session.id = sessionId;
    session = await runCorrelationStage(ctx, session, { send });

    session = await runAIStage(ctx, session, { send });

    session = finalizePipelineSession(ctx, session, { send, resultCache });

    // Completion log
    send('log', { level: 'info', message: '', timestamp: ts() });
    send('log', { level: 'info', message: '📊 PIPELINE COMPLETE — Intelligence Summary', timestamp: ts() });
    send('log', { level: 'info', message: `   Total Results: ${session.results.length}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Subdomains: ${ctx.subdomains.size}  |  IPs: ${ctx.ips.size}  |  Emails: ${ctx.emails.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Live URLs: ${ctx.liveUrls.size}  |  Technologies: ${ctx.technologies.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Breaches: ${session.summary.breaches.length}  |  CVEs: ${ctx.cveIds.size}`, timestamp: ts() });
    send('log', { level: 'info', message: `   Threat Score: ${session.threatScore?.score || 0}/100 [${session.threatScore?.riskLevel || 'N/A'}]`, timestamp: ts() });
    send('log', { level: 'info', message: `   Pipeline Stages: ${ctx.stageTimings.size}  |  Duration: ${((Date.now() - ctx.startTime) / 1000).toFixed(1)}s`, timestamp: ts() });

    return session;
}

module.exports = {
    executePipeline,
    runEngineStages,
    runCorrelationStage,
    runAIStage,
    finalizePipelineSession,
    initDependencies,
    engineHealth,
};
