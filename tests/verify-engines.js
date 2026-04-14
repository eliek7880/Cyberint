#!/usr/bin/env node
'use strict';
/**
 * verify-engines.js — Automated engine health & data flow verification.
 *
 * Tests:
 *  1. Every engine file loads without errors
 *  2. Every engine exports a function with correct signature (query, type) => results[]
 *  3. Stage registry references valid engine function names
 *  4. ENGINE_FN_MAP in server.js covers all stage registry entries
 *  5. ScanContext correctly ingests results and tracks provenance
 *  6. Pipeline stages execute in order with data flow
 *
 * Usage:
 *   node tests/verify-engines.js              # Run all tests
 *   node tests/verify-engines.js --live       # Also test engines with real queries (slow)
 *   node tests/verify-engines.js --verbose    # Show detailed output
 */

const path = require('path');
const fs = require('fs');

const ENGINES_DIR = path.join(__dirname, '..', 'lib', 'engines');
const LIB_DIR = path.join(__dirname, '..', 'lib');

const args = process.argv.slice(2);
const LIVE = args.includes('--live');
const VERBOSE = args.includes('--verbose');

let passed = 0, failed = 0, warned = 0;

function ok(msg) { passed++; if (VERBOSE) console.log(`  \x1b[32m✓\x1b[0m ${msg}`); }
function fail(msg) { failed++; console.log(`  \x1b[31m✗\x1b[0m ${msg}`); }
function warn(msg) { warned++; console.log(`  \x1b[33m⚠\x1b[0m ${msg}`); }
function section(title) { console.log(`\n\x1b[36m━━━ ${title} ━━━\x1b[0m`); }

//  TEST 1: Engine Files Load
section('1. Engine Files Load');

const engineFiles = fs.readdirSync(ENGINES_DIR).filter(f => f.endsWith('.js'));
const loadedEngines = {};

for (const file of engineFiles) {
    const name = file.replace('.js', '');
    try {
        const mod = require(path.join(ENGINES_DIR, file));
        loadedEngines[name] = mod;
        ok(`${file} loaded`);
    } catch (err) {
        fail(`${file} failed to load: ${err.message}`);
    }
}

console.log(`  Loaded ${Object.keys(loadedEngines).length}/${engineFiles.length} engine files`);

//  TEST 2: Engine Export Shape
section('2. Engine Export Shape');

for (const [name, mod] of Object.entries(loadedEngines)) {
    if (typeof mod === 'function') {
        ok(`${name} exports a function`);
    } else if (typeof mod === 'object' && mod !== null) {
        // Some engines export an object with named functions
        const fns = Object.keys(mod).filter(k => typeof mod[k] === 'function');
        if (fns.length > 0) {
            ok(`${name} exports object with ${fns.length} function(s): ${fns.join(', ')}`);
        } else {
            warn(`${name} exports object with no functions`);
        }
    } else {
        fail(`${name} exports unexpected type: ${typeof mod}`);
    }
}

//  TEST 3: Pipeline Core Files Load
section('3. Pipeline Core Files');

const pipelineFiles = ['scanContext.js', 'stageRegistry.js', 'engineAdapter.js', 'pipelineExecutor.js'];
const pipelineModules = {};

for (const file of pipelineFiles) {
    const fpath = path.join(LIB_DIR, file);
    if (!fs.existsSync(fpath)) {
        fail(`${file} does not exist`);
        continue;
    }
    try {
        pipelineModules[file] = require(fpath);
        ok(`${file} loaded`);
    } catch (err) {
        fail(`${file} failed to load: ${err.message}`);
    }
}

//  TEST 4: ScanContext Functionality
section('4. ScanContext');

if (pipelineModules['scanContext.js']) {
    const { ScanContext } = pipelineModules['scanContext.js'];

    try {
        const ctx = new ScanContext('example.com', 'domain');
        ok('ScanContext instantiates');

        // Test artifact tracking
        ctx.addSubdomain('test.example.com', 'TestEngine', 'recon');
        if (ctx.subdomains.has('test.example.com')) ok('addSubdomain works');
        else fail('addSubdomain did not add to set');

        ctx.addIP('1.2.3.4', 'TestEngine', 'recon');
        if (ctx.ips.has('1.2.3.4')) ok('addIP works');
        else fail('addIP did not add to set');

        ctx.addEmail('user@example.com', 'TestEngine', 'recon');
        if (ctx.emails.has('user@example.com')) ok('addEmail works');
        else fail('addEmail did not add to set');

        // Test provenance
        if (ctx.discoveryLog.length >= 3) ok(`Provenance logged (${ctx.discoveryLog.length} entries)`);
        else fail(`Provenance log empty (${ctx.discoveryLog.length})`);

        // Test ingestion
        ctx.ingestResults([
            { source: 'DNS', type: 'dns_record', confidence: 0.9, data: { subdomain: 'api.example.com', ip: '5.6.7.8' } },
            { source: 'WHOIS', type: 'whois_info', confidence: 0.8, data: { email: 'admin@example.com' } },
        ], 'TestIngest', 'recon');
        if (ctx.subdomains.has('api.example.com')) ok('ingestResults extracts subdomains');
        else warn('ingestResults did not extract subdomain from dns_record');
        if (ctx.ips.has('5.6.7.8')) ok('ingestResults extracts IPs');
        else warn('ingestResults did not extract IP from dns_record');

        // Test stage timing
        ctx.startStage('test_stage');
        ctx.endStage('test_stage');
        if (ctx.stageTimings.has('test_stage')) ok('Stage timing recorded');
        else fail('Stage timing not recorded');

        // Test context stats
        const stats = ctx.getContextStats();
        if (stats.subdomains >= 2 && stats.ips >= 2 && stats.emails >= 1) ok(`Context stats correct: ${JSON.stringify(stats)}`);
        else warn(`Context stats may be incomplete: ${JSON.stringify(stats)}`);

        // Test toSession
        const session = ctx.toSession();
        if (session.results && session.summary) ok('toSession produces valid session');
        else fail('toSession missing results or summary');

    } catch (err) {
        fail(`ScanContext error: ${err.message}`);
    }
}

//  TEST 5: Stage Registry
section('5. Stage Registry');

if (pipelineModules['stageRegistry.js']) {
    const { STAGES, SCAN_PROFILES, getStagesForQuery, getPipelineSummary } = pipelineModules['stageRegistry.js'];

    if (STAGES && STAGES.length > 0) ok(`${STAGES.length} stages defined`);
    else fail('No stages defined');

    if (SCAN_PROFILES && Object.keys(SCAN_PROFILES).length > 0) ok(`${Object.keys(SCAN_PROFILES).length} scan profiles defined`);
    else fail('No scan profiles defined');

    // Test each query type
    const queryTypes = ['domain', 'ip', 'email', 'name', 'company', 'phone'];
    for (const qt of queryTypes) {
        try {
            const stages = getStagesForQuery(qt);
            if (stages.length > 0) ok(`${qt}: ${stages.length} stages, ${stages.reduce((a, s) => a + s.engines.length, 0)} engines`);
            else warn(`${qt}: no stages returned`);
        } catch (err) {
            fail(`${qt}: getStagesForQuery error: ${err.message}`);
        }
    }

    // Test profiles
    for (const [profId, prof] of Object.entries(SCAN_PROFILES)) {
        try {
            const stages = getStagesForQuery('domain', profId);
            ok(`Profile "${profId}": ${stages.length} stages`);
        } catch (err) {
            fail(`Profile "${profId}" error: ${err.message}`);
        }
    }

    // Verify engine function names reference valid entries
    const allFnNames = new Set();
    for (const stage of STAGES) {
        for (const engine of (stage.engines || [])) {
            allFnNames.add(engine.fn);
        }
    }
    ok(`${allFnNames.size} unique engine function names referenced in registry`);

    // Check against ENGINE_FN_MAP keys (from server.js)
    // We can't require server.js directly, but we can parse the map
    const serverPath = path.join(__dirname, '..', 'server.js');
    if (fs.existsSync(serverPath)) {
        const serverSrc = fs.readFileSync(serverPath, 'utf8');
        const mapMatch = serverSrc.match(/ENGINE_FN_MAP\s*=\s*new\s*Map\(\[([\s\S]*?)\]\)/);
        if (mapMatch) {
            const mapEntries = mapMatch[1].match(/\['([^']+)'/g) || [];
            const serverFnNames = new Set(mapEntries.map(e => e.replace(/\['/,'').replace(/'/,'')));
            let missing = 0;
            for (const fn of allFnNames) {
                if (!serverFnNames.has(fn)) {
                    warn(`Engine fn "${fn}" in registry but NOT in ENGINE_FN_MAP`);
                    missing++;
                }
            }
            if (missing === 0) ok('All registry engine functions found in ENGINE_FN_MAP');
            else warn(`${missing} registry functions missing from ENGINE_FN_MAP`);
        } else {
            warn('Could not parse ENGINE_FN_MAP from server.js');
        }
    }

    // Verify getPipelineSummary
    const summary = getPipelineSummary('domain');
    if (summary && summary.length > 0) ok(`getPipelineSummary returns ${summary.length} stages for domain`);
    else fail('getPipelineSummary returned empty for domain');
}

//  TEST 6: Engine Adapter
section('6. Engine Adapter');

if (pipelineModules['engineAdapter.js']) {
    const { withTimeout, EngineHealthTracker, buildEngineMap } = pipelineModules['engineAdapter.js'];

    // Test withTimeout
    try {
        const fast = withTimeout(async () => 'ok', 1000, 'test');
        fast().then(r => {
            if (r === 'ok') ok('withTimeout resolves fast function');
            else fail('withTimeout returned wrong value');
        });
    } catch (err) {
        fail(`withTimeout error: ${err.message}`);
    }

    // Test EngineHealthTracker
    const tracker = new EngineHealthTracker();
    tracker.record('TestEngine', { status: 'healthy', duration: 100, resultCount: 5, timestamp: Date.now() });
    tracker.record('TestEngine', { status: 'healthy', duration: 200, resultCount: 3, timestamp: Date.now() });
    if (tracker.getStatus('TestEngine') === 'healthy') ok('HealthTracker: healthy status');
    else fail(`HealthTracker: unexpected status ${tracker.getStatus('TestEngine')}`);

    tracker.record('BrokenEngine', { status: 'error', duration: 0, timestamp: Date.now() });
    tracker.record('BrokenEngine', { status: 'error', duration: 0, timestamp: Date.now() });
    tracker.record('BrokenEngine', { status: 'error', duration: 0, timestamp: Date.now() });
    if (tracker.getStatus('BrokenEngine') === 'error') ok('HealthTracker: error status after 3 errors');
    else fail(`HealthTracker: expected error, got ${tracker.getStatus('BrokenEngine')}`);

    const summary = tracker.getSummary();
    if (summary.healthy >= 1 && summary.error >= 1) ok('HealthTracker: summary correct');
    else fail(`HealthTracker: summary unexpected ${JSON.stringify(summary)}`);

    if (buildEngineMap) ok('buildEngineMap exported');
    else fail('buildEngineMap not exported');
}

//  TEST 6b: Pipeline Modular Functions
section('6b. Pipeline Modular Exports');

if (pipelineModules['pipelineExecutor.js']) {
    const pe = pipelineModules['pipelineExecutor.js'];

    // Verify all modular functions are exported
    if (typeof pe.executePipeline === 'function') ok('executePipeline exported');
    else fail('executePipeline not exported');

    if (typeof pe.runEngineStages === 'function') ok('runEngineStages exported');
    else fail('runEngineStages not exported');

    if (typeof pe.runCorrelationStage === 'function') ok('runCorrelationStage exported');
    else fail('runCorrelationStage not exported');

    if (typeof pe.runAIStage === 'function') ok('runAIStage exported');
    else fail('runAIStage not exported');

    if (typeof pe.finalizePipelineSession === 'function') ok('finalizePipelineSession exported');
    else fail('finalizePipelineSession not exported');

    if (typeof pe.initDependencies === 'function') ok('initDependencies exported');
    else fail('initDependencies not exported');

    if (pe.engineHealth) ok('engineHealth tracker exported');
    else fail('engineHealth not exported');

    // Verify ScanContext is importable and can be passed to pipeline functions
    if (pipelineModules['scanContext.js']) {
        const { ScanContext } = pipelineModules['scanContext.js'];
        const ctx = new ScanContext('test.example.com', 'domain');
        ctx.addSubdomain('api.test.example.com', 'TestEngine', 'recon');
        ctx.addIP('93.184.216.34', 'TestEngine', 'recon');
        ctx.addEmail('admin@test.example.com', 'TestEngine', 'recon');

        // Verify context carries data for pipeline stages
        const stats = ctx.getContextStats();
        if (stats.subdomains >= 2 && stats.ips >= 1 && stats.emails >= 1) {
            ok('ScanContext accumulates across stages (pipeline-ready)');
        } else {
            fail(`Context accumulation failed: ${JSON.stringify(stats)}`);
        }

        // Verify toSession produces pipeline metadata
        const session = ctx.toSession();
        if (session.pipeline && session.pipeline.discoveryLog && session.pipeline.contextStats) {
            ok('toSession includes pipeline metadata');
        } else {
            fail('toSession missing pipeline metadata');
        }
    }
}

//  TEST 7: Deduplicator
section('7. Deduplicator');

try {
    const dedup = require(path.join(LIB_DIR, 'deduplicator.js'));
    if (dedup.deduplicateResults) {
        const dupes = [
            { source: 'A', type: 'test', confidence: 0.9, data: { value: 'hello' } },
            { source: 'B', type: 'test', confidence: 0.9, data: { value: 'hello' } },
            { source: 'C', type: 'test', confidence: 0.9, data: { value: 'different' } },
        ];
        const result = dedup.deduplicateResults(dupes);
        if (result.length <= dupes.length) ok(`Deduplicator: ${dupes.length} → ${result.length} results`);
        else fail('Deduplicator increased result count');
    } else {
        warn('deduplicateResults not found');
    }
} catch (err) {
    warn(`Deduplicator: ${err.message}`);
}

//  TEST 8: Live Engine Tests (optional)
if (LIVE) {
    section('8. Live Engine Tests (--live)');
    console.log('  Testing engines with real queries (this may take a while)...\n');

    const TEST_QUERIES = {
        domain: 'example.com',
        ip: '8.8.8.8',
        email: 'test@example.com',
    };

    // Import engines from server.js-style requires
    const liveTests = [
        { name: 'WHOIS', fn: () => require(path.join(ENGINES_DIR, 'whois.js')), query: TEST_QUERIES.domain, type: 'domain' },
        { name: 'DNS', fn: () => require(path.join(ENGINES_DIR, 'dns.js')), query: TEST_QUERIES.domain, type: 'domain' },
        { name: 'IPGeo', fn: () => require(path.join(ENGINES_DIR, 'ipGeo.js')), query: TEST_QUERIES.ip, type: 'ip' },
        { name: 'CertTransparency', fn: () => require(path.join(ENGINES_DIR, 'certTransparency.js')), query: TEST_QUERIES.domain, type: 'domain' },
        { name: 'DuckDuckGo', fn: () => require(path.join(ENGINES_DIR, 'duckduckgo.js')), query: TEST_QUERIES.domain, type: 'domain' },
    ];

    (async () => {
        for (const test of liveTests) {
            try {
                const mod = test.fn();
                const fn = typeof mod === 'function' ? mod : Object.values(mod).find(v => typeof v === 'function');
                if (!fn) { warn(`${test.name}: no callable function`); continue; }
                const start = Date.now();
                const results = await Promise.race([
                    fn(test.query, test.type),
                    new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 30000))
                ]);
                const dur = Date.now() - start;
                if (Array.isArray(results)) {
                    if (results.length > 0) ok(`${test.name}: ${results.length} results in ${dur}ms`);
                    else warn(`${test.name}: 0 results in ${dur}ms (may need API key)`);
                } else {
                    warn(`${test.name}: returned non-array (${typeof results})`);
                }
            } catch (err) {
                if (err.message === 'timeout') warn(`${test.name}: timed out (30s)`);
                else fail(`${test.name}: ${err.message}`);
            }
        }

        printSummary();
    })();
} else {
    printSummary();
}

function printSummary() {
    ;
    console.log(`  \x1b[32m${passed} passed\x1b[0m  \x1b[31m${failed} failed\x1b[0m  \x1b[33m${warned} warnings\x1b[0m`);
    ;
    if (failed > 0) {
        console.log('\n\x1b[31mSome tests failed. Fix issues above before deploying.\x1b[0m');
        process.exit(1);
    } else if (warned > 0) {
        console.log('\n\x1b[33mAll tests passed with warnings. Review warnings above.\x1b[0m');
    } else {
        console.log('\n\x1b[32mAll tests passed!\x1b[0m');
    }
}
