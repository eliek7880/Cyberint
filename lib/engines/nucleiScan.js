const { spawn, execSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

function binaryExists(name) {
    try { execSync(`which ${name}`, { stdio: 'pipe' }); return true; } catch { return false; }
}

async function scanWithNuclei(targets, options = {}) {
    if (!binaryExists('nuclei')) return [];
    if (!targets || targets.length === 0) return [];

    const tmpFile = path.join(os.tmpdir(), `nuclei_${Date.now()}.txt`);
    const targetList = Array.isArray(targets) ? targets : [targets];
    fs.writeFileSync(tmpFile, targetList.join('\n'));

    const severity  = options.severity || 'low,medium,high,critical';
    const timeoutMs = options.timeout  || 120000;

    return new Promise((resolve) => {
        const results = [];
        const seen    = new Set();
        let stdout    = '';
        let stderr    = '';

        const args = [
            '-l', tmpFile,
            '-severity', severity,
            '-jsonl', '-silent',
            '-timeout', '5', '-retries', '1',
            '-bulk-size', '25', '-c', '15', '-rl', '100',
            '-ni',   // -no-interactsh
            '-duc',  // -disable-update-check
        ];
        if (options.tags && options.tags.length)  args.push('-tags',      options.tags.join(','));
        if (options.templates && options.templates.length) args.push('-t', options.templates.join(','));

        const proc = spawn('nuclei', args, {
            env: { ...process.env, HOME: process.env.HOME || '/root' }
        });
        proc.stdout.on('data', d => { stdout += d.toString(); });
        proc.stderr.on('data', d => { stderr += d.toString(); });

        const kill = setTimeout(() => proc.kill('SIGKILL'), timeoutMs);

        proc.on('close', () => {
            clearTimeout(kill);
            try { fs.unlinkSync(tmpFile); } catch {}
            if (stderr && !results.length) {
                console.error('[Nuclei] stderr:', stderr.substring(0, 500));
            }

            stdout.split('\n').filter(l => l.trim()).forEach(line => {
                try {
                    const d = JSON.parse(line);
                    const key = `${d['template-id'] || d.template_id}:${d.host}`;
                    if (seen.has(key)) return;
                    seen.add(key);
                    const sev = ((d.info || d['template-info'])?.severity || 'info').toUpperCase();
                    const info = d.info || d['template-info'] || {};
                    results.push({
                        source: 'Nuclei', type: 'nuclei_finding', confidence: 0.9,
                        data: {
                            templateId:      d['template-id'] || d.template_id || '',
                            name:            info.name || d['template-id'] || '',
                            severity:        sev,
                            host:            d.host,
                            url:             d['matched-at'] || d.matched_at || d.host,
                            link:            d['matched-at'] || d.matched_at || d.host,
                            description:     (info.description || '').substring(0, 400),
                            tags:            info.tags || [],
                            reference:       (info.reference || []).slice(0, 3),
                            matched:         d['matched-at'] || d.matched_at,
                            extractedResults: d['extracted-results'] || d.extracted_results || [],
                            cvss:            info.classification?.['cvss-score'] || null,
                            cve:             (info.classification?.['cve-id'] || []).join(', '),
                        }
                    });
                } catch {}
            });

            if (results.length > 0) {
                const bySev = {};
                results.forEach(r => { const s = r.data.severity; bySev[s] = (bySev[s] || 0) + 1; });
                results.push({
                    source: 'Nuclei', type: 'nuclei_summary', confidence: 0.95,
                    data: {
                        totalFindings: results.length,
                        bySeverity:    bySev,
                        targetsScanned: targetList.length,
                        severity: bySev.CRITICAL > 0 ? 'CRITICAL' : bySev.HIGH > 0 ? 'HIGH' : bySev.MEDIUM > 0 ? 'MEDIUM' : 'LOW',
                    }
                });
            }
            resolve(results);
        });
        proc.on('error', () => { clearTimeout(kill); try { fs.unlinkSync(tmpFile); } catch {} resolve(results); });
    });
}

async function nucleiScanSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'ip') return [];
    if (!binaryExists('nuclei')) {
        return [{ source: 'Nuclei', type: 'tool_unavailable', confidence: 0,
            data: { tool: 'nuclei', severity: 'INFO',
                message: 'nuclei not installed — run: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest' } }];
    }
    const target = queryType === 'domain' ? [`https://${query}`, `http://${query}`] : [query];
    return scanWithNuclei(target, { severity: 'medium,high,critical', timeout: 90000 });
}

module.exports = { nucleiScanSearch, scanWithNuclei };
