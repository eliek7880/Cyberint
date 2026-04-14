const { spawn, execSync } = require('child_process');

function binaryExists(name) {
    try { execSync(`which ${name}`, { stdio: 'pipe' }); return true; } catch { return false; }
}

async function runSubfinder(query, queryType) {
    if (queryType !== 'domain') return [];

    if (!binaryExists('subfinder')) {
        return [{ source: 'Subfinder', type: 'tool_unavailable', confidence: 0,
            data: { tool: 'subfinder', severity: 'INFO',
                message: 'subfinder not installed — run: go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest' } }];
    }

    return new Promise((resolve) => {
        const results = [];
        const subdomains = new Set();
        let stdout = '';

        const proc = spawn('subfinder', ['-d', query, '-silent', '-all', '-recursive', '-timeout', '30'], {
            env: { ...process.env, HOME: process.env.HOME || '/root' }
        });

        proc.stdout.on('data', d => { stdout += d.toString(); });

        const kill = setTimeout(() => proc.kill('SIGKILL'), 55000);

        proc.on('close', () => {
            clearTimeout(kill);
            const lines = stdout.split('\n').map(l => l.trim()).filter(l => l && l.includes('.'));
            lines.forEach(sub => {
                if (!subdomains.has(sub) && (sub.endsWith('.' + query) || sub === query)) {
                    subdomains.add(sub);
                    results.push({
                        source: 'Subfinder', type: 'subdomain_found', confidence: 0.92,
                        data: { subdomain: sub, domain: query, link: `https://${sub}`, severity: 'INFO' }
                    });
                }
            });

            if (results.length > 0) {
                results.unshift({
                    source: 'Subfinder', type: 'subfinder_summary', confidence: 0.95,
                    data: {
                        domain: query,
                        totalSubdomains: subdomains.size,
                        subdomains: [...subdomains],
                        severity: subdomains.size > 20 ? 'MEDIUM' : 'INFO',
                        link: `https://github.com/projectdiscovery/subfinder`,
                    }
                });
            }
            resolve(results);
        });
        proc.on('error', () => { clearTimeout(kill); resolve(results); });
    });
}

module.exports = { runSubfinder };
