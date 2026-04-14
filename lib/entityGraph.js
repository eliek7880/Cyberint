const ENTITY_TYPES = {
    PERSON: 'PERSON', DOMAIN: 'DOMAIN', IP: 'IP', EMAIL: 'EMAIL', PHONE: 'PHONE',
    ORGANIZATION: 'ORGANIZATION', SUBDOMAIN: 'SUBDOMAIN', SOCIAL_PROFILE: 'SOCIAL_PROFILE',
    BREACH: 'BREACH', CREDENTIAL: 'CREDENTIAL', CVE: 'CVE', CERTIFICATE: 'CERTIFICATE',
    CRYPTO_WALLET: 'CRYPTO_WALLET', URL: 'URL', SERVICE: 'SERVICE', TECHNOLOGY: 'TECHNOLOGY',
};

const EDGE_TYPES = {
    RESOLVES_TO: 'RESOLVES_TO', HAS_SUBDOMAIN: 'HAS_SUBDOMAIN', REGISTERED_BY: 'REGISTERED_BY',
    BREACHED_IN: 'BREACHED_IN', HAS_EMAIL: 'HAS_EMAIL', HAS_PHONE: 'HAS_PHONE',
    USES_TECHNOLOGY: 'USES_TECHNOLOGY', VULNERABLE_TO: 'VULNERABLE_TO', ASSOCIATED_WITH: 'ASSOCIATED_WITH',
    OWNS: 'OWNS', HOSTED_ON: 'HOSTED_ON', LINKED_ACCOUNT: 'LINKED_ACCOUNT',
    EXPOSED_IN: 'EXPOSED_IN', COMMUNICATES_WITH: 'COMMUNICATES_WITH',
};

const TYPE_COLORS = {
    PERSON: '#a78bfa', DOMAIN: '#00b4d8', IP: '#06b6d4', EMAIL: '#f59e0b',
    PHONE: '#10b981', ORGANIZATION: '#3b82f6', SUBDOMAIN: '#22d3ee', SOCIAL_PROFILE: '#8b5cf6',
    BREACH: '#ef4444', CREDENTIAL: '#dc2626', CVE: '#f97316', CERTIFICATE: '#64748b',
    CRYPTO_WALLET: '#f7931a', URL: '#60a5fa', SERVICE: '#94a3b8', TECHNOLOGY: '#6366f1',
};

function buildEntityGraph(results, query, queryType) {
    const nodes = new Map();
    const edges = [];

    function addNode(id, type, label, properties = {}) {
        const key = `${type}::${id}`;
        if (nodes.has(key)) {
            const existing = nodes.get(key);
            existing.sources = [...new Set([...existing.sources, ...(properties.sources || [])])];
            existing.confidence = Math.min(1, existing.confidence + 0.1);
            return key;
        }
        nodes.set(key, {
            id: key, type, label: label || id,
            properties, confidence: properties.confidence || 0.5,
            sources: properties.sources || [], firstSeen: properties.firstSeen || null, lastSeen: properties.lastSeen || null,
        });
        return key;
    }

    function addEdge(sourceKey, targetKey, type, weight = 1, evidence = '') {
        if (!sourceKey || !targetKey || sourceKey === targetKey) return;
        const exists = edges.find(e => e.source === sourceKey && e.target === targetKey && e.type === type);
        if (exists) { exists.weight += 0.5; return; }
        edges.push({ source: sourceKey, target: targetKey, type, weight, evidence, timestamp: new Date().toISOString() });
    }

    // Add root target
    const rootType = { domain: 'DOMAIN', ip: 'IP', email: 'EMAIL', name: 'PERSON', company: 'ORGANIZATION', phone: 'PHONE', crypto: 'CRYPTO_WALLET', url: 'URL', hash: 'URL', mac: 'SERVICE' }[queryType] || 'DOMAIN';
    const rootKey = addNode(query, rootType, query, { confidence: 1.0, sources: ['target'] });

    if (!results || !results.length) return { nodes: [...nodes.values()], edges };

    for (const r of results) {
        if (!r || !r.data) continue;
        const d = r.data;
        const src = r.source;

        // Emails
        if (d.email && d.email.includes('@')) {
            const ek = addNode(d.email, 'EMAIL', d.email, { confidence: r.confidence, sources: [src] });
            addEdge(rootKey, ek, 'HAS_EMAIL', 1, src);
        }

        // Subdomains
        if (d.subdomain) {
            const sk = addNode(d.subdomain, 'SUBDOMAIN', d.subdomain, { confidence: r.confidence, sources: [src] });
            addEdge(rootKey, sk, 'HAS_SUBDOMAIN', 1, src);
            if (d.ip) {
                const ik = addNode(d.ip, 'IP', d.ip, { confidence: r.confidence, sources: [src] });
                addEdge(sk, ik, 'RESOLVES_TO', 1, 'DNS resolution');
            }
        }

        // IPs
        if (d.ip && !d.subdomain) {
            const ik = addNode(d.ip, 'IP', d.ip, { confidence: r.confidence, sources: [src] });
            addEdge(rootKey, ik, 'RESOLVES_TO', 1, src);
        }

        // Breaches
        if (r.type === 'confirmed_breach' || r.type === 'hibp_breaches' || r.type === 'credential_leak') {
            const name = d.breachName || d.name || d.source || 'Unknown Breach';
            const bk = addNode(name, 'BREACH', name, { confidence: r.confidence, sources: [src], severity: d.severity, pwnCount: d.pwnCount });
            addEdge(rootKey, bk, 'BREACHED_IN', d.severity === 'CRITICAL' ? 3 : 2, src);
        }

        // Social profiles
        if (r.type === 'username_match' || r.type === 'social_profile' || r.type === 'linked_account') {
            const platform = d.platform || d.site || 'unknown';
            const username = d.username || d.displayName || d.name || '';
            const spk = addNode(`${platform}:${username}`, 'SOCIAL_PROFILE', `${platform}/@${username}`, { confidence: r.confidence, sources: [src], url: d.url || d.link });
            addEdge(rootKey, spk, 'LINKED_ACCOUNT', 1, src);
        }

        // Technologies
        if (d.technologies && Array.isArray(d.technologies)) {
            for (const tech of d.technologies.slice(0, 20)) {
                const name = typeof tech === 'string' ? tech : tech.name;
                if (!name) continue;
                const tk = addNode(name, 'TECHNOLOGY', name, { confidence: 0.8, sources: [src] });
                addEdge(rootKey, tk, 'USES_TECHNOLOGY', 1, src);
            }
        }
        if (d.technology) {
            const tk = addNode(d.technology, 'TECHNOLOGY', d.technology, { confidence: 0.8, sources: [src] });
            addEdge(rootKey, tk, 'USES_TECHNOLOGY', 1, src);
        }

        // CVEs
        if (r.type === 'cve_findings' && d.cves) {
            for (const cve of d.cves.slice(0, 30)) {
                const ck = addNode(cve.id, 'CVE', cve.id, { confidence: 0.9, sources: [src], severity: cve.severity, cvss: cve.cvss });
                addEdge(rootKey, ck, 'VULNERABLE_TO', cve.severity === 'CRITICAL' ? 3 : 2, src);
            }
        }

        // Ports/Services
        if (d.openPorts && Array.isArray(d.openPorts)) {
            for (const port of d.openPorts.slice(0, 30)) {
                const label = `${port.port}/${port.service || 'unknown'}`;
                const pk = addNode(label, 'SERVICE', label, { confidence: 0.9, sources: [src], port: port.port, version: port.version });
                const hostKey = d.ip ? `IP::${d.ip}` : rootKey;
                addEdge(hostKey, pk, 'HOSTED_ON', 1, src);
            }
        }

        // Phone
        if (d.phone) {
            const pk = addNode(d.phone, 'PHONE', d.phone, { confidence: r.confidence, sources: [src] });
            addEdge(rootKey, pk, 'HAS_PHONE', 1, src);
        }

        // Organization
        if (d.organization || d.org) {
            const ok = addNode(d.organization || d.org, 'ORGANIZATION', d.organization || d.org, { confidence: 0.7, sources: [src] });
            addEdge(rootKey, ok, 'ASSOCIATED_WITH', 1, src);
        }

        // Crypto wallets
        if (r.type === 'crypto_wallet') {
            const ck = addNode(d.address || query, 'CRYPTO_WALLET', d.address || query, { confidence: r.confidence, sources: [src], balance: d.balance });
            addEdge(rootKey, ck, 'ASSOCIATED_WITH', 1, src);
        }
    }

    return { nodes: [...nodes.values()], edges };
}

function propagateConfidence(graph) {
    const nodeMap = new Map();
    graph.nodes.forEach(n => nodeMap.set(n.id, n));

    // Count sources per node
    graph.nodes.forEach(n => {
        if (n.sources.length >= 3) {
            // Boost connected nodes
            graph.edges.filter(e => e.source === n.id || e.target === n.id).forEach(e => {
                const otherId = e.source === n.id ? e.target : e.source;
                const other = nodeMap.get(otherId);
                if (other && other.confidence < n.confidence) {
                    other.confidence = Math.min(1, other.confidence + 0.15);
                }
            });
        }
    });

    return graph;
}

function findAttackPaths(graph) {
    const paths = [];
    const entryPoints = graph.nodes.filter(n =>
        n.type === 'SERVICE' || n.type === 'CREDENTIAL' ||
        (n.type === 'BREACH' && n.properties?.severity === 'CRITICAL') ||
        (n.type === 'CVE' && n.properties?.severity === 'CRITICAL')
    );

    const highValueTargets = graph.nodes.filter(n =>
        n.type === 'EMAIL' || n.type === 'ORGANIZATION' || n.type === 'CREDENTIAL'
    );

    // Build adjacency
    const adj = new Map();
    graph.edges.forEach(e => {
        if (!adj.has(e.source)) adj.set(e.source, []);
        if (!adj.has(e.target)) adj.set(e.target, []);
        adj.get(e.source).push({ node: e.target, edge: e });
        adj.get(e.target).push({ node: e.source, edge: e });
    });

    // BFS from each entry point
    for (const entry of entryPoints.slice(0, 10)) {
        const visited = new Set();
        const queue = [{ node: entry.id, path: [entry], score: entry.confidence }];
        visited.add(entry.id);

        while (queue.length > 0) {
            const { node, path: currentPath, score } = queue.shift();
            if (currentPath.length > 5) continue;

            const neighbors = adj.get(node) || [];
            for (const { node: neighbor } of neighbors) {
                if (visited.has(neighbor)) continue;
                visited.add(neighbor);

                const neighborNode = graph.nodes.find(n => n.id === neighbor);
                if (!neighborNode) continue;

                const newPath = [...currentPath, neighborNode];
                const isTarget = highValueTargets.some(t => t.id === neighbor);

                if (isTarget) {
                    paths.push({
                        steps: newPath.map(n => ({ entity: n.label, type: n.type })),
                        score: score * 0.7,
                        length: newPath.length,
                    });
                } else {
                    queue.push({ node: neighbor, path: newPath, score: score * 0.7 });
                }
            }
        }
    }

    return paths.sort((a, b) => b.score - a.score).slice(0, 5);
}

function getEntityNeighbors(graph, entityId, depth = 2) {
    const nodeIds = new Set([entityId]);
    let frontier = [entityId];

    for (let d = 0; d < depth; d++) {
        const next = [];
        for (const nid of frontier) {
            graph.edges.forEach(e => {
                if (e.source === nid && !nodeIds.has(e.target)) { nodeIds.add(e.target); next.push(e.target); }
                if (e.target === nid && !nodeIds.has(e.source)) { nodeIds.add(e.source); next.push(e.source); }
            });
        }
        frontier = next;
    }

    return {
        nodes: graph.nodes.filter(n => nodeIds.has(n.id)),
        edges: graph.edges.filter(e => nodeIds.has(e.source) && nodeIds.has(e.target)),
    };
}

function diffGraphs(graph1, graph2) {
    const ids1 = new Set(graph1.nodes.map(n => n.id));
    const ids2 = new Set(graph2.nodes.map(n => n.id));

    return {
        added: graph2.nodes.filter(n => !ids1.has(n.id)),
        removed: graph1.nodes.filter(n => !ids2.has(n.id)),
        newEdges: graph2.edges.filter(e => !graph1.edges.some(e1 => e1.source === e.source && e1.target === e.target && e1.type === e.type)),
        removedEdges: graph1.edges.filter(e => !graph2.edges.some(e2 => e2.source === e.source && e2.target === e.target && e2.type === e.type)),
    };
}

function getTemporalAnalysis(graph) {
    const withDates = graph.nodes.filter(n => n.firstSeen || n.lastSeen || n.properties?.creationDate);
    const clusters = [];

    // Group by date proximity
    const sorted = withDates.sort((a, b) => {
        const da = new Date(a.firstSeen || a.properties?.creationDate || 0);
        const db = new Date(b.firstSeen || b.properties?.creationDate || 0);
        return da - db;
    });

    let currentCluster = [];
    for (let i = 0; i < sorted.length; i++) {
        if (currentCluster.length === 0) { currentCluster.push(sorted[i]); continue; }
        const prevDate = new Date(currentCluster[currentCluster.length - 1].firstSeen || 0);
        const currDate = new Date(sorted[i].firstSeen || 0);
        if (currDate - prevDate < 86400000) { // within 24 hours
            currentCluster.push(sorted[i]);
        } else {
            if (currentCluster.length >= 3) clusters.push([...currentCluster]);
            currentCluster = [sorted[i]];
        }
    }
    if (currentCluster.length >= 3) clusters.push(currentCluster);

    return {
        totalWithDates: withDates.length,
        clusters: clusters.map(c => ({
            count: c.length,
            entities: c.map(n => n.label),
            types: [...new Set(c.map(n => n.type))],
            date: c[0].firstSeen || c[0].properties?.creationDate,
            suspicious: c.length >= 5,
        })),
    };
}

function toVisualization(graph) {
    const nodeIdMap = new Map();
    const visNodes = graph.nodes.map((n, i) => {
        nodeIdMap.set(n.id, i);
        const connCount = graph.edges.filter(e => e.source === n.id || e.target === n.id).length;
        return {
            id: i,
            label: n.label.length > 30 ? n.label.substring(0, 27) + '...' : n.label,
            type: n.type,
            color: TYPE_COLORS[n.type] || '#64748b',
            size: Math.max(10, Math.min(40, 10 + connCount * 3)),
            confidence: n.confidence,
            entityId: n.id,
            properties: n.properties,
        };
    });

    const visEdges = graph.edges.map(e => ({
        from: nodeIdMap.get(e.source),
        to: nodeIdMap.get(e.target),
        label: e.type.replace(/_/g, ' ').toLowerCase(),
        type: e.type,
        weight: e.weight,
    })).filter(e => e.from !== undefined && e.to !== undefined);

    return { nodes: visNodes, edges: visEdges };
}

function getPivotSuggestions(graph, entityId) {
    const node = graph.nodes.find(n => n.id === entityId);
    if (!node) return [];

    const suggestions = [];

    switch (node.type) {
        case 'EMAIL':
            suggestions.push({ query: node.label, type: 'email', reason: 'Run full email OSINT scan', priority: 'HIGH' });
            break;
        case 'DOMAIN':
        case 'SUBDOMAIN':
            suggestions.push({ query: node.label, type: 'domain', reason: 'Scan subdomain for vulnerabilities', priority: 'HIGH' });
            break;
        case 'IP':
            suggestions.push({ query: node.label, type: 'ip', reason: 'Full IP reconnaissance', priority: 'MEDIUM' });
            break;
        case 'PERSON':
            suggestions.push({ query: node.label, type: 'name', reason: 'Social media enumeration', priority: 'MEDIUM' });
            break;
        case 'ORGANIZATION':
            suggestions.push({ query: node.label, type: 'company', reason: 'Company OSINT scan', priority: 'MEDIUM' });
            break;
        case 'BREACH':
            suggestions.push({ query: node.label, type: 'name', reason: 'Search for breach details', priority: 'LOW' });
            break;
        case 'SOCIAL_PROFILE':
            if (node.properties?.url) {
                suggestions.push({ query: node.properties.url, type: 'url', reason: 'Analyze social profile URL', priority: 'LOW' });
            }
            break;
        case 'CRYPTO_WALLET':
            suggestions.push({ query: node.label, type: 'crypto', reason: 'Trace cryptocurrency transactions', priority: 'HIGH' });
            break;
    }

    // Suggest scanning connected entities
    const neighbors = graph.edges
        .filter(e => e.source === entityId || e.target === entityId)
        .map(e => e.source === entityId ? e.target : e.source)
        .slice(0, 5);

    for (const nid of neighbors) {
        const n = graph.nodes.find(x => x.id === nid);
        if (!n) continue;
        const typeMap = { EMAIL: 'email', DOMAIN: 'domain', IP: 'ip', SUBDOMAIN: 'domain', PERSON: 'name', ORGANIZATION: 'company' };
        if (typeMap[n.type]) {
            suggestions.push({ query: n.label, type: typeMap[n.type], reason: `Connected ${n.type.toLowerCase()} entity`, priority: 'LOW' });
        }
    }

    return suggestions;
}

module.exports = {
    buildEntityGraph, propagateConfidence, findAttackPaths, getEntityNeighbors,
    diffGraphs, getTemporalAnalysis, toVisualization, getPivotSuggestions,
    ENTITY_TYPES, EDGE_TYPES,
};
