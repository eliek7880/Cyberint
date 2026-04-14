'use strict';

/** Result types that carry vulnerability / CVE data */
const VULN_RESULT_TYPES = new Set([
    'nuclei_finding',
    'nikto_finding',
    'zap_alert',
    'sql_injection_found',
    'port_scan',
    'cve_findings',
    'kev_alert',
    'shodancvedb_cve',
    'missing_security_header',
    'exposed_sensitive_file',
    'admin_panel_found',
    'security_misconfiguration',
    'subdomain_takeover',
]);

/** Summary / metadata types we skip during validation */
const SUMMARY_TYPES = new Set([
    'nuclei_summary',
    'zap_summary',
    'shodancvedb_summary',
    'cve_validation_summary',
    'tool_unavailable',
]);

/** CVE ID regex — matches CVE-YYYY-NNNNN+ */
const CVE_RE = /CVE-\d{4}-\d{4,}/gi;

/**
 * Nikto patterns that are known false positives or low-signal findings.
 * Matched case-insensitively against description/title.
 */
const NIKTO_FP_PATTERNS = [
    /^(the )?server[\s:]+((is\s+)?leaking|returned|banner|header)/i,
    /server\s+banner\s+(changed|detected|identified)/i,
    /robots\.txt\s+(file\s+)?found/i,
    /robots\.txt\s+contains/i,
    /entry\s+'\/' is/i,
    /TRACE\s+method\s+(is\s+)?allow/i,
    /OPTIONS\s+method\s+(is\s+)?allow/i,
    /server\s+leaks?\s+info(rmation)?\s+via/i,
    /uncommon\s+header/i,
    /retrieved\s+x-powered-by/i,
    /cookie\s+.*without\s+httponly/i,
    /the\s+anti-clickjacking/i,
    /x-frame-options\s+header/i,
    /x-content-type-options\s+header/i,
];

/** Severity ordering for sorting (higher = more severe) */
const SEVERITY_ORDER = {
    CRITICAL: 4,
    HIGH:     3,
    MEDIUM:   2,
    LOW:      1,
    INFO:     0,
};

// CVE EXTRACTION HELPERS

/**
 * Extract all CVE IDs from a single result object.
 * Handles every known result structure in the codebase.
 *
 * @param {Object} result - A scan result object
 * @returns {string[]} Array of normalized CVE IDs (e.g. ['CVE-2021-44228'])
 */
function extractCVEs(result) {
    const cves = new Set();
    const d = result.data || {};

    // Direct CVE field (nuclei_finding: data.cve = "CVE-XXXX-YYYY" or comma-separated)
    if (d.cve) {
        const matches = String(d.cve).match(CVE_RE);
        if (matches) matches.forEach(c => cves.add(c.toUpperCase()));
    }

    // Direct cveId field (shodancvedb_cve, cve_findings items)
    if (d.cveId) {
        const norm = String(d.cveId).toUpperCase();
        if (CVE_RE.test(norm)) cves.add(norm);
        CVE_RE.lastIndex = 0; // Reset regex state
    }

    // Array of CVE strings (port_scan: data.cves[])
    if (Array.isArray(d.cves)) {
        for (const item of d.cves) {
            if (typeof item === 'string') {
                const norm = item.toUpperCase();
                if (CVE_RE.test(norm)) cves.add(norm);
                CVE_RE.lastIndex = 0;
            } else if (item && item.cveId) {
                // cve_findings: data.cves[].cveId
                const norm = String(item.cveId).toUpperCase();
                if (CVE_RE.test(norm)) cves.add(norm);
                CVE_RE.lastIndex = 0;
            } else if (item && item.id) {
                const norm = String(item.id).toUpperCase();
                if (CVE_RE.test(norm)) cves.add(norm);
                CVE_RE.lastIndex = 0;
            }
        }
    }

    // kev_alert: data.vulnerabilities[] with cveId
    if (Array.isArray(d.vulnerabilities)) {
        for (const v of d.vulnerabilities) {
            if (v && v.cveId) {
                const norm = String(v.cveId).toUpperCase();
                if (CVE_RE.test(norm)) cves.add(norm);
                CVE_RE.lastIndex = 0;
            }
        }
    }

    // Scan description and references for CVE mentions
    const textFields = [d.description, d.title, d.name, d.summary];
    if (Array.isArray(d.reference)) textFields.push(...d.reference.map(r => typeof r === 'string' ? r : r?.url || ''));
    for (const text of textFields) {
        if (typeof text === 'string') {
            const matches = text.match(CVE_RE);
            if (matches) matches.forEach(c => cves.add(c.toUpperCase()));
        }
    }

    return Array.from(cves);
}

/**
 * Get EPSS score from a result, checking all known field locations.
 *
 * @param {Object} result
 * @returns {number|null}
 */
function getEPSS(result) {
    const d = result.data || {};

    // Direct epss field (shodancvedb_cve)
    if (typeof d.epss === 'number') return d.epss;
    if (d.epss && typeof d.epss.epss_score === 'number') return d.epss.epss_score;

    // Within cves array items
    if (Array.isArray(d.cves)) {
        for (const item of d.cves) {
            if (item && typeof item.epss === 'number') return item.epss;
        }
    }

    // epssScore field (cveMap results)
    if (typeof d.epssScore === 'number') return d.epssScore;

    return null;
}

/**
 * Determine if this result is marked as CISA KEV (Known Exploited Vulnerability).
 *
 * @param {Object} result
 * @returns {boolean}
 */
function isKEV(result) {
    if (result.type === 'kev_alert') return true;

    const d = result.data || {};

    if (d.kev === true || d.isKEV === true || d.is_kev === true) return true;

    // Check within nested cves array
    if (Array.isArray(d.cves)) {
        for (const item of d.cves) {
            if (item && (item.isKEV === true || item.kev === true || item.is_kev === true)) return true;
        }
    }

    // Check within vulnerabilities array (kev_alert)
    if (Array.isArray(d.vulnerabilities)) {
        for (const v of d.vulnerabilities) {
            if (v) return true; // kev_alert entries are KEV by definition
        }
    }

    return false;
}

/**
 * Get CVSS score from a result.
 *
 * @param {Object} result
 * @returns {number|null}
 */
function getCVSS(result) {
    const d = result.data || {};

    if (typeof d.cvss === 'number' && d.cvss > 0) return d.cvss;
    if (typeof d.cvssScore === 'number' && d.cvssScore > 0) return d.cvssScore;
    if (typeof d.cvss_score === 'number' && d.cvss_score > 0) return d.cvss_score;

    // Nuclei nests CVSS in classification
    if (typeof d.cvss === 'string') {
        const parsed = parseFloat(d.cvss);
        if (!isNaN(parsed) && parsed > 0) return parsed;
    }

    return null;
}

/**
 * Extract product/technology associated with a result.
 *
 * @param {Object} result
 * @returns {string|null}
 */
function getProduct(result) {
    const d = result.data || {};
    return d.product || d.service || d.technology || d.vendor || null;
}

/**
 * Extract service version if available.
 *
 * @param {Object} result
 * @returns {string|null}
 */
function getVersion(result) {
    const d = result.data || {};
    return d.version || d.serviceVersion || null;
}

/**
 * Map a human-readable scanner source name for cross-reference reporting.
 *
 * @param {Object} result
 * @returns {string}
 */
function scannerName(result) {
    const source = result.source || '';
    const type = result.type || '';

    // Use source name directly when available
    if (source) return source;

    // Fallback: derive from type
    const typeMap = {
        nuclei_finding: 'Nuclei',
        nikto_finding: 'Nikto',
        zap_alert: 'ZAP',
        sql_injection_found: 'SQLMap',
        port_scan: 'Nmap',
        cve_findings: 'CVEMap',
        kev_alert: 'CISA-KEV',
        shodancvedb_cve: 'ShodanCVEDB',
        missing_security_header: 'SecurityHeaders',
        exposed_sensitive_file: 'FileScanner',
        admin_panel_found: 'AdminDetect',
        security_misconfiguration: 'MisconfigDetect',
        subdomain_takeover: 'TakeoverDetect',
    };
    return typeMap[type] || 'Unknown';
}

/**
 * Classify severity from CVSS score.
 *
 * @param {number} cvss
 * @returns {string}
 */
function severityFromCVSS(cvss) {
    if (cvss >= 9.0) return 'CRITICAL';
    if (cvss >= 7.0) return 'HIGH';
    if (cvss >= 4.0) return 'MEDIUM';
    return 'LOW';
}

/**
 * Normalize severity string to one of: CRITICAL, HIGH, MEDIUM, LOW, INFO
 *
 * @param {string} sev
 * @returns {string}
 */
function normalizeSeverity(sev) {
    if (!sev) return 'INFO';
    const upper = String(sev).toUpperCase().trim();
    if (upper === 'CRITICAL' || upper === 'CRIT') return 'CRITICAL';
    if (upper === 'HIGH') return 'HIGH';
    if (upper === 'MEDIUM' || upper === 'MED') return 'MEDIUM';
    if (upper === 'LOW') return 'LOW';
    if (upper === 'INFO' || upper === 'INFORMATIONAL' || upper === 'NONE') return 'INFO';
    return 'INFO';
}

// MAIN VALIDATION ENGINE

/**
 * Cross-correlate and validate all CVE findings across scanners.
 *
 * @param {Array} results - Full session results array from all engines
 * @returns {Array} Modified results with validation metadata + summary
 */
function validateCVEs(results) {
    if (!results || !Array.isArray(results) || results.length === 0) return results;

    const vulnResults = [];
    const otherResults = [];

    for (const r of results) {
        if (SUMMARY_TYPES.has(r.type)) {
            otherResults.push(r);
        } else if (VULN_RESULT_TYPES.has(r.type)) {
            vulnResults.push(r);
        } else {
            otherResults.push(r);
        }
    }

    if (vulnResults.length === 0) {
        return results; // No vuln results to validate
    }

    // Maps CVE ID → array of { result, scanner, epss, kev, cvss, product, version }
    const cveIndex = new Map();

    // Also track open ports from nmap for port-CVE correlation
    const confirmedOpenPorts = new Set();

    // Track detected technologies for service-version correlation
    const detectedTechnologies = new Map(); // tech_name_lowercase → { product, version, source }

    // First pass: collect port data and technology data
    for (const r of results) {
        // Collect open ports from port_scan results
        if (r.type === 'port_scan' && r.data) {
            const port = parseInt(r.data.port, 10);
            if (!isNaN(port)) confirmedOpenPorts.add(port);
        }

        // Collect technologies from tech_detect, waf_detect, etc.
        if (r.data) {
            const techFields = ['technology', 'product', 'service', 'server', 'framework'];
            for (const field of techFields) {
                if (r.data[field] && typeof r.data[field] === 'string') {
                    const key = r.data[field].toLowerCase().trim();
                    if (key && key.length > 1) {
                        detectedTechnologies.set(key, {
                            product: r.data[field],
                            version: r.data.version || r.data.serviceVersion || null,
                            source: scannerName(r),
                        });
                    }
                }
            }
            // Also index technologies array if present (ShodanCVEDB, etc.)
            if (Array.isArray(r.data.technologies)) {
                for (const tech of r.data.technologies) {
                    const techStr = typeof tech === 'string' ? tech : (tech.name || tech.product || '');
                    if (techStr) {
                        const key = techStr.toLowerCase().split(/\s+/)[0]; // Take first word (product name)
                        if (key && key.length > 1) {
                            detectedTechnologies.set(key, {
                                product: techStr,
                                version: tech.version || null,
                                source: scannerName(r),
                            });
                        }
                    }
                }
            }
        }
    }

    // Second pass: build CVE index from vuln results
    for (const r of vulnResults) {
        const cves = extractCVEs(r);
        const scanner = scannerName(r);
        const epss = getEPSS(r);
        const kev = isKEV(r);
        const cvss = getCVSS(r);
        const product = getProduct(r);
        const version = getVersion(r);

        for (const cveId of cves) {
            if (!cveIndex.has(cveId)) {
                cveIndex.set(cveId, []);
            }
            cveIndex.get(cveId).push({
                result: r,
                scanner,
                epss,
                kev,
                cvss,
                product,
                version,
            });
        }
    }

    const kevSet = new Set();
    for (const r of results) {
        if (r.type === 'kev_alert' && r.data) {
            if (Array.isArray(r.data.vulnerabilities)) {
                for (const v of r.data.vulnerabilities) {
                    if (v && v.cveId) kevSet.add(v.cveId.toUpperCase());
                }
            }
        }
        // Also collect KEV from other sources
        if (r.data && (r.data.kev === true || r.data.isKEV === true || r.data.is_kev === true)) {
            const cves = extractCVEs(r);
            cves.forEach(c => kevSet.add(c));
        }
        // KEV flags inside cves arrays
        if (r.data && Array.isArray(r.data.cves)) {
            for (const item of r.data.cves) {
                if (item && (item.isKEV === true || item.kev === true)) {
                    const id = (item.cveId || item.id || '').toUpperCase();
                    if (id) kevSet.add(id);
                }
            }
        }
    }

    const epssMap = new Map(); // cveId → best EPSS score
    for (const [cveId, entries] of cveIndex) {
        let bestEPSS = null;
        for (const e of entries) {
            if (e.epss !== null && (bestEPSS === null || e.epss > bestEPSS)) {
                bestEPSS = e.epss;
            }
        }
        if (bestEPSS !== null) epssMap.set(cveId, bestEPSS);
    }

    // Track URL-based dedup for merging duplicates
    const urlDedup = new Map(); // "type:url" → result with highest confidence

    const validatedResults = [];
    const stats = {
        totalVulns: 0,
        totalCVEsFound: 0,
        uniqueCVEs: cveIndex.size,
        confirmedCVEs: 0,
        possibleFPs: 0,
        byScanner: {},     // scanner → count
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        crossRefMatrix: {}, // cveId → [scanners]
        confidenceDistribution: { high: 0, medium: 0, low: 0 }, // >0.8, 0.5-0.8, <0.5
    };

    // Build cross-ref matrix for summary
    for (const [cveId, entries] of cveIndex) {
        const scanners = [...new Set(entries.map(e => e.scanner))];
        stats.crossRefMatrix[cveId] = scanners;
        if (scanners.length >= 2) stats.confirmedCVEs++;
    }

    for (const r of vulnResults) {
        stats.totalVulns++;
        const scanner = scannerName(r);
        stats.byScanner[scanner] = (stats.byScanner[scanner] || 0) + 1;

        const cves = extractCVEs(r);
        let confidence = typeof r.confidence === 'number' ? r.confidence : 0.5;
        let possibleFP = false;
        let validated = false;
        let validationMethod = null;
        const confirmedBy = [];

        for (const cveId of cves) {
            stats.totalCVEsFound++;
            const entries = cveIndex.get(cveId) || [];
            const scanners = [...new Set(entries.map(e => e.scanner))];
            confirmedBy.push(...scanners.filter(s => s !== scanner));

            if (scanners.length >= 3) {
                // Confirmed by 3+ scanners
                confidence = Math.max(confidence, 0.98);
                validated = true;
                validationMethod = 'multi_scanner_confirmed';
            } else if (scanners.length === 2) {
                // Confirmed by 2 scanners
                confidence = Math.max(confidence, 0.92);
                validated = true;
                validationMethod = validationMethod || 'dual_scanner_confirmed';
            }
        }

        for (const cveId of cves) {
            const entries = cveIndex.get(cveId) || [];
            for (const entry of entries) {
                if (entry.product) {
                    const prodKey = entry.product.toLowerCase().trim();

                    // Check if port_scan found this service running
                    for (const r2 of results) {
                        if (r2.type === 'port_scan' && r2.data) {
                            const svc = (r2.data.service || '').toLowerCase();
                            const prod = (r2.data.product || '').toLowerCase();
                            if (svc.includes(prodKey) || prod.includes(prodKey) ||
                                prodKey.includes(svc) || prodKey.includes(prod)) {
                                confidence = Math.min(1.0, confidence + 0.10);
                                if (!validationMethod) validationMethod = 'service_version_match';
                                break;
                            }
                        }
                    }

                    // Check if tech detection found this technology
                    if (detectedTechnologies.has(prodKey)) {
                        confidence = Math.min(1.0, confidence + 0.05);
                        if (!validationMethod) validationMethod = 'tech_detection_match';
                    }
                }
            }
        }

        for (const cveId of cves) {
            if (kevSet.has(cveId)) {
                confidence = Math.max(confidence, 0.95);
                validated = true;
                validationMethod = validationMethod || 'kev';
            }
        }

        for (const cveId of cves) {
            const epss = epssMap.get(cveId);
            if (epss !== null && epss !== undefined) {
                if (epss > 0.9) {
                    confidence = Math.min(1.0, confidence + 0.10);
                } else if (epss > 0.7) {
                    confidence = Math.min(1.0, confidence + 0.05);
                } else if (epss < 0.1) {
                    // Low EPSS + single scanner = likely FP
                    const entries = cveIndex.get(cveId) || [];
                    const scanners = [...new Set(entries.map(e => e.scanner))];
                    if (scanners.length === 1) {
                        confidence = Math.max(0, confidence - 0.15);
                        possibleFP = true;
                    }
                }
            }
        }

        // 5a. Security header findings with severity INFO → low confidence
        if (r.type === 'missing_security_header') {
            const sev = normalizeSeverity(r.data?.severity);
            if (sev === 'INFO') {
                confidence = 0.5;
            }
        }

        // 5b. Nikto known FP patterns
        if (r.type === 'nikto_finding') {
            const desc = r.data?.description || r.data?.title || '';
            for (const pattern of NIKTO_FP_PATTERNS) {
                if (pattern.test(desc)) {
                    possibleFP = true;
                    confidence = Math.max(0, confidence - 0.20);
                    break;
                }
            }
        }

        // 5c. ZAP low-confidence alerts
        if (r.type === 'zap_alert') {
            const confLevel = (r.data?.confidenceLevel || '').toLowerCase();
            if (confLevel === 'low') {
                confidence = Math.max(0, confidence - 0.15);
            }
        }

        // 5d. Port-based CVEs where port was NOT confirmed open by nmap
        if (r.type === 'port_scan' || r.type === 'shodancvedb_cve') {
            const port = parseInt(r.data?.port, 10);
            // If result references a port but nmap didn't confirm it
            if (!isNaN(port) && confirmedOpenPorts.size > 0 && !confirmedOpenPorts.has(port)) {
                possibleFP = true;
                confidence = Math.max(0, confidence - 0.30);
            }
        }

        // 5e. Duplicate vuln on same URL from different scanners → merge
        if (r.data?.url) {
            const url = String(r.data.url).toLowerCase().replace(/\/+$/, '').replace(/^https?:\/\/(www\.)?/, '');
            // Create a fingerprint from the CVE list or title
            const fingerprint = cves.length > 0
                ? cves.sort().join(',')
                : (r.data?.title || r.data?.name || r.type || '').toLowerCase().substring(0, 80);
            const dedupKey = `${fingerprint}:${url}`;

            if (urlDedup.has(dedupKey)) {
                const existing = urlDedup.get(dedupKey);
                if (confidence > existing._validationScore) {
                    // This result is better — replace the existing one
                    existing._replaced = true;
                    urlDedup.set(dedupKey, r);
                } else {
                    // Existing is better — mark this one as replaced
                    r._replaced = true;
                }
                // Merge confirmedBy from both
                const merged = [...new Set([...confirmedBy, scanner, scannerName(existing._replaced ? existing : r)])];
                confirmedBy.length = 0;
                confirmedBy.push(...merged.filter(s => s !== scanner));
            } else {
                urlDedup.set(dedupKey, r);
            }
        }

        let finalSeverity = normalizeSeverity(r.data?.severity);
        for (const cveId of cves) {
            const entries = cveIndex.get(cveId) || [];
            for (const entry of entries) {
                if (entry.cvss !== null && entry.cvss > 0) {
                    const cvssBasedSeverity = severityFromCVSS(entry.cvss);
                    // Use CVSS-based severity if it contradicts the label
                    if (SEVERITY_ORDER[cvssBasedSeverity] !== SEVERITY_ORDER[finalSeverity]) {
                        finalSeverity = cvssBasedSeverity;
                    }
                    break; // Use first available CVSS
                }
            }
        }

        // Also check result-level CVSS
        const resultCVSS = getCVSS(r);
        if (resultCVSS !== null && resultCVSS > 0) {
            finalSeverity = severityFromCVSS(resultCVSS);
        }

        confidence = Math.max(0, Math.min(1.0, confidence));

        // Round to 2 decimal places to avoid floating point noise
        confidence = Math.round(confidence * 100) / 100;

        r.validated = validated || cves.length > 0;
        r._validationScore = confidence;
        r.validationScore = confidence;
        r.confirmedBy = [...new Set(confirmedBy)];
        r.possibleFP = possibleFP;
        r.data = r.data || {};
        r.data.severity = finalSeverity;

        if (validationMethod) {
            r.validationMethod = validationMethod;
        }

        // Update stats
        stats.bySeverity[finalSeverity] = (stats.bySeverity[finalSeverity] || 0) + 1;
        if (possibleFP) stats.possibleFPs++;
        if (confidence >= 0.8) stats.confidenceDistribution.high++;
        else if (confidence >= 0.5) stats.confidenceDistribution.medium++;
        else stats.confidenceDistribution.low++;

        validatedResults.push(r);
    }

    const filteredResults = validatedResults.filter(r => !r._replaced);

    // Clean up internal tracking fields
    for (const r of filteredResults) {
        delete r._replaced;
        delete r._validationScore;
    }

    filteredResults.sort((a, b) => {
        const sevA = SEVERITY_ORDER[normalizeSeverity(a.data?.severity)] || 0;
        const sevB = SEVERITY_ORDER[normalizeSeverity(b.data?.severity)] || 0;
        if (sevB !== sevA) return sevB - sevA;
        return (b.validationScore || 0) - (a.validationScore || 0);
    });

    // Trim cross-ref matrix to only CVEs found by 2+ scanners (keep summary concise)
    const significantCrossRefs = {};
    for (const [cveId, scanners] of Object.entries(stats.crossRefMatrix)) {
        if (scanners.length >= 2) {
            significantCrossRefs[cveId] = scanners;
        }
    }

    const summary = {
        source: 'CVEValidator',
        type: 'cve_validation_summary',
        confidence: 1.0,
        data: {
            title: 'CVE Cross-Correlation Validation Summary',
            severity: stats.bySeverity.CRITICAL > 0 ? 'CRITICAL'
                : stats.bySeverity.HIGH > 0 ? 'HIGH'
                : stats.bySeverity.MEDIUM > 0 ? 'MEDIUM'
                : stats.bySeverity.LOW > 0 ? 'LOW' : 'INFO',
            totalVulnerabilities: filteredResults.length,
            totalCVEMentions: stats.totalCVEsFound,
            uniqueCVEs: stats.uniqueCVEs,
            confirmedCVEs: stats.confirmedCVEs,
            possibleFalsePositives: stats.possibleFPs,
            duplicatesMerged: validatedResults.length - filteredResults.length,
            bySeverity: { ...stats.bySeverity },
            byScanner: { ...stats.byScanner },
            crossReferenceMatrix: significantCrossRefs,
            confidenceDistribution: { ...stats.confidenceDistribution },
            kevCount: kevSet.size,
            openPortsConfirmed: confirmedOpenPorts.size,
            technologiesDetected: detectedTechnologies.size,
        },
    };

    // Non-vuln results first (metadata, summaries), then validated vulns, then our summary
    return [...otherResults, ...filteredResults, summary];
}

// EXPORTS

module.exports = { validateCVEs };
