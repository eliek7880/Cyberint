const fs = require('fs');

let server = fs.readFileSync('server.js', 'utf8');

// 1. Replace the ollamaAI import block with stubs
const ollamaImport = /const \{\s*loadAIConfig,.*?require\('\.\/lib\/ollamaAI'\);\s*/s;
const stubs = `
const loadAIConfig = () => ({ enabled: false });
const saveAIConfig = () => ({ enabled: false });
const ollamaGetModels = async () => [];
const ollamaTest = async () => ({ ok: false });
const selectEngines = async () => [];
const quickStreamInsight = async () => null;
const generateAttackPath = async () => [];
const generateExecutiveSummary = async () => '';
const filterFalsePositives = async () => [];
const correlateAndPlan = async () => ({ insights: [], recommendEngines: [], nextTargets: [], isDone: true, riskLevel: 'LOW', summary: '' });
const chatWithResults = async () => '';
const analyzeVulnerabilities = async () => [];
`;
server = server.replace(ollamaImport, stubs);

// 2. Remove aiCorrelator import
server = server.replace(/const \{ runFullCorrelation \} = require\('\.\/lib\/aiCorrelator'\);\n/, 'const runFullCorrelation = async () => [];\n');

// 3. Remove AI engines and stubs
server = server.replace(/const \{ claudeLeakSearch, claudeDeepLeakHunt \} = require\('\.\/lib\/engines\/claudeLeakSearch'\);\n/, 'const claudeLeakSearch = async () => []; const claudeDeepLeakHunt = async () => [];\n');
server = server.replace(/const \{ aiVulnScan \} = require\('\.\/lib\/engines\/aiVulnScanner'\);\n/, 'const aiVulnScan = async () => [];\n');

// 4. Rip out ClaudeLeakSearch engine registry items
server = server.replace(/\s*\{ name: 'ClaudeLeakSearch', fn: claudeLeakSearch, .*?\},\n/g, '\n');
server = server.replace(/\s*\{ name: 'WebSecurityScanner', fn: aiVulnScan, .*?\},\n/g, '\n');

// Remove mapping
server = server.replace(/\s*\['claudeLeakSearch', claudeLeakSearch\],/g, '');

fs.writeFileSync('server.js', server);

console.log("Refactored server.js to mock AI functionality");
