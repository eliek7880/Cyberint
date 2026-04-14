const path = require('path');
const { bruteForceSearch, setConfig, setProgressCallback } = require('./lib/engines/bruteForce.js');

// Create massive spoofed wordlist configuration to simulate previously crashing size
setConfig({
    enabled: true,
    concurrency: 50,
    timeout: 3000,
    followRedirects: false,
    recursiveDepth: 3,
    maxProbesPerMode: 500000, // Trigger huge array handling (previously OOM)
    batchSize: 500,
    circuitBreakerThreshold: 999999,
    enabledModes: ['api', 'hidden_route', 'subdomain']
});

let completed = 0;
setProgressCallback((level, msg) => {
    // Only log occasionally or on important events
    if (msg.includes('Progress:')) {
        completed++;
        if (completed % 100 === 0) {
            const mem = process.memoryUsage();
            console.log(`[+] ${msg}`);
            console.log(`    Memory - Heap: ${Math.round(mem.heapUsed / 1024 / 1024)}MB / RSS: ${Math.round(mem.rss / 1024 / 1024)}MB`);
        }
    } else if (level === 'info' || level === 'warning' || level === 'success' || level === 'error') {
        console.log(`[${level.toUpperCase()}] ${msg}`);
    }
});

async function run() {
    console.log("Starting load test on bruteForce search engine...");
    const memStart = process.memoryUsage();
    console.log(`Start Memory - Heap: ${Math.round(memStart.heapUsed / 1024 / 1024)}MB`);

    // We will use example.com, which should trigger network requests
    // but the key test is whether JS heap blows up while *creating* and *managing* the probes.
    await bruteForceSearch('http://example.com', 'domain');

    const memEnd = process.memoryUsage();
    console.log(`End Memory - Heap: ${Math.round(memEnd.heapUsed / 1024 / 1024)}MB`);
    console.log("Process complete 🎉");
}

run().catch(err => {
    console.error("FATAL ERROR:", err);
});
