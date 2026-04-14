const { generateReport } = require('./lib/reportGenerator');
async function test() {
    try {
        const session = {
            id: 'test_session',
            query: 'example.com',
            queryType: 'domain',
            startTime: new Date(),
            endTime: new Date(),
            summary: {
                totalResults: 0, emails: [], breaches: [], pastes: [], socialProfiles: [], usernames: [],
                subdomains: [], vulnerabilities: [], technologies: [], exposedAssets: [], phones: []
            },
            results: [],
            engineStatus: {}
        };
        const buffer = await generateReport(session);
        console.log("Success, buffer size:", buffer.length);
    } catch (e) {
        console.error("DOCX ERROR:", e);
    }
}
test();
