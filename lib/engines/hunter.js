const axios = require('axios');
const { getApiKey } = require('../configManager');

const UA = 'OSINT-Deep-Scraper/1.0';

async function hunterSearch(query, queryType) {
    if (queryType !== 'domain' && queryType !== 'email') return [];

    const apiKey = getApiKey('hunter');
    if (!apiKey) return []; // Requires API key

    const results = [];
    const headers = { 'User-Agent': UA };

    try {
        if (queryType === 'domain') {
            const res = await axios.get(`https://api.hunter.io/v2/domain-search?domain=${query}&api_key=${apiKey}`, {
                headers,
                timeout: 10000
            });

            if (res.data && res.data.data) {
                const data = res.data.data;
                const emails = data.emails || [];

                if (emails.length > 0) {
                    results.push({
                        source: 'Hunter',
                        type: 'domain_emails',
                        confidence: 0.9,
                        data: {
                            domain: query,
                            pattern: data.pattern,
                            totalFound: emails.length,
                            emails: emails.map(e => ({
                                value: e.value,
                                type: e.type,
                                confidence: e.confidence,
                                sources: e.sources ? e.sources.map(s => s.domain).filter(Boolean) : []
                            })).slice(0, 50),
                            severity: 'MEDIUM'
                        }
                    });

                    if (data.organization) {
                        results.push({
                            source: 'Hunter',
                            type: 'company_profile',
                            confidence: 0.85,
                            data: {
                                domain: query,
                                name: data.organization,
                                description: data.description,
                                industry: data.industry,
                                country: data.country,
                                state: data.state,
                                linkedin: data.linkedin,
                                twitter: data.twitter,
                                severity: 'INFO'
                            }
                        });
                    }
                }
            }
        }
        else if (queryType === 'email') {
            const res = await axios.get(`https://api.hunter.io/v2/email-verifier?email=${query}&api_key=${apiKey}`, {
                headers,
                timeout: 10000
            });

            if (res.data && res.data.data) {
                const data = res.data.data;
                results.push({
                    source: 'Hunter',
                    type: 'email_verification',
                    confidence: 0.95,
                    data: {
                        email: query,
                        status: data.status,
                        score: data.score,
                        regexp: data.regexp,
                        gibberish: data.gibberish,
                        disposable: data.disposable,
                        webmail: data.webmail,
                        mx_records: data.mx_records,
                        smtp_server: data.smtp_server,
                        smtp_check: data.smtp_check,
                        accept_all: data.accept_all,
                        severity: 'INFO'
                    }
                });
            }
        }
    } catch (e) {
        // Silently handle
    }

    return results;
}

module.exports = { hunterSearch };
