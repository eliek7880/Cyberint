const net = require('net');
const dns = require('dns');
const { promisify } = require('util');
const resolveMx = promisify(dns.resolveMx);
async function smtpProbeSearch(query, type) {
    const results = [];
    const email = query.trim();
    const domain = email.split('@')[1];
    if (!domain) return results;
    try {
        const mxRecords = await resolveMx(domain);
        if (!mxRecords || mxRecords.length === 0) {
            results.push({ source: 'SMTPProbe', type: 'email_verification', confidence: 0.6, data: { email, exists: false, reason: 'No MX records', severity: 'LOW', link: '' }});
            return results;
        }
        mxRecords.sort((a, b) => a.priority - b.priority);
        const mxHost = mxRecords[0].exchange;
        const response = await new Promise((resolve, reject) => {
            const sock = net.createConnection(25, mxHost);
            let data = '', step = 0;
            sock.setTimeout(10000);
            sock.on('timeout', () => { sock.destroy(); reject(new Error('SMTP timeout')); });
            sock.on('error', reject);
            sock.on('data', (chunk) => {
                data += chunk.toString();
                if (step === 0 && data.includes('220')) {
                    step = 1; sock.write('EHLO probe.local\r\n'); data = '';
                } else if (step === 1 && data.includes('250')) {
                    step = 2; sock.write(`MAIL FROM:<test@probe.local>\r\n`); data = '';
                } else if (step === 2 && data.includes('250')) {
                    step = 3; sock.write(`RCPT TO:<${email}>\r\n`); data = '';
                } else if (step === 3) {
                    sock.write('QUIT\r\n'); sock.end();
                    resolve({ code: data.substring(0, 3), response: data.trim(), mxHost });
                }
            });
        });
        const exists = response.code === '250';
        const rejected = response.code === '550' || response.code === '553';
        results.push({ source: 'SMTPProbe', type: 'email_verification', confidence: exists ? 0.85 : 0.7, data: {
            email, exists, rejected, mx_server: response.mxHost, smtpResponse: response.response.substring(0, 200),
            severity: exists ? 'MEDIUM' : 'LOW', link: ''
        }});
    } catch (e) {
        results.push({ source: 'SMTPProbe', type: 'email_verification', confidence: 0.4, data: {
            email, exists: null, reason: e.message, severity: 'LOW', link: ''
        }});
    }
    return results;
}
module.exports = { smtpProbeSearch };
