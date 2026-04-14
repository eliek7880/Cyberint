const axios = require('axios');
async function cryptoTraceSearch(query, type) {
    const results = [];
    const addr = query.trim();
    try {
        // Detect address type
        let addrType = 'unknown';
        if (/^(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}$/.test(addr)) addrType = 'BTC';
        else if (/^0x[a-fA-F0-9]{40}$/.test(addr)) addrType = 'ETH';
        else if (/^L[a-km-zA-HJ-NP-Z1-9]{26,33}$/.test(addr)) addrType = 'LTC';

        if (addrType === 'BTC') {
            const res = await axios.get(`https://blockchain.info/rawaddr/${addr}?limit=10`, { timeout: 15000 });
            const d = res.data;
            results.push({ source: 'CryptoTrace', type: 'crypto_wallet', confidence: 0.95, data: {
                address: addr, addressType: 'BTC', balance: (d.final_balance / 1e8).toFixed(8) + ' BTC',
                balanceSatoshi: d.final_balance, txCount: d.n_tx, totalReceived: (d.total_received / 1e8).toFixed(8) + ' BTC',
                totalSent: (d.total_sent / 1e8).toFixed(8) + ' BTC',
                severity: d.n_tx > 100 ? 'HIGH' : d.n_tx > 10 ? 'MEDIUM' : 'LOW',
                link: `https://www.blockchain.com/btc/address/${addr}`
            }});
            if (d.txs && d.txs.length > 0) {
                results.push({ source: 'CryptoTrace', type: 'crypto_transactions', confidence: 0.9, data: {
                    address: addr, recentTxs: d.txs.slice(0, 5).map(tx => ({
                        hash: tx.hash, time: new Date(tx.time * 1000).toISOString(),
                        value: (tx.result / 1e8).toFixed(8) + ' BTC'
                    })), severity: 'INFO', link: `https://www.blockchain.com/btc/address/${addr}`
                }});
            }
        } else if (addrType === 'ETH') {
            const configManager = require('../configManager');
            const apiKey = configManager.getApiKey('etherscan');
            const url = apiKey
                ? `https://api.etherscan.io/api?module=account&action=balance&address=${addr}&tag=latest&apikey=${apiKey}`
                : `https://api.etherscan.io/api?module=account&action=balance&address=${addr}&tag=latest`;
            const res = await axios.get(url, { timeout: 15000 });
            if (res.data.status === '1') {
                const balWei = BigInt(res.data.result);
                const balEth = Number(balWei) / 1e18;
                results.push({ source: 'CryptoTrace', type: 'crypto_wallet', confidence: 0.9, data: {
                    address: addr, addressType: 'ETH', balance: balEth.toFixed(6) + ' ETH', balanceWei: res.data.result,
                    severity: balEth > 10 ? 'HIGH' : balEth > 1 ? 'MEDIUM' : 'LOW',
                    link: `https://etherscan.io/address/${addr}`
                }});
            }
        } else {
            results.push({ source: 'CryptoTrace', type: 'crypto_wallet', confidence: 0.3, data: {
                address: addr, addressType: addrType, note: 'Address format not recognized as BTC/ETH/LTC',
                severity: 'LOW', link: ''
            }});
        }
    } catch (e) {
        results.push({ source: 'CryptoTrace', type: 'engine_error', confidence: 0, data: { error: e.message } });
    }
    return results;
}
module.exports = { cryptoTraceSearch };
