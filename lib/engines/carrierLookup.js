const { parsePhoneNumber, isValidPhoneNumber } = require('libphonenumber-js');
async function carrierLookupSearch(query, type) {
    const results = [];
    try {
        const phone = query.trim();
        if (!isValidPhoneNumber(phone)) {
            results.push({ source: 'CarrierLookup', type: 'carrier_info', confidence: 0.5, data: { phone, valid: false, reason: 'Invalid phone number format', severity: 'LOW', link: '' }});
            return results;
        }
        const parsed = parsePhoneNumber(phone);
        results.push({ source: 'CarrierLookup', type: 'carrier_info', confidence: 0.8, data: {
            phone: parsed.formatInternational(), valid: true, country: parsed.country,
            countryCallingCode: parsed.countryCallingCode, nationalNumber: parsed.nationalNumber,
            lineType: parsed.getType() || 'unknown', isPossible: parsed.isPossible(),
            uri: parsed.getURI(), severity: 'INFO', link: ''
        }});
    } catch (e) {
        results.push({ source: 'CarrierLookup', type: 'engine_error', confidence: 0, data: { error: e.message } });
    }
    return results;
}
module.exports = { carrierLookupSearch };
