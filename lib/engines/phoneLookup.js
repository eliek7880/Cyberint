const { parsePhoneNumber, isValidPhoneNumber, getCountryCallingCode } = require('libphonenumber-js');
const axios = require('axios');
const cheerio = require('cheerio');

async function phoneLookup(query, queryType) {
    const results = [];

    if (queryType === 'phone') {
        // Parse and validate the phone number
        try {
            const cleaned = query.replace(/[\s\-\(\)\.]/g, '');
            let phoneNumber;

            try {
                phoneNumber = parsePhoneNumber(cleaned);
            } catch (e) {
                // Try with + prefix
                if (!cleaned.startsWith('+')) {
                    phoneNumber = parsePhoneNumber('+' + cleaned);
                }
            }

            if (phoneNumber) {
                results.push({
                    source: 'PhoneLookup',
                    type: 'phone_analysis',
                    confidence: 0.95,
                    data: {
                        original: query,
                        formatted: phoneNumber.formatInternational(),
                        national: phoneNumber.formatNational(),
                        e164: phoneNumber.format('E.164'),
                        country: phoneNumber.country,
                        countryCallingCode: phoneNumber.countryCallingCode,
                        type: phoneNumber.getType() || 'UNKNOWN',
                        isValid: phoneNumber.isValid(),
                        isPossible: phoneNumber.isPossible(),
                        uri: phoneNumber.getURI(),
                    }
                });
            } else {
                results.push({
                    source: 'PhoneLookup',
                    type: 'phone_analysis',
                    confidence: 0.5,
                    data: {
                        original: query,
                        cleaned,
                        isValid: false,
                        note: 'Could not parse phone number. Try including country code.',
                    }
                });
            }
        } catch (err) {
            results.push({
                source: 'PhoneLookup',
                type: 'phone_parse_error',
                confidence: 0.3,
                data: {
                    original: query,
                    error: err.message,
                    suggestion: 'Try formatting as +<country_code><number> (e.g. +1234567890)',
                }
            });
        }

        // Search for phone number online
        try {
            const searchUrl = `https://www.google.com/search?q=%22${encodeURIComponent(query)}%22&num=10`;
            const response = await axios.get(searchUrl, {
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                    'Accept': 'text/html',
                },
                timeout: 15000,
            });

            const $ = cheerio.load(response.data);
            $('div.g').each((i, el) => {
                const title = $(el).find('h3').first().text().trim();
                const link = $(el).find('a').first().attr('href');
                const snippet = $(el).find('.VwiC3b, .IsZvec').first().text().trim();

                if (title && link) {
                    results.push({
                        source: 'PhoneLookup',
                        type: 'phone_mention',
                        confidence: 0.6,
                        data: {
                            phone: query,
                            title,
                            url: link,
                            snippet: snippet.substring(0, 300),
                        }
                    });
                }
            });
        } catch (err) {
            // Silent fail
        }
    }

    return results;
}

module.exports = { phoneLookup };
