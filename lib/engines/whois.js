const whois = require('whois-json');

async function whoisLookup(domain) {
  const results = [];
  try {
    const data = await whois(domain);
    const record = Array.isArray(data) ? data[0] : data;

    if (record) {
      results.push({
        source: 'WHOIS',
        type: 'domain_registration',
        confidence: 0.95,
        data: {
          domain: domain,
          registrar: record.registrar || 'N/A',
          creationDate: record.creationDate || record.createdDate || 'N/A',
          expirationDate: record.expirationDate || record.registrarRegistrationExpirationDate || 'N/A',
          updatedDate: record.updatedDate || 'N/A',
          registrantName: record.registrantName || 'REDACTED',
          registrantOrg: record.registrantOrganization || 'REDACTED',
          registrantEmail: record.registrantEmail || record.registrarAbuseContactEmail || 'REDACTED',
          registrantPhone: record.registrantPhone || record.registrarAbuseContactPhone || 'REDACTED',
          registrantCountry: record.registrantCountry || 'N/A',
          registrantState: record.registrantStateProvince || 'N/A',
          nameServers: record.nameServer || 'N/A',
          dnssec: record.dnssec || 'N/A',
          status: record.domainStatus || 'N/A',
          rawWhois: record
        }
      });
    }
  } catch (err) {
    results.push({
      source: 'WHOIS',
      type: 'error',
      confidence: 0,
      data: { error: err.message, domain }
    });
  }
  return results;
}

module.exports = { whoisLookup };
