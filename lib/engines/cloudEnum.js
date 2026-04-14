const axios = require('axios');

function getChecksFor(kw) {
    return [
        // AWS S3 — path-style
        {
            provider: 'AWS S3',
            url: `http://${kw}.s3.amazonaws.com/`,
            testUrl: `http://${kw}.s3.amazonaws.com/`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                if (err?.response?.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // AWS S3 — virtual-hosted style (different regions)
        {
            provider: 'AWS S3 (us-east-1)',
            url: `https://s3.us-east-1.amazonaws.com/${kw}/`,
            testUrl: `https://s3.us-east-1.amazonaws.com/${kw}/`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                if (err?.response?.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // Azure Blob Storage
        {
            provider: 'Azure Blob',
            url: `https://${kw}.blob.core.windows.net/`,
            testUrl: `https://${kw}.blob.core.windows.net/?comp=list`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && [400, 403, 409].includes(res.status)) return 'PRIVATE_EXISTS';
                if (err?.response && [400, 403, 409].includes(err.response.status)) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // Azure Websites
        {
            provider: 'Azure Web App',
            url: `https://${kw}.azurewebsites.net/`,
            testUrl: `https://${kw}.azurewebsites.net/`,
            check: (res) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // GCP Storage
        {
            provider: 'GCP Storage',
            url: `https://storage.googleapis.com/${kw}/`,
            testUrl: `https://storage.googleapis.com/${kw}/`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                if (err?.response?.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // Firebase
        {
            provider: 'Firebase',
            url: `https://${kw}.firebaseio.com/.json`,
            testUrl: `https://${kw}.firebaseio.com/.json`,
            check: (res) => {
                if (res && res.status === 200 && res.data !== null) return 'PUBLIC_LISTABLE';
                if (res && res.status === 401) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // Firebase Hosting
        {
            provider: 'Firebase Hosting',
            url: `https://${kw}.web.app/`,
            testUrl: `https://${kw}.web.app/`,
            check: (res) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                return null;
            },
        },
        // DigitalOcean Spaces
        {
            provider: 'DigitalOcean Spaces',
            url: `https://${kw}.nyc3.digitaloceanspaces.com/`,
            testUrl: `https://${kw}.nyc3.digitaloceanspaces.com/`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                if (err?.response?.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // Alibaba Cloud OSS
        {
            provider: 'Alibaba Cloud OSS',
            url: `https://${kw}.oss-us-west-1.aliyuncs.com/`,
            testUrl: `https://${kw}.oss-us-west-1.aliyuncs.com/`,
            check: (res, err) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                if (res && res.status === 403) return 'PRIVATE_EXISTS';
                if (err?.response?.status === 403) return 'PRIVATE_EXISTS';
                return null;
            },
        },
        // AWS Elastic Beanstalk
        {
            provider: 'AWS Elastic Beanstalk',
            url: `http://${kw}.us-east-1.elasticbeanstalk.com/`,
            testUrl: `http://${kw}.us-east-1.elasticbeanstalk.com/`,
            check: (res) => {
                if (res && res.status === 200) return 'PUBLIC_LISTABLE';
                return null;
            },
        },
    ];
}

async function performCloudEnum(keyword) {
    const results = [];
    const timeout = 6000;

    const runChecks = async (kw) => {
        const checks = getChecksFor(kw);
        await Promise.allSettled(checks.map(async ({ provider, url, testUrl, check }) => {
            try {
                const res = await axios.get(testUrl, {
                    timeout,
                    validateStatus: () => true,
                    headers: { 'User-Agent': 'Mozilla/5.0' },
                    maxRedirects: 2,
                });
                const status = check(res, null);
                if (status) emitResult(provider, url, status, results, kw);
            } catch (e) {
                const status = check(null, e);
                if (status) emitResult(provider, url, status, results, kw);
            }
        }));
    };

    // Base keyword
    await runChecks(keyword);

    // Common permutations
    const permutations = [
        '-assets', '-dev', '-staging', '-backup', '-public', '-private', '-prod',
        '-data', '-logs', '-uploads', '-media', '-static', '-cdn', '-images',
        '-db', '-database', '-test', '-uat', '-internal', '-config', '-secrets',
        '-docs', '-files', '-archive', '-temp', '-old', '-api',
    ];

    // Run permutations in parallel batches of 5
    const batchSize = 5;
    for (let i = 0; i < permutations.length; i += batchSize) {
        const batch = permutations.slice(i, i + batchSize);
        await Promise.allSettled(batch.map(perm => runChecks(`${keyword}${perm}`)));
    }

    // Summary
    const publicBuckets = results.filter(r => r.type === 'cloud_bucket_public').length;
    const privateBuckets = results.filter(r => r.type === 'cloud_bucket_private').length;
    results.push({
        source: 'CloudEnum',
        type: 'cloud_enum_summary',
        confidence: 1.0,
        data: {
            totalChecked: (1 + permutations.length) * getChecksFor('x').length,
            publicBuckets,
            privateBuckets,
            keyword,
            severity: publicBuckets > 0 ? 'CRITICAL' : privateBuckets > 0 ? 'MEDIUM' : 'INFO',
            providers: [...new Set(results.map(r => r.data?.provider).filter(Boolean))],
        },
    });

    return results;
}

function emitResult(provider, url, status, resultsArray, bucketName) {
    // Deduplicate
    if (resultsArray.some(r => r.data.url === url)) return;

    if (status === 'PUBLIC_LISTABLE') {
        resultsArray.push({
            source: 'CloudEnum',
            type: 'cloud_bucket_public',
            confidence: 1.0,
            data: {
                provider,
                bucket: bucketName,
                url,
                severity: 'CRITICAL',
                warning: `OPEN PUBLIC BUCKET FOUND: ${provider} [${bucketName}]`,
            },
        });
    } else if (status === 'PRIVATE_EXISTS') {
        resultsArray.push({
            source: 'CloudEnum',
            type: 'cloud_bucket_private',
            confidence: 0.9,
            data: {
                provider,
                bucket: bucketName,
                url,
                severity: 'INFO',
                warning: `Private cloud bucket found: ${provider} [${bucketName}]`,
            },
        });
    }
}

async function cloudEnumSearch(query, queryType) {
    if (!['domain', 'company', 'name'].includes(queryType)) return [];
    let keyword = query;
    if (queryType === 'domain') {
        keyword = query.replace(/^https?:\/\//, '').split('.')[0];
    }
    keyword = keyword.toLowerCase().replace(/[^a-z0-9-]/g, '');
    if (keyword.length < 3) return [];

    return await performCloudEnum(keyword);
}

module.exports = { cloudEnumSearch };
