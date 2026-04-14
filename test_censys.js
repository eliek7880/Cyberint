const { censysSearch } = require('./lib/engines/censys');
async function test() {
    console.log("Testing API...");
    const res = await censysSearch('example.com', 'domain');
    console.log(JSON.stringify(res, null, 2));
}
test();
