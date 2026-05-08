"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.dohQuery = exports.testDaneRecord = exports.testSmtpTlsReportingPolicy = exports.testMtaStsPolicy = exports.testBimiSelector = exports.testDmarcRecord = exports.testAdspRecord = exports.testDkimSelector = exports.testSpfRecord = exports.testMXRecord = void 0;
exports.testMailPolicy = testMailPolicy;
const checks_js_1 = require("./checks.js");
async function testMailPolicy(domainName, opts = {}) {
    console.log(`\nAnalyzing email records for ${domainName}\n`);
    let dkimSelectors = opts.dkimSelectors ?? [];
    if (opts.exchangeOnlineDkim) {
        const extra = dkimSelectors.filter((s) => s !== 'selector1' && s !== 'selector2');
        dkimSelectors = ['selector1', 'selector2', ...extra];
    }
    await (0, checks_js_1.testMXRecord)(domainName, opts);
    await (0, checks_js_1.testSpfRecord)(domainName, opts, opts.countSpfDnsLookups);
    for (const selector of dkimSelectors) {
        await (0, checks_js_1.testDkimSelector)(domainName, selector, opts);
    }
    await (0, checks_js_1.testAdspRecord)(domainName, opts);
    await (0, checks_js_1.testDmarcRecord)(domainName, opts);
    for (const selector of opts.bimiSelectors ?? []) {
        await (0, checks_js_1.testBimiSelector)(domainName, selector, opts);
    }
    await (0, checks_js_1.testMtaStsPolicy)(domainName, opts);
    await (0, checks_js_1.testSmtpTlsReportingPolicy)(domainName, opts);
    await (0, checks_js_1.testDaneRecord)(domainName, opts);
}
// Public API re-exports
var checks_js_2 = require("./checks.js");
Object.defineProperty(exports, "testMXRecord", { enumerable: true, get: function () { return checks_js_2.testMXRecord; } });
Object.defineProperty(exports, "testSpfRecord", { enumerable: true, get: function () { return checks_js_2.testSpfRecord; } });
Object.defineProperty(exports, "testDkimSelector", { enumerable: true, get: function () { return checks_js_2.testDkimSelector; } });
Object.defineProperty(exports, "testAdspRecord", { enumerable: true, get: function () { return checks_js_2.testAdspRecord; } });
Object.defineProperty(exports, "testDmarcRecord", { enumerable: true, get: function () { return checks_js_2.testDmarcRecord; } });
Object.defineProperty(exports, "testBimiSelector", { enumerable: true, get: function () { return checks_js_2.testBimiSelector; } });
Object.defineProperty(exports, "testMtaStsPolicy", { enumerable: true, get: function () { return checks_js_2.testMtaStsPolicy; } });
Object.defineProperty(exports, "testSmtpTlsReportingPolicy", { enumerable: true, get: function () { return checks_js_2.testSmtpTlsReportingPolicy; } });
Object.defineProperty(exports, "testDaneRecord", { enumerable: true, get: function () { return checks_js_2.testDaneRecord; } });
var doh_js_1 = require("./doh.js");
Object.defineProperty(exports, "dohQuery", { enumerable: true, get: function () { return doh_js_1.dohQuery; } });
//# sourceMappingURL=index.js.map