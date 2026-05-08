#!/usr/bin/env node
"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const commander_1 = require("commander");
const index_js_1 = require("./index.js");
const program = new commander_1.Command();
program
    .name('mail-policy-explainer')
    .description('Fetch and analyze a domain\'s mail-related DNS records (MX, SPF, DKIM, DMARC, DANE, MTA-STS, BIMI, TLSRPT)')
    .version('1.0.0');
function commonOptions(cmd) {
    return cmd
        .option('--provider <provider>', 'DoH provider: google or cloudflare', 'google')
        .option('--no-dnssec', 'Disable DNSSEC validation');
}
function buildOpts(options) {
    return {
        provider: options.provider,
        disableDnssec: !options.dnssec,
    };
}
// ─── test-all ────────────────────────────────────────────────────────────────
const testAll = new commander_1.Command('test-all')
    .alias('test-mail-policy')
    .description('Run all mail DNS checks for a domain')
    .argument('<domain>', 'Domain name to check')
    .option('--dkim <selectors>', 'Comma-separated DKIM selectors to check')
    .option('--bimi <selectors>', 'Comma-separated BIMI selectors to check')
    .option('--exchange-online', 'Include Exchange Online DKIM selectors (selector1, selector2)')
    .option('--count-spf-lookups', 'Count SPF DNS lookups recursively');
commonOptions(testAll);
testAll.action(async (domain, options) => {
    const opts = buildOpts(options);
    const dkimSelectors = options.dkim ? options.dkim.split(',').map((s) => s.trim()) : [];
    const bimiSelectors = options.bimi ? options.bimi.split(',').map((s) => s.trim()) : [];
    await (0, index_js_1.testMailPolicy)(domain, {
        ...opts,
        dkimSelectors,
        bimiSelectors,
        exchangeOnlineDkim: !!options.exchangeOnline,
        countSpfDnsLookups: !!options.countSpfLookups,
    }).catch(die);
});
// ─── test-mx ─────────────────────────────────────────────────────────────────
const testMx = new commander_1.Command('test-mx')
    .description('Check MX records for a domain')
    .argument('<domain>');
commonOptions(testMx);
testMx.action(async (domain, options) => {
    await (0, index_js_1.testMXRecord)(domain, buildOpts(options)).catch(die);
});
// ─── test-spf ────────────────────────────────────────────────────────────────
const testSpf = new commander_1.Command('test-spf')
    .description('Check SPF record for a domain')
    .argument('<domain>')
    .option('--count-lookups', 'Count DNS lookups recursively');
commonOptions(testSpf);
testSpf.action(async (domain, options) => {
    await (0, index_js_1.testSpfRecord)(domain, buildOpts(options), !!options.countLookups).catch(die);
});
// ─── test-dkim ───────────────────────────────────────────────────────────────
const testDkim = new commander_1.Command('test-dkim')
    .description('Check a DKIM selector for a domain')
    .argument('<domain>')
    .argument('<selector>');
commonOptions(testDkim);
testDkim.action(async (domain, selector, options) => {
    await (0, index_js_1.testDkimSelector)(domain, selector, buildOpts(options)).catch(die);
});
// ─── test-adsp ───────────────────────────────────────────────────────────────
const testAdsp = new commander_1.Command('test-adsp')
    .description('Check DKIM ADSP record for a domain')
    .argument('<domain>');
commonOptions(testAdsp);
testAdsp.action(async (domain, options) => {
    await (0, index_js_1.testAdspRecord)(domain, buildOpts(options)).catch(die);
});
// ─── test-dmarc ──────────────────────────────────────────────────────────────
const testDmarc = new commander_1.Command('test-dmarc')
    .description('Check DMARC record for a domain')
    .argument('<domain>');
commonOptions(testDmarc);
testDmarc.action(async (domain, options) => {
    await (0, index_js_1.testDmarcRecord)(domain, buildOpts(options)).catch(die);
});
// ─── test-bimi ───────────────────────────────────────────────────────────────
const testBimi = new commander_1.Command('test-bimi')
    .description('Check a BIMI selector for a domain')
    .argument('<domain>')
    .argument('[selector]', 'BIMI selector name', 'default');
commonOptions(testBimi);
testBimi.action(async (domain, selector, options) => {
    await (0, index_js_1.testBimiSelector)(domain, selector, buildOpts(options)).catch(die);
});
// ─── test-mta-sts ────────────────────────────────────────────────────────────
const testMtaSts = new commander_1.Command('test-mta-sts')
    .description('Check MTA-STS policy for a domain')
    .argument('<domain>');
commonOptions(testMtaSts);
testMtaSts.action(async (domain, options) => {
    await (0, index_js_1.testMtaStsPolicy)(domain, buildOpts(options)).catch(die);
});
// ─── test-tlsrpt ─────────────────────────────────────────────────────────────
const testTlsrpt = new commander_1.Command('test-tlsrpt')
    .description('Check SMTP TLS Reporting policy for a domain')
    .argument('<domain>');
commonOptions(testTlsrpt);
testTlsrpt.action(async (domain, options) => {
    await (0, index_js_1.testSmtpTlsReportingPolicy)(domain, buildOpts(options)).catch(die);
});
// ─── test-dane ───────────────────────────────────────────────────────────────
const testDane = new commander_1.Command('test-dane')
    .description('Check DANE/TLSA records for a domain')
    .argument('<domain>');
commonOptions(testDane);
testDane.action(async (domain, options) => {
    await (0, index_js_1.testDaneRecord)(domain, buildOpts(options)).catch(die);
});
program
    .addCommand(testAll)
    .addCommand(testMx)
    .addCommand(testSpf)
    .addCommand(testDkim)
    .addCommand(testAdsp)
    .addCommand(testDmarc)
    .addCommand(testBimi)
    .addCommand(testMtaSts)
    .addCommand(testTlsrpt)
    .addCommand(testDane);
program.parse(process.argv);
function die(err) {
    console.error('Error:', err.message ?? err);
    process.exit(1);
}
//# sourceMappingURL=cli.js.map