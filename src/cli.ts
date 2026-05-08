#!/usr/bin/env node
import { Command } from 'commander';
import {
  testMailPolicy,
  testMXRecord,
  testSpfRecord,
  testDkimSelector,
  testAdspRecord,
  testDmarcRecord,
  testBimiSelector,
  testMtaStsPolicy,
  testSmtpTlsReportingPolicy,
  testDaneRecord,
} from './index.js';
import { DohProvider } from './doh.js';
import { CheckOptions } from './types.js';

const program = new Command();

program
  .name('mail-policy-explainer')
  .description('Fetch and analyze a domain\'s mail-related DNS records (MX, SPF, DKIM, DMARC, DANE, MTA-STS, BIMI, TLSRPT)')
  .version('1.0.0');

function commonOptions(cmd: Command): Command {
  return cmd
    .option('--provider <provider>', 'DoH provider: google or cloudflare', 'google')
    .option('--no-dnssec', 'Disable DNSSEC validation');
}

function buildOpts(options: { provider: string; dnssec: boolean }): CheckOptions {
  return {
    provider: options.provider as DohProvider,
    disableDnssec: !options.dnssec,
  };
}

// ─── test-all ────────────────────────────────────────────────────────────────
const testAll = new Command('test-all')
  .alias('test-mail-policy')
  .description('Run all mail DNS checks for a domain')
  .argument('<domain>', 'Domain name to check')
  .option('--dkim <selectors>', 'Comma-separated DKIM selectors to check')
  .option('--bimi <selectors>', 'Comma-separated BIMI selectors to check')
  .option('--exchange-online', 'Include Exchange Online DKIM selectors (selector1, selector2)')
  .option('--count-spf-lookups', 'Count SPF DNS lookups recursively');

commonOptions(testAll);

testAll.action(async (domain: string, options) => {
  const opts = buildOpts(options);
  const dkimSelectors = options.dkim ? options.dkim.split(',').map((s: string) => s.trim()) : [];
  const bimiSelectors = options.bimi ? options.bimi.split(',').map((s: string) => s.trim()) : [];
  await testMailPolicy(domain, {
    ...opts,
    dkimSelectors,
    bimiSelectors,
    exchangeOnlineDkim: !!options.exchangeOnline,
    countSpfDnsLookups: !!options.countSpfLookups,
  }).catch(die);
});

// ─── test-mx ─────────────────────────────────────────────────────────────────
const testMx = new Command('test-mx')
  .description('Check MX records for a domain')
  .argument('<domain>');
commonOptions(testMx);
testMx.action(async (domain: string, options) => {
  await testMXRecord(domain, buildOpts(options)).catch(die);
});

// ─── test-spf ────────────────────────────────────────────────────────────────
const testSpf = new Command('test-spf')
  .description('Check SPF record for a domain')
  .argument('<domain>')
  .option('--count-lookups', 'Count DNS lookups recursively');
commonOptions(testSpf);
testSpf.action(async (domain: string, options) => {
  await testSpfRecord(domain, buildOpts(options), !!options.countLookups).catch(die);
});

// ─── test-dkim ───────────────────────────────────────────────────────────────
const testDkim = new Command('test-dkim')
  .description('Check a DKIM selector for a domain')
  .argument('<domain>')
  .argument('<selector>');
commonOptions(testDkim);
testDkim.action(async (domain: string, selector: string, options) => {
  await testDkimSelector(domain, selector, buildOpts(options)).catch(die);
});

// ─── test-adsp ───────────────────────────────────────────────────────────────
const testAdsp = new Command('test-adsp')
  .description('Check DKIM ADSP record for a domain')
  .argument('<domain>');
commonOptions(testAdsp);
testAdsp.action(async (domain: string, options) => {
  await testAdspRecord(domain, buildOpts(options)).catch(die);
});

// ─── test-dmarc ──────────────────────────────────────────────────────────────
const testDmarc = new Command('test-dmarc')
  .description('Check DMARC record for a domain')
  .argument('<domain>');
commonOptions(testDmarc);
testDmarc.action(async (domain: string, options) => {
  await testDmarcRecord(domain, buildOpts(options)).catch(die);
});

// ─── test-bimi ───────────────────────────────────────────────────────────────
const testBimi = new Command('test-bimi')
  .description('Check a BIMI selector for a domain')
  .argument('<domain>')
  .argument('[selector]', 'BIMI selector name', 'default');
commonOptions(testBimi);
testBimi.action(async (domain: string, selector: string, options) => {
  await testBimiSelector(domain, selector, buildOpts(options)).catch(die);
});

// ─── test-mta-sts ────────────────────────────────────────────────────────────
const testMtaSts = new Command('test-mta-sts')
  .description('Check MTA-STS policy for a domain')
  .argument('<domain>');
commonOptions(testMtaSts);
testMtaSts.action(async (domain: string, options) => {
  await testMtaStsPolicy(domain, buildOpts(options)).catch(die);
});

// ─── test-tlsrpt ─────────────────────────────────────────────────────────────
const testTlsrpt = new Command('test-tlsrpt')
  .description('Check SMTP TLS Reporting policy for a domain')
  .argument('<domain>');
commonOptions(testTlsrpt);
testTlsrpt.action(async (domain: string, options) => {
  await testSmtpTlsReportingPolicy(domain, buildOpts(options)).catch(die);
});

// ─── test-dane ───────────────────────────────────────────────────────────────
const testDane = new Command('test-dane')
  .description('Check DANE/TLSA records for a domain')
  .argument('<domain>');
commonOptions(testDane);
testDane.action(async (domain: string, options) => {
  await testDaneRecord(domain, buildOpts(options)).catch(die);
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

function die(err: unknown): void {
  console.error('Error:', (err as Error).message ?? err);
  process.exit(1);
}
