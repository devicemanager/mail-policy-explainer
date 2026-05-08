import { CheckOptions } from './types.js';
import {
  testMXRecord,
  testSpfRecord,
  testDkimSelector,
  testAdspRecord,
  testDmarcRecord,
  testBimiSelector,
  testMtaStsPolicy,
  testSmtpTlsReportingPolicy,
  testDaneRecord,
} from './checks.js';

export interface MailPolicyOptions extends CheckOptions {
  dkimSelectors?: string[];
  bimiSelectors?: string[];
  countSpfDnsLookups?: boolean;
  exchangeOnlineDkim?: boolean;
}

export async function testMailPolicy(
  domainName: string,
  opts: MailPolicyOptions = {}
): Promise<void> {
  console.log(`\nAnalyzing email records for ${domainName}\n`);

  let dkimSelectors = opts.dkimSelectors ?? [];
  if (opts.exchangeOnlineDkim) {
    const extra = dkimSelectors.filter((s) => s !== 'selector1' && s !== 'selector2');
    dkimSelectors = ['selector1', 'selector2', ...extra];
  }

  await testMXRecord(domainName, opts);
  await testSpfRecord(domainName, opts, opts.countSpfDnsLookups);

  for (const selector of dkimSelectors) {
    await testDkimSelector(domainName, selector, opts);
  }

  await testAdspRecord(domainName, opts);
  await testDmarcRecord(domainName, opts);

  for (const selector of opts.bimiSelectors ?? []) {
    await testBimiSelector(domainName, selector, opts);
  }

  await testMtaStsPolicy(domainName, opts);
  await testSmtpTlsReportingPolicy(domainName, opts);
  await testDaneRecord(domainName, opts);
}

// Public API re-exports
export {
  testMXRecord,
  testSpfRecord,
  testDkimSelector,
  testAdspRecord,
  testDmarcRecord,
  testBimiSelector,
  testMtaStsPolicy,
  testSmtpTlsReportingPolicy,
  testDaneRecord,
} from './checks.js';

export { dohQuery } from './doh.js';
export type { DohProvider, DnsResponse, DnsAnswer, RRType } from './doh.js';
export type { CheckOptions } from './types.js';
