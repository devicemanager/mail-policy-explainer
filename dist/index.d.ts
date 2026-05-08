import { CheckOptions } from './types.js';
export interface MailPolicyOptions extends CheckOptions {
    dkimSelectors?: string[];
    bimiSelectors?: string[];
    countSpfDnsLookups?: boolean;
    exchangeOnlineDkim?: boolean;
}
export declare function testMailPolicy(domainName: string, opts?: MailPolicyOptions): Promise<void>;
export { testMXRecord, testSpfRecord, testDkimSelector, testAdspRecord, testDmarcRecord, testBimiSelector, testMtaStsPolicy, testSmtpTlsReportingPolicy, testDaneRecord, } from './checks.js';
export { dohQuery } from './doh.js';
export type { DohProvider, DnsResponse, DnsAnswer, RRType } from './doh.js';
export type { CheckOptions } from './types.js';
//# sourceMappingURL=index.d.ts.map