import { CheckOptions } from './types.js';
export declare function checkIPVersions(hostname: string, opts: CheckOptions, indent?: string): Promise<void>;
export declare function testMXRecord(domainName: string, opts: CheckOptions): Promise<void>;
export declare function testSpfRecord(domainName: string, opts: CheckOptions, countDnsLookups?: boolean, _recursions?: {
    value: number;
}, _dnsLookups?: {
    value: number;
}): Promise<void>;
export declare function testDkimSelector(domainName: string, selectorName: string, opts: CheckOptions): Promise<void>;
export declare function testAdspRecord(domainName: string, opts: CheckOptions): Promise<void>;
export declare function testDmarcRecord(domainName: string, opts: CheckOptions): Promise<void>;
export declare function testBimiSelector(domainName: string, selectorName: string, opts: CheckOptions): Promise<void>;
export declare function testMtaStsPolicy(domainName: string, opts: CheckOptions): Promise<void>;
export declare function testSmtpTlsReportingPolicy(domainName: string, opts: CheckOptions): Promise<void>;
export declare function testDaneRecord(domainName: string, opts: CheckOptions): Promise<void>;
//# sourceMappingURL=checks.d.ts.map