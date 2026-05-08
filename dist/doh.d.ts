export type DohProvider = 'google' | 'cloudflare';
export interface DnsAnswer {
    name: string;
    type: number;
    TTL: number;
    data: string;
}
export interface DnsResponse {
    Status: number;
    TC: boolean;
    RD: boolean;
    RA: boolean;
    AD: boolean;
    CD: boolean;
    Question: Array<{
        name: string;
        type: number;
    }>;
    Answer?: DnsAnswer[];
    Authority?: DnsAnswer[];
    Comment?: string;
}
export type RRType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'SPF' | 'TLSA' | 'TXT';
export declare function dohQuery(name: string, type?: RRType, options?: {
    provider?: DohProvider;
    disableDnssec?: boolean;
}): Promise<DnsResponse>;
export declare function hasAnswer(response: DnsResponse): boolean;
export declare function answersOfType(response: DnsResponse, type: RRType): DnsAnswer[];
//# sourceMappingURL=doh.d.ts.map