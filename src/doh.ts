// DNS-over-HTTPS types and client
// Supports Google Public DNS and Cloudflare

export type DohProvider = 'google' | 'cloudflare';

export interface DnsAnswer {
  name: string;
  type: number; // RR type number
  TTL: number;
  data: string;
}

export interface DnsResponse {
  Status: number;       // 0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, ...
  TC: boolean;          // truncated
  RD: boolean;          // recursion desired
  RA: boolean;          // recursion available
  AD: boolean;          // authenticated data (DNSSEC)
  CD: boolean;          // checking disabled
  Question: Array<{ name: string; type: number }>;
  Answer?: DnsAnswer[];
  Authority?: DnsAnswer[];
  Comment?: string;
}

export type RRType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'SPF' | 'TLSA' | 'TXT';

const RR_TYPE_NUMBERS: Record<RRType, number> = {
  A: 1,
  AAAA: 28,
  CNAME: 5,
  MX: 15,
  SPF: 99,
  TLSA: 52,
  TXT: 16,
};

function randomPadding(length: number): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~._-';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars[Math.floor(Math.random() * chars.length)];
  }
  return result;
}

export async function dohQuery(
  name: string,
  type: RRType = 'A',
  options: { provider?: DohProvider; disableDnssec?: boolean } = {}
): Promise<DnsResponse> {
  const provider = options.provider ?? 'google';
  const cd = options.disableDnssec ? 1 : 0;

  let url: URL;

  if (provider === 'cloudflare') {
    url = new URL('https://cloudflare-dns.com/dns-query');
    url.searchParams.set('name', name);
    url.searchParams.set('type', type);
    if (cd) url.searchParams.set('cd', '1');
    url.searchParams.set('do', '0');
  } else {
    // Google
    const paddingLen = Math.max(0, 100 - name.length - type.length);
    url = new URL('https://dns.google/resolve');
    url.searchParams.set('name', name);
    url.searchParams.set('type', type);
    url.searchParams.set('ct', 'application/x-javascript');
    url.searchParams.set('cd', String(cd));
    url.searchParams.set('do', '0');
    url.searchParams.set('random_padding', randomPadding(paddingLen + 16));
  }

  const res = await fetch(url.toString(), {
    headers: { Accept: 'application/dns-json' },
  });

  if (!res.ok) {
    throw new Error(`DoH request failed: ${res.status} ${res.statusText}`);
  }

  return res.json() as Promise<DnsResponse>;
}

export function hasAnswer(response: DnsResponse): boolean {
  return (
    response.Status === 0 &&
    Array.isArray(response.Answer) &&
    response.Answer.length > 0
  );
}

export function answersOfType(response: DnsResponse, type: RRType): DnsAnswer[] {
  const typeNum = RR_TYPE_NUMBERS[type];
  return (response.Answer ?? []).filter((a) => a.type === typeNum);
}
