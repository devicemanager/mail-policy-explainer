import { dohQuery, hasAnswer, answersOfType, DnsResponse } from './doh.js';
import { goodNews, badNews, badPractice } from './output.js';
import { CheckOptions } from './types.js';

async function hasIPv4(hostname: string, opts: CheckOptions): Promise<boolean> {
  const r = await dohQuery(hostname, 'A', opts);
  return hasAnswer(r);
}

async function hasIPv6(hostname: string, opts: CheckOptions): Promise<boolean> {
  const r = await dohQuery(hostname, 'AAAA', opts);
  return hasAnswer(r);
}

function dnssecCheck(r: DnsResponse, prefix: string, opts: CheckOptions): void {
  if (opts.disableDnssec) return;
  if (r.AD) {
    goodNews(`${prefix}: This DNS lookup is secure.`);
  } else {
    badPractice(`${prefix}: This DNS lookup is insecure. Enable DNSSEC for this domain.`);
  }
}

export async function checkIPVersions(
  hostname: string,
  opts: CheckOptions,
  indent = ''
): Promise<void> {
  const [v4, v6] = await Promise.all([hasIPv4(hostname, opts), hasIPv6(hostname, opts)]);

  if (v4) {
    goodNews(`${indent}IP: The server ${hostname} has an IPv4 address.`);
  } else {
    badPractice(`${indent}IP: The server ${hostname} has no IPv4 addresses. IPv4-only clients cannot reach this server.`);
  }

  if (v6) {
    goodNews(`${indent}IP: The server ${hostname} has an IPv6 address.`);
  } else {
    badPractice(`${indent}IP: The server ${hostname} has no IPv6 addresses. IPv6-only clients cannot reach this server!`);
  }
}

// ─── MX ──────────────────────────────────────────────────────────────────────

export async function testMXRecord(domainName: string, opts: CheckOptions): Promise<void> {
  const r = await dohQuery(domainName, 'MX', opts);

  dnssecCheck(r, 'MX', opts);

  interface MxEntry { preference: number; server: string; implied: boolean }
  const results: MxEntry[] = [];

  if (!hasAnswer(r) || r.Status === 3) {
    badPractice('MX: There are no MX records! This implies the domain will receive its own email.');
    results.push({ preference: 0, server: domainName, implied: true });
  } else if (r.Status === 0) {
    for (const ans of answersOfType(r, 'MX')) {
      const parts = ans.data.split(/\s+/);
      const pref = parseInt(parts[0], 10);
      const server = parts[1] ?? '';
      results.push({ preference: pref, server, implied: false });
    }
  } else {
    badNews(`MX: DNS lookup failed with status ${r.Status}.`);
    return;
  }

  // Null MX check
  if (results.length === 1 && results[0].server === '.') {
    require('./output.js').informational('MX: This domain does not send or receive email.');
    return;
  }

  results.sort((a, b) => a.preference - b.preference);
  for (const entry of results) {
    const displayName = entry.server.replace(/\.$/, '');
    if (entry.implied) {
      goodNews('MX: This domain is its own MX server.');
    } else {
      goodNews(`MX: The server ${displayName} can receive mail for this domain (at priority ${entry.preference}).`);
    }
    await checkIPVersions(displayName, opts, '├──');
  }
}

// ─── SPF ─────────────────────────────────────────────────────────────────────

export async function testSpfRecord(
  domainName: string,
  opts: CheckOptions,
  countDnsLookups = false,
  _recursions = { value: 0 },
  _dnsLookups = { value: 0 }
): Promise<void> {
  const { informational } = await import('./output.js');

  const prefix = countDnsLookups ? '├──'.repeat(_recursions.value) + 'SPF' : 'SPF';

  const r = await dohQuery(domainName, 'TXT', opts);
  dnssecCheck(r, prefix, opts);

  const txtRecords = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, ''));
  const spfRecord = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1 ') || t.toLowerCase() === 'v=spf1');

  if (!hasAnswer(r) || r.Status === 3) {
    badNews(`${prefix}: No TXT records were found for ${domainName}!`);
    return;
  }
  if (!spfRecord) {
    badNews(`${prefix}: A TXT record was found for ${domainName}, but it is not an SPF record!`);
    return;
  }

  function dnsLookupNote(): string {
    if (!countDnsLookups) return '';
    return ` (${_dnsLookups.value}/10 DNS lookups)`;
  }

  const tokens = spfRecord.split(' ');
  for (const token of tokens) {
    if (token.toLowerCase() === 'v=spf1') {
      goodNews(`${prefix}: This is an SPF version 1 record.`);
      continue;
    }

    // redirect
    if (token.toLowerCase().startsWith('redirect=')) {
      const domain = token.split('=')[1];
      if (countDnsLookups) _dnsLookups.value++;
      informational(`${prefix}: Use the SPF record at ${domain} instead.${dnsLookupNote()}`);
      if (countDnsLookups) {
        _recursions.value++;
        await testSpfRecord(domain, opts, true, _recursions, _dnsLookups);
        _recursions.value--;
      }
      continue;
    }

    // include
    if (token.toLowerCase().startsWith('include:')) {
      const domain = token.substring(8);
      if (countDnsLookups) _dnsLookups.value++;
      informational(`${prefix}: Include the SPF record from ${domain}.${dnsLookupNote()}`);
      if (countDnsLookups) {
        _recursions.value++;
        await testSpfRecord(domain, opts, true, _recursions, _dnsLookups);
        _recursions.value--;
      }
      continue;
    }

    // all
    if (/^[+\-~?]?all$/i.test(token)) {
      const qualifier = /^[+\-~?]/.test(token) ? token[0] : '+';
      if (qualifier === '+') badNews(`${prefix}: Allow all mail (dangerous catch-all that passes everything).`);
      else if (qualifier === '-') goodNews(`${prefix}: Reject all mail not matching the above rules.`);
      else if (qualifier === '~') badPractice(`${prefix}: Soft-fail (accept but mark) all mail not matching the above rules.`);
      else if (qualifier === '?') badPractice(`${prefix}: Neutral — no opinion on mail not matching the above rules.`);
      continue;
    }

    // ip4 / ip6
    if (/^[+\-~?]?ip[46]:/i.test(token)) {
      const qualifier = /^[+\-~?]/.test(token) ? token[0] : '+';
      const ip = token.replace(/^[+\-~?]?ip[46]:/i, '');
      const qualifierText =
        qualifier === '+' ? 'Accept' :
        qualifier === '-' ? 'Reject' :
        qualifier === '~' ? 'Accept but mark' :
        'No opinion on';
      const note = qualifier === '+' || qualifier === '-' ? '' : badPractice;
      const fn = qualifier === '+' || qualifier === '-' ? goodNews : badPractice;
      fn(`${prefix}: ${qualifierText} mail from ${ip}.${dnsLookupNote()}`);
      continue;
    }

    // a / mx / ptr / exists
    if (/^[+\-~?]?(a|mx|ptr|exists)(:|\/|$)/i.test(token)) {
      if (countDnsLookups) _dnsLookups.value++;
      const qualifier = /^[+\-~?]/.test(token) ? token[0] : '+';
      const mechanism = token.replace(/^[+\-~?]?/, '').split(/[:/]/)[0].toLowerCase();
      const hostname = token.includes(':') ? token.split(':')[1].split('/')[0] : domainName;
      const mask = token.includes('/') ? token.split('/')[1] : null;
      const qualifierText =
        qualifier === '+' ? 'Accept' :
        qualifier === '-' ? 'Reject' :
        qualifier === '~' ? 'Accept but mark' : 'No opinion on';
      const fn = qualifier === '+' || qualifier === '-' ? goodNews : badPractice;
      const maskText = mask ? `/${mask}` : '';
      if (mechanism === 'ptr') {
        badPractice(`${prefix}: The PTR mechanism for ${hostname} is deprecated and slow. Remove it.${dnsLookupNote()}`);
      } else {
        fn(`${prefix}: ${qualifierText} mail from ${mechanism.toUpperCase()} hosts for ${hostname}${maskText}.${dnsLookupNote()}`);
      }
      continue;
    }

    // exp / unknown
    if (token.toLowerCase().startsWith('exp=')) {
      informational(`${prefix}: Explanation: ${token.substring(4)}`);
      continue;
    }

    if (token.length > 0) {
      badNews(`${prefix}: An unknown token was found: ${token}`);
    }
  }
}

// ─── DKIM ────────────────────────────────────────────────────────────────────

function getRSAKeyLengthGuess(publicKey: string): number | 'unknown' {
  // Rough guess by base64 length
  switch (publicKey.length) {
    case 392: return 2048;
    case 216: return 1024;
    case 168: return 768;
    case 128: return 512;
    default:  return 'unknown';
  }
}

export async function testDkimSelector(
  domainName: string,
  selectorName: string,
  opts: CheckOptions
): Promise<void> {
  const prefix = `DKIM selector ${selectorName}`;
  const r = await dohQuery(`${selectorName}._domainkey.${domainName}`, 'TXT', opts);

  dnssecCheck(r, prefix, opts);

  if (!hasAnswer(r) || r.Status === 3) {
    badNews(`${prefix}: This selector was not found.`);
    return;
  }

  let raw = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
  if (!raw) {
    badNews(`${prefix}: This selector was not found in DNS.`);
    return;
  }

  // Apply defaults per RFC 6376
  if (!raw.includes('v=')) raw = `v=DKIM1; ${raw}`;
  if (!raw.includes('k=')) raw = raw.replace(';', ';k=rsa;');

  const { informational } = await import('./output.js');

  for (const tokenRaw of raw.split(';')) {
    const token = tokenRaw.trim();
    if (!token) continue;

    if (token.startsWith('v=')) {
      const ver = token.substring(2);
      if (ver === 'DKIM1') goodNews(`${prefix}: This conforms to DKIM version 1.`);
      else { badNews(`${prefix}: This does not conform to DKIM version 1.`); return; }
    } else if (token.startsWith('k=')) {
      const algo = token.substring(2);
      if (algo === 'rsa') goodNews(`${prefix}: This has an RSA key.`);
      else if (algo === 'ed25519') goodNews(`${prefix}: This has an Ed25519 key. Not all verifiers can verify these newer keys.`);
      else badNews(`${prefix}: This has an unknown key type (${algo})!`);
    } else if (token.startsWith('h=')) {
      for (const algo of token.substring(2).split(':')) {
        const a = algo.trim();
        if (a === 'sha1') badPractice(`${prefix}: This key will sign only SHA-1 hashes, which are deprecated.`);
        else if (a === 'sha256') goodNews(`${prefix}: This key will sign only SHA-256 hashes.`);
        else badNews(`${prefix}: This key will sign only ${a} hashes, which are not part of the DKIM specification.`);
      }
    } else if (token.startsWith('s=')) {
      for (const purpose of token.substring(2).split(':')) {
        const p = purpose.trim();
        if (p === '*') goodNews(`${prefix}: This key is valid for all purposes.`);
        else if (p === 'email') goodNews(`${prefix}: This key is valid for email.`);
        else badPractice(`${prefix}: This key is valid for ${p}, which is not part of the DKIM specification.`);
      }
    } else if (token.startsWith('t=')) {
      for (const flag of token.substring(2).split(':')) {
        const f = flag.trim();
        if (f === 'y') informational(`${prefix}: This domain is testing DKIM; recipients should treat signed and unsigned messages identically.`);
        else if (f === 's') goodNews(`${prefix}: This selector is not valid for subdomains.`);
        else badNews(`${prefix}: An unknown flag ${f} was specified.`);
      }
    } else if (token.startsWith('p=')) {
      const key = token.substring(2);
      if (raw.includes('k=ed25519')) {
        goodNews(`${prefix}: The Ed25519 public key size is 256 bits.`);
      } else {
        const bits = getRSAKeyLengthGuess(key);
        if (bits === 'unknown') {
          informational(`${prefix}: Could not determine RSA key size.`);
        } else if (bits > 4096) {
          badPractice(`${prefix}: The RSA public key size is ${bits} bits. Verifiers may not support keys this large.`);
        } else if (bits >= 2048) {
          goodNews(`${prefix}: The RSA public key size is ${bits} bits.`);
        } else if (bits >= 1024) {
          badPractice(`${prefix}: The RSA public key size is only ${bits} bits. Upgrade to 2048 bits.`);
        } else {
          badNews(`${prefix}: The RSA public key size is only ${bits} bits. This key is too small! Replace it.`);
        }
      }
    } else if (token.startsWith('g=')) {
      informational(`${prefix}: This selector will only sign emails from the username ${token.substring(2)}.`);
    } else if (token.startsWith('n=')) {
      informational(`${prefix}: Some notes: ${token.substring(2)}`);
    } else {
      badNews(`${prefix}: An invalid selector token was specified (${token}).`);
    }
  }
}

// ─── ADSP ────────────────────────────────────────────────────────────────────

export async function testAdspRecord(domainName: string, opts: CheckOptions): Promise<void> {
  const r = await dohQuery(`_adsp._domainkey.${domainName}`, 'TXT', opts);
  const found = hasAnswer(r) && r.Status !== 3;

  if (!opts.disableDnssec && found) {
    if (r.AD) goodNews('DKIM ADSP: This DNS lookup is secure.');
    else badPractice('DKIM ADSP: This DNS lookup is insecure. Enable DNSSEC for this domain.');
  }

  if (!found) return;

  badPractice('DKIM ADSP: Author Domain Signing Practices is declared historic and should not be relied on.');
  const adsp = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');

  if (adsp === 'dkim=unknown') {
    require('./output.js').informational("DKIM ADSP: This domain's ADSP is unknown; it may sign no, some, most, or all email with DKIM.");
  } else if (adsp === 'dkim=all') {
    goodNews('DKIM ADSP: ADSP says all email from this domain will have a DKIM signature.');
  } else if (adsp === 'dkim=discardable') {
    goodNews('DKIM ADSP: ADSP says all email from this domain will have a DKIM signature, and mail with a missing or bad signature should be discarded.');
  } else {
    badNews(`DKIM ADSP: An invalid ADS practice was specified (${adsp}).`);
  }
}

// ─── DMARC ───────────────────────────────────────────────────────────────────

export async function testDmarcRecord(domainName: string, opts: CheckOptions): Promise<void> {
  const { informational } = await import('./output.js');
  const r = await dohQuery(`_dmarc.${domainName}`, 'TXT', opts);

  dnssecCheck(r, 'DMARC', opts);

  if (!hasAnswer(r) || r.Status === 3) { badNews('DMARC: Not found!'); return; }

  const raw = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
  if (!raw) { badNews('DMARC: A record exists with no valid data!'); return; }

  let policy = '';
  for (const tokenRaw of raw.split(';')) {
    const token = tokenRaw.trim();
    if (!token) continue;

    if (token === 'v=DMARC1') {
      goodNews('DMARC: This is a DMARC version 1 record.');
    } else if (token.startsWith('p=')) {
      policy = token.substring(2);
      if (policy === 'none') informational('DMARC: Report but deliver messages that fail DMARC.');
      else if (policy === 'quarantine') goodNews('DMARC: Quarantine messages that fail DMARC.');
      else if (policy === 'reject') goodNews('DMARC: Reject messages that fail DMARC.');
      else badNews(`DMARC: An invalid policy was specified (${policy}).`);
    } else if (token.startsWith('sp=')) {
      const sp = token.substring(3);
      if (sp === 'none') informational('DMARC: Report but deliver messages from subdomains that fail DMARC.');
      else if (sp === 'quarantine') goodNews('DMARC: Quarantine messages from subdomains that fail DMARC.');
      else if (sp === 'reject') goodNews('DMARC: Reject messages from subdomains that fail DMARC.');
      else badNews(`DMARC: An invalid subdomain policy was specified (${sp}).`);
    } else if (token.startsWith('pct=')) {
      const pct = parseInt(token.substring(4), 10);
      if (pct === 100) informational(`DMARC: Apply policy to 100% of email that fails DMARC (default).`);
      else if (policy === 'reject') informational(`DMARC: Only reject ${pct}% of unaligned email; the rest will be quarantined.`);
      else badPractice(`DMARC: Only quarantine ${pct}% of unaligned email; the rest will be delivered.`);
    } else if (token.startsWith('aspf=')) {
      const v = token.substring(5);
      if (v === 's') informational('DMARC: SPF alignment is strict.');
      else if (v === 'r') informational('DMARC: SPF alignment is relaxed (default).');
      else badNews(`DMARC: An invalid SPF alignment was specified (${v}).`);
    } else if (token.startsWith('adkim=')) {
      const v = token.substring(6);
      if (v === 's') informational('DMARC: DKIM alignment is strict.');
      else if (v === 'r') informational('DMARC: DKIM alignment is relaxed (default).');
      else badNews(`DMARC: An invalid DKIM alignment was specified (${v}).`);
    } else if (token.startsWith('rua=')) {
      for (const dest of token.substring(4).split(',')) {
        informational(`DMARC: Aggregate reports will be sent to ${dest.trim()}.`);
      }
    } else if (token.startsWith('ruf=')) {
      for (const dest of token.substring(4).split(',')) {
        informational(`DMARC: Forensic reports will be sent to ${dest.trim()} (if supported).`);
      }
    } else if (token.startsWith('ri=')) {
      const secs = parseInt(token.substring(3), 10);
      if (secs === 86400) informational('DMARC: Aggregate reports should be sent no more than daily (default).');
      else informational(`DMARC: Aggregate reports should be sent no more than every ${secs} seconds.`);
    } else if (token.startsWith('fo=')) {
      const fo = token.substring(3);
      if (fo === '0') informational('DMARC: Generate a forensic report if SPF and DKIM both fail (default).');
      else if (fo === '1') informational('DMARC: Generate a forensic report if either SPF or DKIM fail.');
      else if (fo === 'd') informational('DMARC: Generate a forensic report if DKIM fails.');
      else if (fo === 's') informational('DMARC: Generate a forensic report if SPF fails.');
      else badNews(`DMARC: An invalid failure reporting option was specified (${fo}).`);
    } else if (token.startsWith('rf=')) {
      const fmt = token.substring(3);
      if (fmt === 'afrf') informational('DMARC: Failure reports in AFRF format (default).');
      else badNews(`DMARC: The reporting format ${fmt} is not an allowed format.`);
    } else if (token.length > 0) {
      badNews(`DMARC: An invalid tag was specified (${token}).`);
    }
  }
}

// ─── BIMI ────────────────────────────────────────────────────────────────────

export async function testBimiSelector(
  domainName: string,
  selectorName: string,
  opts: CheckOptions
): Promise<void> {
  const { informational } = await import('./output.js');
  const prefix = `BIMI selector ${selectorName}`;
  const r = await dohQuery(`${selectorName}._bimi.${domainName}`, 'TXT', opts);

  dnssecCheck(r, prefix, opts);

  if (!hasAnswer(r) || r.Status === 3) { informational(`${prefix}: Not found!`); return; }

  const raw = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
  if (!raw) { badNews(`${prefix}: A record exists with no valid data!`); return; }

  for (const tokenRaw of raw.split(';')) {
    const token = tokenRaw.trim();
    if (!token) continue;

    if (token === 'v=BIMI1') goodNews(`${prefix}: This is a BIMI version 1 record.`);
    else if (token.startsWith('a=')) {
      const doc = token.substring(2);
      if (doc) goodNews(`${prefix}: An authority evidence document can be found at ${doc}.`);
      else informational(`${prefix}: No authority evidence is available.`);
    } else if (token.startsWith('l=')) {
      const loc = token.substring(2);
      if (!loc) informational(`${prefix}: This domain does not participate in BIMI.`);
      else if (loc.startsWith('https://')) goodNews(`${prefix}: The brand indicator is at ${loc}.`);
      else badNews(`${prefix}: The brand indicator must be available over HTTPS! (${loc})`);
    } else if (token.length > 0) {
      badNews(`${prefix}: An invalid tag was specified (${token}).`);
    }
  }
}

// ─── MTA-STS ─────────────────────────────────────────────────────────────────

export async function testMtaStsPolicy(domainName: string, opts: CheckOptions): Promise<void> {
  const { informational } = await import('./output.js');
  const r = await dohQuery(`_mta-sts.${domainName}`, 'TXT', opts);

  dnssecCheck(r, 'MTA-STS Record', opts);

  if (!hasAnswer(r) || r.Status === 3) {
    badNews('MTA-STS Record: Not found! (Skipping policy test.)');
    return;
  }

  const raw = answersOfType(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
  if (!raw) { badNews('MTA-STS Record: A record exists with no valid data!'); return; }

  let validCount = 0;
  for (const tokenRaw of raw.split(';')) {
    const token = tokenRaw.trim();
    if (!token) continue;
    if (token.startsWith('v=')) {
      if (token === 'v=STSv1') { goodNews("MTA-STS Record: This domain's STS record is version 1."); validCount++; }
      else badNews(`MTA-STS Record: Unsupported version (${token.substring(2)}).`);
    } else if (token.startsWith('id=')) {
      informational(`MTA-STS Record: The domain's policy tag is ${token.substring(3)}.`);
    } else if (token.length > 0) {
      badNews(`MTA-STS Record: An unknown tag was found: ${token}`);
    }
  }

  if (validCount !== 1) {
    badNews('MTA-STS Record: We did not find exactly one STS TXT record. MTA-STS is assumed not to be supported!');
    return;
  }

  // Fetch the policy file
  await checkIPVersions(`mta-sts.${domainName}`, opts);

  const policyUrl = `https://mta-sts.${domainName}/.well-known/mta-sts.txt`;
  let policyText: string;
  let contentType: string | null = null;

  try {
    const res = await fetch(policyUrl, {
      headers: { 'User-Agent': 'mail-policy-explainer/1.0.0' },
    });
    contentType = res.headers.get('content-type');
    policyText = await res.text();
    goodNews(`MTA-STS Policy: Downloaded the policy file from mta-sts.${domainName}.`);
  } catch (e) {
    badNews(`MTA-STS Policy: Could not connect to mta-sts.${domainName}: ${(e as Error).message}`);
    return;
  }

  if (!contentType?.match(/^text\/plain(;.*)?$/)) {
    badNews(`MTA-STS Policy: Wrong content type (${contentType}).`);
  }

  // Check CRLF line endings
  const crlfLines = policyText.split('\r\n');
  const lfLines = policyText.split('\n');
  if (crlfLines.length !== lfLines.length) {
    badNews('MTA-STS Policy: The policy file does not have the correct CRLF line endings!');
    return;
  }

  for (const line of crlfLines) {
    const l = line.trim();
    if (l.startsWith('version:')) {
      const v = l.split(':')[1]?.trim();
      if (v === 'STSv1') goodNews("MTA-STS Policy: This domain's STS policy is version 1.");
      else badNews(`MTA-STS Policy: Undefined version (${l}).`);
    } else if (l.startsWith('mode:')) {
      const mode = l.split(':')[1]?.trim();
      if (mode === 'enforce') goodNews('MTA-STS Policy: This domain enforces MTA-STS. Senders must not deliver mail to hosts that do not offer STARTTLS with a valid, trusted certificate.');
      else if (mode === 'testing') informational('MTA-STS Policy: This domain is in testing mode. MTA-STS failures will be reported, but the message will be delivered.');
      else if (mode === 'none') badPractice('MTA-STS Policy: This domain has no active policy.');
      else badNews(`MTA-STS Policy: The unknown mode ${mode} was specified.`);
    } else if (l.startsWith('mx:')) {
      const mx = l.split(':')[1]?.trim();
      if (mx?.includes('*')) goodNews(`MTA-STS Policy: MX hosts with STARTTLS and valid certificates matching ${mx}.`);
      else goodNews(`MTA-STS Policy: MX host with STARTTLS and a valid certificate at ${mx}.`);
    } else if (l.startsWith('max_age:')) {
      const secs = parseInt(l.split(':')[1]?.trim() ?? '0', 10);
      if (secs > 31557600) badPractice(`MTA-STS Policy: max_age ${secs} exceeds the maximum of 31557600 seconds.`);
      else informational(`MTA-STS Policy: This policy should be cached for ${secs} seconds.`);
    } else if (l.length > 0) {
      badNews(`MTA-STS Policy: An unknown key/value pair was specified: ${l}`);
    }
  }
}

// ─── TLSRPT ──────────────────────────────────────────────────────────────────

export async function testSmtpTlsReportingPolicy(domainName: string, opts: CheckOptions): Promise<void> {
  const { informational } = await import('./output.js');
  const r = await dohQuery(`_smtp._tls.${domainName}`, 'TXT', opts);

  dnssecCheck(r, 'TLSRPT', opts);

  if (!hasAnswer(r) || r.Status === 3) {
    badNews('TLSRPT: SMTP TLS Reporting is not enabled for this domain.');
    return;
  }

  const txts = answersOfType(r, 'TXT');
  if (txts.length > 1) {
    badNews('TLSRPT: More than one DNS record was found. SMTP TLS Reporting must be assumed not to be supported!');
    return;
  }

  const raw = txts.map((a) => a.data.replace(/^"|"$/g, '')).join('');
  if (!raw) return;

  let ruas = 0, versions = 0;
  for (const tokenRaw of raw.split(';')) {
    const parts = tokenRaw.split('=');
    const key = parts[0]?.trim();
    const value = parts[1]?.trim() ?? '';

    if (key === 'v') {
      if (value === 'TLSRPTv1') { goodNews('TLSRPT: This is a version 1 policy.'); versions++; }
      else badNews(`TLSRPT: This is an unsupported version (${value})!`);
    } else if (key === 'rua') {
      ruas++;
      informational(`TLSRPT: Aggregate information will be sent to: ${value}`);
    } else if (key && key.length > 0) {
      badNews(`TLSRPT: An invalid token was specified (${tokenRaw.trim()}).`);
    }
  }

  if (versions !== 1) badNews(`TLSRPT: The required "v" tag did not appear exactly once. (It appeared ${versions} times.)`);
  if (ruas === 0) badNews('TLSRPT: The required "rua" tag was not found!');
}

// ─── DANE ────────────────────────────────────────────────────────────────────

export async function testDaneRecord(domainName: string, opts: CheckOptions): Promise<void> {
  const mxLookup = await dohQuery(domainName, 'MX', opts);
  const mxAnswers = answersOfType(mxLookup, 'MX');

  interface MxEntry { preference: number; server: string }
  let mxServers: MxEntry[] = [];

  if (mxAnswers.length === 0) {
    mxServers = [{ preference: 0, server: domainName }];
  } else {
    for (const ans of mxAnswers) {
      const parts = ans.data.split(/\s+/);
      mxServers.push({ preference: parseInt(parts[0], 10), server: parts[1] ?? '' });
    }
  }

  if (mxServers.length === 1 && mxServers[0].server === '.') return; // null MX

  mxServers.sort((a, b) => a.preference - b.preference);

  for (const mx of mxServers) {
    const mxName = mx.server.replace(/\.$/, '');
    const r = await dohQuery(`_25._tcp.${mxName}`, 'TLSA', opts);
    const foundDane = hasAnswer(r) && r.Status !== 2 && r.Status !== 3;

    if (!foundDane) {
      badNews(`DANE: DANE records are not present for ${mxName}, TCP port 25.`);
      continue;
    }

    if (r.AD) {
      goodNews(`DANE: ${mxName}: The DNS lookup is secure.`);
    } else {
      badNews(`DANE: ${mxName}: The DNS lookup is insecure; the DANE records cannot be used! Enable DNSSEC for this domain.`);
      continue;
    }

    for (const ans of answersOfType(r, 'TLSA')) {
      const parts = ans.data.split(/\s+/);
      const usage = parseInt(parts[0], 10);
      const selector = parseInt(parts[1], 10);
      const matchType = parseInt(parts[2], 10);
      const certData = parts[3] ?? '';
      const record = `${usage} ${selector} ${matchType} ${certData}`;

      if (![0, 1].includes(selector)) {
        badNews(`DANE: ${mxName}: Invalid Selector ${selector}!`);
        continue;
      }
      if (![0, 1, 2].includes(matchType)) {
        badNews(`DANE: ${mxName}: Invalid Matching Type ${matchType}!`);
        continue;
      }

      switch (usage) {
        case 0: badPractice(`DANE: ${mxName}: Found a PKIX-TA record, not supported for SMTP: ${record} (not checked)`); break;
        case 1: badPractice(`DANE: ${mxName}: Found a PKIX-EE record, not supported for SMTP: ${record} (not checked)`); break;
        case 2: goodNews(`DANE: ${mxName}: Found a DANE-TA record: ${record} (not checked)`); break;
        case 3: goodNews(`DANE: ${mxName}: Found a DANE-EE record: ${record} (not checked)`); break;
        default: badNews(`DANE: ${mxName}: Unknown Usage ${usage}!`);
      }
    }
  }
}
