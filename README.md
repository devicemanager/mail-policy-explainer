# mail-policy-explainer

A TypeScript CLI tool that fetches and analyzes a domain's mail-related DNS records. It retrieves your DNS records via DNS-over-HTTPS (DoH) and explains what they mean — not just what they are — flagging misconfigurations, weak settings, and missing records along the way.

This is a TypeScript/Node.js port of the PowerShell module [MailPolicyExplainer](https://github.com/rhymeswithmogul/MailPolicyExplainer) by Colin Cogle.

---

## Supported checks

| Check | DNS record(s) |
|---|---|
| MX | Mail exchanger records + IPv4/IPv6 reachability |
| SPF | `TXT v=spf1 …` — parses all mechanisms and modifiers, optionally counting DNS lookups recursively |
| DKIM | `<selector>._domainkey.<domain>` — validates key type, algorithm, and key length |
| DKIM ADSP | `_adsp._domainkey.<domain>` — historic record, flagged as such |
| DMARC | `_dmarc.<domain>` — parses policy, subdomain policy, alignment, and reporting destinations |
| BIMI | `<selector>._bimi.<domain>` — brand indicator records |
| MTA-STS | `_mta-sts.<domain>` TXT record + `https://mta-sts.<domain>/.well-known/mta-sts.txt` policy file |
| SMTP TLS Reporting | `_smtp._tls.<domain>` |
| DANE/TLSA | `_25._tcp.<mx>` TLSA records for each MX host |

All checks also verify whether the DNS response is **DNSSEC-authenticated**.

---

## Output

Each finding is printed with a colour-coded icon:

| Icon | Meaning |
|---|---|
| ✅ | Good — record is correct or secure |
| 🟨 | Warning — works but should be improved |
| ❌ | Error — missing, invalid, or insecure |
| ℹ️ | Informational — neutral detail |

---

## Requirements

- Node.js 18 or newer (uses the built-in `fetch` API)

---

## Installation

```bash
git clone https://github.com/techcloud0/mail-policy-explainer.git
cd mail-policy-explainer
npm install
npm run build
```

---

## Usage

### Run all checks

```bash
node dist/cli.js test-all <domain>
```

```bash
# Basic check
node dist/cli.js test-all example.com

# Include DKIM selectors
node dist/cli.js test-all example.com --dkim selector1,selector2

# Exchange Online domains (automatically adds selector1 + selector2)
node dist/cli.js test-all example.com --exchange-online

# Exchange Online + additional senders
node dist/cli.js test-all example.com --exchange-online --dkim mailchimp

# Include BIMI selectors
node dist/cli.js test-all example.com --dkim selector1 --bimi default

# Count SPF DNS lookups recursively (limit is 10 per RFC 7208)
node dist/cli.js test-all example.com --count-spf-lookups

# Use Cloudflare DoH instead of Google
node dist/cli.js test-all example.com --provider cloudflare

# Disable DNSSEC validation
node dist/cli.js test-all example.com --no-dnssec
```

### Individual checks

```bash
# MX records
node dist/cli.js test-mx example.com

# SPF record
node dist/cli.js test-spf example.com
node dist/cli.js test-spf example.com --count-lookups

# DKIM selector
node dist/cli.js test-dkim example.com selector1

# DKIM ADSP (historic)
node dist/cli.js test-adsp example.com

# DMARC
node dist/cli.js test-dmarc example.com

# BIMI selector (defaults to "default" if omitted)
node dist/cli.js test-bimi example.com
node dist/cli.js test-bimi example.com default

# MTA-STS (DNS record + policy file download)
node dist/cli.js test-mta-sts example.com

# SMTP TLS Reporting
node dist/cli.js test-tlsrpt example.com

# DANE / TLSA
node dist/cli.js test-dane example.com
```

### Global options

All commands accept the following options:

| Option | Description | Default |
|---|---|---|
| `--provider <google\|cloudflare>` | DNS-over-HTTPS provider | `google` |
| `--no-dnssec` | Disable DNSSEC validation checks | DNSSEC on |

---

## DNS-over-HTTPS providers

All DNS queries are made over HTTPS (DoH), so no plain-text DNS traffic leaves your machine.

| Provider | Endpoint |
|---|---|
| `google` (default) | `https://dns.google/resolve` |
| `cloudflare` | `https://cloudflare-dns.com/dns-query` |

Switch providers with `--provider cloudflare`.

---

## Using as a library

The package also exports all check functions for use in your own code:

```typescript
import {
  testMailPolicy,
  testMXRecord,
  testSpfRecord,
  testDkimSelector,
  testDmarcRecord,
  testMtaStsPolicy,
  testDaneRecord,
} from './src/index.js';

// Run all checks
await testMailPolicy('example.com', {
  provider: 'google',         // 'google' | 'cloudflare'
  disableDnssec: false,
  dkimSelectors: ['selector1', 'selector2'],
  bimiSelectors: ['default'],
  countSpfDnsLookups: true,
  exchangeOnlineDkim: false,
});

// Or run individual checks
await testSpfRecord('example.com', { provider: 'google' }, true /* countLookups */);
await testDkimSelector('example.com', 'selector1', { provider: 'cloudflare' });
```

---

## Understanding the checks

### MX
Lists all mail exchangers sorted by priority, and checks whether each server has both an IPv4 (`A`) and IPv6 (`AAAA`) address. A missing IPv6 address means IPv6-only senders cannot reach the server. A null MX record (`0 .`) signals the domain intentionally receives no email.

### SPF (Sender Policy Framework)
SPF lets domain owners declare which IP addresses are allowed to send email on their behalf. The record is a `TXT` record at the bare domain. This tool parses every mechanism (`ip4:`, `ip6:`, `a:`, `mx:`, `include:`, `redirect=`, etc.) and explains what each one permits or denies. Use `--count-lookups` to verify you stay within the RFC 7208 limit of 10 DNS lookups — exceeding it causes SPF to permanently fail (`permerror`).

### DKIM (DomainKeys Identified Mail)
DKIM uses public-key cryptography to let senders sign outgoing messages. The public key is published as a `TXT` record at `<selector>._domainkey.<domain>`. This tool checks:
- Key type (`rsa` or `ed25519`)
- RSA key length (2048-bit minimum recommended; 1024-bit flagged as weak; under 1024 flagged as broken)
- Allowed hash algorithms (`sha256` good; `sha1` deprecated)
- Testing mode flags

You must know your selector names in advance. Exchange Online always uses `selector1` and `selector2` (use `--exchange-online` for convenience).

### DMARC (Domain-based Message Authentication, Reporting & Conformance)
DMARC tells receivers what to do with email that fails SPF and/or DKIM alignment. It is published as a `TXT` record at `_dmarc.<domain>`. Key things checked:
- **Policy** (`p=`): `none` (report only), `quarantine`, or `reject` (strongest)
- **Subdomain policy** (`sp=`): policy for subdomains without their own DMARC record
- **Alignment** (`aspf=`, `adkim=`): strict or relaxed
- **Reporting destinations** (`rua=` aggregate, `ruf=` forensic)
- **Percentage** (`pct=`): what fraction of failing mail the policy applies to

A policy of `reject` with `pct=100` is the gold standard.

### BIMI (Brand Indicators for Message Identification)
BIMI lets domains display a verified logo in supporting email clients. It requires a strong DMARC policy (`quarantine` or `reject`) and a valid SVG logo hosted over HTTPS. The record is at `<selector>._bimi.<domain>`.

### MTA-STS (Mail Transfer Agent Strict Transport Security)
MTA-STS forces sending mail servers to use TLS when delivering to your domain. It requires both a DNS `TXT` record at `_mta-sts.<domain>` and a policy file served over HTTPS at `https://mta-sts.<domain>/.well-known/mta-sts.txt`. This tool fetches and validates both. Modes: `enforce` (strict), `testing` (report only), `none` (disabled).

### SMTP TLS Reporting (TLSRPT)
Published at `_smtp._tls.<domain>`, this record tells senders where to send reports about TLS negotiation failures. Works alongside MTA-STS or DANE. Requires a `v=TLSRPTv1` tag and at least one `rua=` reporting destination.

### DANE (DNS-based Authentication of Named Entities)
DANE uses DNSSEC-signed TLSA records (`_25._tcp.<mx>`) to bind a TLS certificate to an MX host, independent of the traditional CA trust chain. **Requires DNSSEC** — DANE records without DNSSEC are unusable and ignored by conforming implementations. This tool checks for TLSA records on each MX host and reports the usage type (PKIX-TA, PKIX-EE, DANE-TA, DANE-EE). Note: Exchange Online and most hosted mail providers do not support DANE.

### DKIM ADSP (Author Domain Signing Practices)
A historic extension to DKIM, published at `_adsp._domainkey.<domain>`. It was never widely adopted and is declared historic by RFC 5617. Its presence is flagged as a warning. Its absence is normal and expected.

---

## License

AGPL-3.0 — same license as the original [MailPolicyExplainer](https://github.com/rhymeswithmogul/MailPolicyExplainer) PowerShell module.
