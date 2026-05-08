"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.checkIPVersions = checkIPVersions;
exports.testMXRecord = testMXRecord;
exports.testSpfRecord = testSpfRecord;
exports.testDkimSelector = testDkimSelector;
exports.testAdspRecord = testAdspRecord;
exports.testDmarcRecord = testDmarcRecord;
exports.testBimiSelector = testBimiSelector;
exports.testMtaStsPolicy = testMtaStsPolicy;
exports.testSmtpTlsReportingPolicy = testSmtpTlsReportingPolicy;
exports.testDaneRecord = testDaneRecord;
const doh_js_1 = require("./doh.js");
const output_js_1 = require("./output.js");
async function hasIPv4(hostname, opts) {
    const r = await (0, doh_js_1.dohQuery)(hostname, 'A', opts);
    return (0, doh_js_1.hasAnswer)(r);
}
async function hasIPv6(hostname, opts) {
    const r = await (0, doh_js_1.dohQuery)(hostname, 'AAAA', opts);
    return (0, doh_js_1.hasAnswer)(r);
}
function dnssecCheck(r, prefix, opts) {
    if (opts.disableDnssec)
        return;
    if (r.AD) {
        (0, output_js_1.goodNews)(`${prefix}: This DNS lookup is secure.`);
    }
    else {
        (0, output_js_1.badPractice)(`${prefix}: This DNS lookup is insecure. Enable DNSSEC for this domain.`);
    }
}
async function checkIPVersions(hostname, opts, indent = '') {
    const [v4, v6] = await Promise.all([hasIPv4(hostname, opts), hasIPv6(hostname, opts)]);
    if (v4) {
        (0, output_js_1.goodNews)(`${indent}IP: The server ${hostname} has an IPv4 address.`);
    }
    else {
        (0, output_js_1.badPractice)(`${indent}IP: The server ${hostname} has no IPv4 addresses. IPv4-only clients cannot reach this server.`);
    }
    if (v6) {
        (0, output_js_1.goodNews)(`${indent}IP: The server ${hostname} has an IPv6 address.`);
    }
    else {
        (0, output_js_1.badPractice)(`${indent}IP: The server ${hostname} has no IPv6 addresses. IPv6-only clients cannot reach this server!`);
    }
}
// ─── MX ──────────────────────────────────────────────────────────────────────
async function testMXRecord(domainName, opts) {
    const r = await (0, doh_js_1.dohQuery)(domainName, 'MX', opts);
    dnssecCheck(r, 'MX', opts);
    const results = [];
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badPractice)('MX: There are no MX records! This implies the domain will receive its own email.');
        results.push({ preference: 0, server: domainName, implied: true });
    }
    else if (r.Status === 0) {
        for (const ans of (0, doh_js_1.answersOfType)(r, 'MX')) {
            const parts = ans.data.split(/\s+/);
            const pref = parseInt(parts[0], 10);
            const server = parts[1] ?? '';
            results.push({ preference: pref, server, implied: false });
        }
    }
    else {
        (0, output_js_1.badNews)(`MX: DNS lookup failed with status ${r.Status}.`);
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
            (0, output_js_1.goodNews)('MX: This domain is its own MX server.');
        }
        else {
            (0, output_js_1.goodNews)(`MX: The server ${displayName} can receive mail for this domain (at priority ${entry.preference}).`);
        }
        await checkIPVersions(displayName, opts, '├──');
    }
}
// ─── SPF ─────────────────────────────────────────────────────────────────────
async function testSpfRecord(domainName, opts, countDnsLookups = false, _recursions = { value: 0 }, _dnsLookups = { value: 0 }) {
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    const prefix = countDnsLookups ? '├──'.repeat(_recursions.value) + 'SPF' : 'SPF';
    const r = await (0, doh_js_1.dohQuery)(domainName, 'TXT', opts);
    dnssecCheck(r, prefix, opts);
    const txtRecords = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, ''));
    const spfRecord = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1 ') || t.toLowerCase() === 'v=spf1');
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badNews)(`${prefix}: No TXT records were found for ${domainName}!`);
        return;
    }
    if (!spfRecord) {
        (0, output_js_1.badNews)(`${prefix}: A TXT record was found for ${domainName}, but it is not an SPF record!`);
        return;
    }
    function dnsLookupNote() {
        if (!countDnsLookups)
            return '';
        return ` (${_dnsLookups.value}/10 DNS lookups)`;
    }
    const tokens = spfRecord.split(' ');
    for (const token of tokens) {
        if (token.toLowerCase() === 'v=spf1') {
            (0, output_js_1.goodNews)(`${prefix}: This is an SPF version 1 record.`);
            continue;
        }
        // redirect
        if (token.toLowerCase().startsWith('redirect=')) {
            const domain = token.split('=')[1];
            if (countDnsLookups)
                _dnsLookups.value++;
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
            if (countDnsLookups)
                _dnsLookups.value++;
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
            if (qualifier === '+')
                (0, output_js_1.badNews)(`${prefix}: Allow all mail (dangerous catch-all that passes everything).`);
            else if (qualifier === '-')
                (0, output_js_1.goodNews)(`${prefix}: Reject all mail not matching the above rules.`);
            else if (qualifier === '~')
                (0, output_js_1.badPractice)(`${prefix}: Soft-fail (accept but mark) all mail not matching the above rules.`);
            else if (qualifier === '?')
                (0, output_js_1.badPractice)(`${prefix}: Neutral — no opinion on mail not matching the above rules.`);
            continue;
        }
        // ip4 / ip6
        if (/^[+\-~?]?ip[46]:/i.test(token)) {
            const qualifier = /^[+\-~?]/.test(token) ? token[0] : '+';
            const ip = token.replace(/^[+\-~?]?ip[46]:/i, '');
            const qualifierText = qualifier === '+' ? 'Accept' :
                qualifier === '-' ? 'Reject' :
                    qualifier === '~' ? 'Accept but mark' :
                        'No opinion on';
            const note = qualifier === '+' || qualifier === '-' ? '' : output_js_1.badPractice;
            const fn = qualifier === '+' || qualifier === '-' ? output_js_1.goodNews : output_js_1.badPractice;
            fn(`${prefix}: ${qualifierText} mail from ${ip}.${dnsLookupNote()}`);
            continue;
        }
        // a / mx / ptr / exists
        if (/^[+\-~?]?(a|mx|ptr|exists)(:|\/|$)/i.test(token)) {
            if (countDnsLookups)
                _dnsLookups.value++;
            const qualifier = /^[+\-~?]/.test(token) ? token[0] : '+';
            const mechanism = token.replace(/^[+\-~?]?/, '').split(/[:/]/)[0].toLowerCase();
            const hostname = token.includes(':') ? token.split(':')[1].split('/')[0] : domainName;
            const mask = token.includes('/') ? token.split('/')[1] : null;
            const qualifierText = qualifier === '+' ? 'Accept' :
                qualifier === '-' ? 'Reject' :
                    qualifier === '~' ? 'Accept but mark' : 'No opinion on';
            const fn = qualifier === '+' || qualifier === '-' ? output_js_1.goodNews : output_js_1.badPractice;
            const maskText = mask ? `/${mask}` : '';
            if (mechanism === 'ptr') {
                (0, output_js_1.badPractice)(`${prefix}: The PTR mechanism for ${hostname} is deprecated and slow. Remove it.${dnsLookupNote()}`);
            }
            else {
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
            (0, output_js_1.badNews)(`${prefix}: An unknown token was found: ${token}`);
        }
    }
}
// ─── DKIM ────────────────────────────────────────────────────────────────────
function getRSAKeyLengthGuess(publicKey) {
    // Rough guess by base64 length
    switch (publicKey.length) {
        case 392: return 2048;
        case 216: return 1024;
        case 168: return 768;
        case 128: return 512;
        default: return 'unknown';
    }
}
async function testDkimSelector(domainName, selectorName, opts) {
    const prefix = `DKIM selector ${selectorName}`;
    const r = await (0, doh_js_1.dohQuery)(`${selectorName}._domainkey.${domainName}`, 'TXT', opts);
    dnssecCheck(r, prefix, opts);
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badNews)(`${prefix}: This selector was not found.`);
        return;
    }
    let raw = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (!raw) {
        (0, output_js_1.badNews)(`${prefix}: This selector was not found in DNS.`);
        return;
    }
    // Apply defaults per RFC 6376
    if (!raw.includes('v='))
        raw = `v=DKIM1; ${raw}`;
    if (!raw.includes('k='))
        raw = raw.replace(';', ';k=rsa;');
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    for (const tokenRaw of raw.split(';')) {
        const token = tokenRaw.trim();
        if (!token)
            continue;
        if (token.startsWith('v=')) {
            const ver = token.substring(2);
            if (ver === 'DKIM1')
                (0, output_js_1.goodNews)(`${prefix}: This conforms to DKIM version 1.`);
            else {
                (0, output_js_1.badNews)(`${prefix}: This does not conform to DKIM version 1.`);
                return;
            }
        }
        else if (token.startsWith('k=')) {
            const algo = token.substring(2);
            if (algo === 'rsa')
                (0, output_js_1.goodNews)(`${prefix}: This has an RSA key.`);
            else if (algo === 'ed25519')
                (0, output_js_1.goodNews)(`${prefix}: This has an Ed25519 key. Not all verifiers can verify these newer keys.`);
            else
                (0, output_js_1.badNews)(`${prefix}: This has an unknown key type (${algo})!`);
        }
        else if (token.startsWith('h=')) {
            for (const algo of token.substring(2).split(':')) {
                const a = algo.trim();
                if (a === 'sha1')
                    (0, output_js_1.badPractice)(`${prefix}: This key will sign only SHA-1 hashes, which are deprecated.`);
                else if (a === 'sha256')
                    (0, output_js_1.goodNews)(`${prefix}: This key will sign only SHA-256 hashes.`);
                else
                    (0, output_js_1.badNews)(`${prefix}: This key will sign only ${a} hashes, which are not part of the DKIM specification.`);
            }
        }
        else if (token.startsWith('s=')) {
            for (const purpose of token.substring(2).split(':')) {
                const p = purpose.trim();
                if (p === '*')
                    (0, output_js_1.goodNews)(`${prefix}: This key is valid for all purposes.`);
                else if (p === 'email')
                    (0, output_js_1.goodNews)(`${prefix}: This key is valid for email.`);
                else
                    (0, output_js_1.badPractice)(`${prefix}: This key is valid for ${p}, which is not part of the DKIM specification.`);
            }
        }
        else if (token.startsWith('t=')) {
            for (const flag of token.substring(2).split(':')) {
                const f = flag.trim();
                if (f === 'y')
                    informational(`${prefix}: This domain is testing DKIM; recipients should treat signed and unsigned messages identically.`);
                else if (f === 's')
                    (0, output_js_1.goodNews)(`${prefix}: This selector is not valid for subdomains.`);
                else
                    (0, output_js_1.badNews)(`${prefix}: An unknown flag ${f} was specified.`);
            }
        }
        else if (token.startsWith('p=')) {
            const key = token.substring(2);
            if (raw.includes('k=ed25519')) {
                (0, output_js_1.goodNews)(`${prefix}: The Ed25519 public key size is 256 bits.`);
            }
            else {
                const bits = getRSAKeyLengthGuess(key);
                if (bits === 'unknown') {
                    informational(`${prefix}: Could not determine RSA key size.`);
                }
                else if (bits > 4096) {
                    (0, output_js_1.badPractice)(`${prefix}: The RSA public key size is ${bits} bits. Verifiers may not support keys this large.`);
                }
                else if (bits >= 2048) {
                    (0, output_js_1.goodNews)(`${prefix}: The RSA public key size is ${bits} bits.`);
                }
                else if (bits >= 1024) {
                    (0, output_js_1.badPractice)(`${prefix}: The RSA public key size is only ${bits} bits. Upgrade to 2048 bits.`);
                }
                else {
                    (0, output_js_1.badNews)(`${prefix}: The RSA public key size is only ${bits} bits. This key is too small! Replace it.`);
                }
            }
        }
        else if (token.startsWith('g=')) {
            informational(`${prefix}: This selector will only sign emails from the username ${token.substring(2)}.`);
        }
        else if (token.startsWith('n=')) {
            informational(`${prefix}: Some notes: ${token.substring(2)}`);
        }
        else {
            (0, output_js_1.badNews)(`${prefix}: An invalid selector token was specified (${token}).`);
        }
    }
}
// ─── ADSP ────────────────────────────────────────────────────────────────────
async function testAdspRecord(domainName, opts) {
    const r = await (0, doh_js_1.dohQuery)(`_adsp._domainkey.${domainName}`, 'TXT', opts);
    const found = (0, doh_js_1.hasAnswer)(r) && r.Status !== 3;
    if (!opts.disableDnssec && found) {
        if (r.AD)
            (0, output_js_1.goodNews)('DKIM ADSP: This DNS lookup is secure.');
        else
            (0, output_js_1.badPractice)('DKIM ADSP: This DNS lookup is insecure. Enable DNSSEC for this domain.');
    }
    if (!found)
        return;
    (0, output_js_1.badPractice)('DKIM ADSP: Author Domain Signing Practices is declared historic and should not be relied on.');
    const adsp = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (adsp === 'dkim=unknown') {
        require('./output.js').informational("DKIM ADSP: This domain's ADSP is unknown; it may sign no, some, most, or all email with DKIM.");
    }
    else if (adsp === 'dkim=all') {
        (0, output_js_1.goodNews)('DKIM ADSP: ADSP says all email from this domain will have a DKIM signature.');
    }
    else if (adsp === 'dkim=discardable') {
        (0, output_js_1.goodNews)('DKIM ADSP: ADSP says all email from this domain will have a DKIM signature, and mail with a missing or bad signature should be discarded.');
    }
    else {
        (0, output_js_1.badNews)(`DKIM ADSP: An invalid ADS practice was specified (${adsp}).`);
    }
}
// ─── DMARC ───────────────────────────────────────────────────────────────────
async function testDmarcRecord(domainName, opts) {
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    const r = await (0, doh_js_1.dohQuery)(`_dmarc.${domainName}`, 'TXT', opts);
    dnssecCheck(r, 'DMARC', opts);
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badNews)('DMARC: Not found!');
        return;
    }
    const raw = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (!raw) {
        (0, output_js_1.badNews)('DMARC: A record exists with no valid data!');
        return;
    }
    let policy = '';
    for (const tokenRaw of raw.split(';')) {
        const token = tokenRaw.trim();
        if (!token)
            continue;
        if (token === 'v=DMARC1') {
            (0, output_js_1.goodNews)('DMARC: This is a DMARC version 1 record.');
        }
        else if (token.startsWith('p=')) {
            policy = token.substring(2);
            if (policy === 'none')
                informational('DMARC: Report but deliver messages that fail DMARC.');
            else if (policy === 'quarantine')
                (0, output_js_1.goodNews)('DMARC: Quarantine messages that fail DMARC.');
            else if (policy === 'reject')
                (0, output_js_1.goodNews)('DMARC: Reject messages that fail DMARC.');
            else
                (0, output_js_1.badNews)(`DMARC: An invalid policy was specified (${policy}).`);
        }
        else if (token.startsWith('sp=')) {
            const sp = token.substring(3);
            if (sp === 'none')
                informational('DMARC: Report but deliver messages from subdomains that fail DMARC.');
            else if (sp === 'quarantine')
                (0, output_js_1.goodNews)('DMARC: Quarantine messages from subdomains that fail DMARC.');
            else if (sp === 'reject')
                (0, output_js_1.goodNews)('DMARC: Reject messages from subdomains that fail DMARC.');
            else
                (0, output_js_1.badNews)(`DMARC: An invalid subdomain policy was specified (${sp}).`);
        }
        else if (token.startsWith('pct=')) {
            const pct = parseInt(token.substring(4), 10);
            if (pct === 100)
                informational(`DMARC: Apply policy to 100% of email that fails DMARC (default).`);
            else if (policy === 'reject')
                informational(`DMARC: Only reject ${pct}% of unaligned email; the rest will be quarantined.`);
            else
                (0, output_js_1.badPractice)(`DMARC: Only quarantine ${pct}% of unaligned email; the rest will be delivered.`);
        }
        else if (token.startsWith('aspf=')) {
            const v = token.substring(5);
            if (v === 's')
                informational('DMARC: SPF alignment is strict.');
            else if (v === 'r')
                informational('DMARC: SPF alignment is relaxed (default).');
            else
                (0, output_js_1.badNews)(`DMARC: An invalid SPF alignment was specified (${v}).`);
        }
        else if (token.startsWith('adkim=')) {
            const v = token.substring(6);
            if (v === 's')
                informational('DMARC: DKIM alignment is strict.');
            else if (v === 'r')
                informational('DMARC: DKIM alignment is relaxed (default).');
            else
                (0, output_js_1.badNews)(`DMARC: An invalid DKIM alignment was specified (${v}).`);
        }
        else if (token.startsWith('rua=')) {
            for (const dest of token.substring(4).split(',')) {
                informational(`DMARC: Aggregate reports will be sent to ${dest.trim()}.`);
            }
        }
        else if (token.startsWith('ruf=')) {
            for (const dest of token.substring(4).split(',')) {
                informational(`DMARC: Forensic reports will be sent to ${dest.trim()} (if supported).`);
            }
        }
        else if (token.startsWith('ri=')) {
            const secs = parseInt(token.substring(3), 10);
            if (secs === 86400)
                informational('DMARC: Aggregate reports should be sent no more than daily (default).');
            else
                informational(`DMARC: Aggregate reports should be sent no more than every ${secs} seconds.`);
        }
        else if (token.startsWith('fo=')) {
            const fo = token.substring(3);
            if (fo === '0')
                informational('DMARC: Generate a forensic report if SPF and DKIM both fail (default).');
            else if (fo === '1')
                informational('DMARC: Generate a forensic report if either SPF or DKIM fail.');
            else if (fo === 'd')
                informational('DMARC: Generate a forensic report if DKIM fails.');
            else if (fo === 's')
                informational('DMARC: Generate a forensic report if SPF fails.');
            else
                (0, output_js_1.badNews)(`DMARC: An invalid failure reporting option was specified (${fo}).`);
        }
        else if (token.startsWith('rf=')) {
            const fmt = token.substring(3);
            if (fmt === 'afrf')
                informational('DMARC: Failure reports in AFRF format (default).');
            else
                (0, output_js_1.badNews)(`DMARC: The reporting format ${fmt} is not an allowed format.`);
        }
        else if (token.length > 0) {
            (0, output_js_1.badNews)(`DMARC: An invalid tag was specified (${token}).`);
        }
    }
}
// ─── BIMI ────────────────────────────────────────────────────────────────────
async function testBimiSelector(domainName, selectorName, opts) {
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    const prefix = `BIMI selector ${selectorName}`;
    const r = await (0, doh_js_1.dohQuery)(`${selectorName}._bimi.${domainName}`, 'TXT', opts);
    dnssecCheck(r, prefix, opts);
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        informational(`${prefix}: Not found!`);
        return;
    }
    const raw = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (!raw) {
        (0, output_js_1.badNews)(`${prefix}: A record exists with no valid data!`);
        return;
    }
    for (const tokenRaw of raw.split(';')) {
        const token = tokenRaw.trim();
        if (!token)
            continue;
        if (token === 'v=BIMI1')
            (0, output_js_1.goodNews)(`${prefix}: This is a BIMI version 1 record.`);
        else if (token.startsWith('a=')) {
            const doc = token.substring(2);
            if (doc)
                (0, output_js_1.goodNews)(`${prefix}: An authority evidence document can be found at ${doc}.`);
            else
                informational(`${prefix}: No authority evidence is available.`);
        }
        else if (token.startsWith('l=')) {
            const loc = token.substring(2);
            if (!loc)
                informational(`${prefix}: This domain does not participate in BIMI.`);
            else if (loc.startsWith('https://'))
                (0, output_js_1.goodNews)(`${prefix}: The brand indicator is at ${loc}.`);
            else
                (0, output_js_1.badNews)(`${prefix}: The brand indicator must be available over HTTPS! (${loc})`);
        }
        else if (token.length > 0) {
            (0, output_js_1.badNews)(`${prefix}: An invalid tag was specified (${token}).`);
        }
    }
}
// ─── MTA-STS ─────────────────────────────────────────────────────────────────
async function testMtaStsPolicy(domainName, opts) {
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    const r = await (0, doh_js_1.dohQuery)(`_mta-sts.${domainName}`, 'TXT', opts);
    dnssecCheck(r, 'MTA-STS Record', opts);
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badNews)('MTA-STS Record: Not found! (Skipping policy test.)');
        return;
    }
    const raw = (0, doh_js_1.answersOfType)(r, 'TXT').map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (!raw) {
        (0, output_js_1.badNews)('MTA-STS Record: A record exists with no valid data!');
        return;
    }
    let validCount = 0;
    for (const tokenRaw of raw.split(';')) {
        const token = tokenRaw.trim();
        if (!token)
            continue;
        if (token.startsWith('v=')) {
            if (token === 'v=STSv1') {
                (0, output_js_1.goodNews)("MTA-STS Record: This domain's STS record is version 1.");
                validCount++;
            }
            else
                (0, output_js_1.badNews)(`MTA-STS Record: Unsupported version (${token.substring(2)}).`);
        }
        else if (token.startsWith('id=')) {
            informational(`MTA-STS Record: The domain's policy tag is ${token.substring(3)}.`);
        }
        else if (token.length > 0) {
            (0, output_js_1.badNews)(`MTA-STS Record: An unknown tag was found: ${token}`);
        }
    }
    if (validCount !== 1) {
        (0, output_js_1.badNews)('MTA-STS Record: We did not find exactly one STS TXT record. MTA-STS is assumed not to be supported!');
        return;
    }
    // Fetch the policy file
    await checkIPVersions(`mta-sts.${domainName}`, opts);
    const policyUrl = `https://mta-sts.${domainName}/.well-known/mta-sts.txt`;
    let policyText;
    let contentType = null;
    try {
        const res = await fetch(policyUrl, {
            headers: { 'User-Agent': 'mail-policy-explainer/1.0.0' },
        });
        contentType = res.headers.get('content-type');
        policyText = await res.text();
        (0, output_js_1.goodNews)(`MTA-STS Policy: Downloaded the policy file from mta-sts.${domainName}.`);
    }
    catch (e) {
        (0, output_js_1.badNews)(`MTA-STS Policy: Could not connect to mta-sts.${domainName}: ${e.message}`);
        return;
    }
    if (!contentType?.match(/^text\/plain(;.*)?$/)) {
        (0, output_js_1.badNews)(`MTA-STS Policy: Wrong content type (${contentType}).`);
    }
    // Check CRLF line endings
    const crlfLines = policyText.split('\r\n');
    const lfLines = policyText.split('\n');
    if (crlfLines.length !== lfLines.length) {
        (0, output_js_1.badNews)('MTA-STS Policy: The policy file does not have the correct CRLF line endings!');
        return;
    }
    for (const line of crlfLines) {
        const l = line.trim();
        if (l.startsWith('version:')) {
            const v = l.split(':')[1]?.trim();
            if (v === 'STSv1')
                (0, output_js_1.goodNews)("MTA-STS Policy: This domain's STS policy is version 1.");
            else
                (0, output_js_1.badNews)(`MTA-STS Policy: Undefined version (${l}).`);
        }
        else if (l.startsWith('mode:')) {
            const mode = l.split(':')[1]?.trim();
            if (mode === 'enforce')
                (0, output_js_1.goodNews)('MTA-STS Policy: This domain enforces MTA-STS. Senders must not deliver mail to hosts that do not offer STARTTLS with a valid, trusted certificate.');
            else if (mode === 'testing')
                informational('MTA-STS Policy: This domain is in testing mode. MTA-STS failures will be reported, but the message will be delivered.');
            else if (mode === 'none')
                (0, output_js_1.badPractice)('MTA-STS Policy: This domain has no active policy.');
            else
                (0, output_js_1.badNews)(`MTA-STS Policy: The unknown mode ${mode} was specified.`);
        }
        else if (l.startsWith('mx:')) {
            const mx = l.split(':')[1]?.trim();
            if (mx?.includes('*'))
                (0, output_js_1.goodNews)(`MTA-STS Policy: MX hosts with STARTTLS and valid certificates matching ${mx}.`);
            else
                (0, output_js_1.goodNews)(`MTA-STS Policy: MX host with STARTTLS and a valid certificate at ${mx}.`);
        }
        else if (l.startsWith('max_age:')) {
            const secs = parseInt(l.split(':')[1]?.trim() ?? '0', 10);
            if (secs > 31557600)
                (0, output_js_1.badPractice)(`MTA-STS Policy: max_age ${secs} exceeds the maximum of 31557600 seconds.`);
            else
                informational(`MTA-STS Policy: This policy should be cached for ${secs} seconds.`);
        }
        else if (l.length > 0) {
            (0, output_js_1.badNews)(`MTA-STS Policy: An unknown key/value pair was specified: ${l}`);
        }
    }
}
// ─── TLSRPT ──────────────────────────────────────────────────────────────────
async function testSmtpTlsReportingPolicy(domainName, opts) {
    const { informational } = await Promise.resolve().then(() => __importStar(require('./output.js')));
    const r = await (0, doh_js_1.dohQuery)(`_smtp._tls.${domainName}`, 'TXT', opts);
    dnssecCheck(r, 'TLSRPT', opts);
    if (!(0, doh_js_1.hasAnswer)(r) || r.Status === 3) {
        (0, output_js_1.badNews)('TLSRPT: SMTP TLS Reporting is not enabled for this domain.');
        return;
    }
    const txts = (0, doh_js_1.answersOfType)(r, 'TXT');
    if (txts.length > 1) {
        (0, output_js_1.badNews)('TLSRPT: More than one DNS record was found. SMTP TLS Reporting must be assumed not to be supported!');
        return;
    }
    const raw = txts.map((a) => a.data.replace(/^"|"$/g, '')).join('');
    if (!raw)
        return;
    let ruas = 0, versions = 0;
    for (const tokenRaw of raw.split(';')) {
        const parts = tokenRaw.split('=');
        const key = parts[0]?.trim();
        const value = parts[1]?.trim() ?? '';
        if (key === 'v') {
            if (value === 'TLSRPTv1') {
                (0, output_js_1.goodNews)('TLSRPT: This is a version 1 policy.');
                versions++;
            }
            else
                (0, output_js_1.badNews)(`TLSRPT: This is an unsupported version (${value})!`);
        }
        else if (key === 'rua') {
            ruas++;
            informational(`TLSRPT: Aggregate information will be sent to: ${value}`);
        }
        else if (key && key.length > 0) {
            (0, output_js_1.badNews)(`TLSRPT: An invalid token was specified (${tokenRaw.trim()}).`);
        }
    }
    if (versions !== 1)
        (0, output_js_1.badNews)(`TLSRPT: The required "v" tag did not appear exactly once. (It appeared ${versions} times.)`);
    if (ruas === 0)
        (0, output_js_1.badNews)('TLSRPT: The required "rua" tag was not found!');
}
// ─── DANE ────────────────────────────────────────────────────────────────────
async function testDaneRecord(domainName, opts) {
    const mxLookup = await (0, doh_js_1.dohQuery)(domainName, 'MX', opts);
    const mxAnswers = (0, doh_js_1.answersOfType)(mxLookup, 'MX');
    let mxServers = [];
    if (mxAnswers.length === 0) {
        mxServers = [{ preference: 0, server: domainName }];
    }
    else {
        for (const ans of mxAnswers) {
            const parts = ans.data.split(/\s+/);
            mxServers.push({ preference: parseInt(parts[0], 10), server: parts[1] ?? '' });
        }
    }
    if (mxServers.length === 1 && mxServers[0].server === '.')
        return; // null MX
    mxServers.sort((a, b) => a.preference - b.preference);
    for (const mx of mxServers) {
        const mxName = mx.server.replace(/\.$/, '');
        const r = await (0, doh_js_1.dohQuery)(`_25._tcp.${mxName}`, 'TLSA', opts);
        const foundDane = (0, doh_js_1.hasAnswer)(r) && r.Status !== 2 && r.Status !== 3;
        if (!foundDane) {
            (0, output_js_1.badNews)(`DANE: DANE records are not present for ${mxName}, TCP port 25.`);
            continue;
        }
        if (r.AD) {
            (0, output_js_1.goodNews)(`DANE: ${mxName}: The DNS lookup is secure.`);
        }
        else {
            (0, output_js_1.badNews)(`DANE: ${mxName}: The DNS lookup is insecure; the DANE records cannot be used! Enable DNSSEC for this domain.`);
            continue;
        }
        for (const ans of (0, doh_js_1.answersOfType)(r, 'TLSA')) {
            const parts = ans.data.split(/\s+/);
            const usage = parseInt(parts[0], 10);
            const selector = parseInt(parts[1], 10);
            const matchType = parseInt(parts[2], 10);
            const certData = parts[3] ?? '';
            const record = `${usage} ${selector} ${matchType} ${certData}`;
            if (![0, 1].includes(selector)) {
                (0, output_js_1.badNews)(`DANE: ${mxName}: Invalid Selector ${selector}!`);
                continue;
            }
            if (![0, 1, 2].includes(matchType)) {
                (0, output_js_1.badNews)(`DANE: ${mxName}: Invalid Matching Type ${matchType}!`);
                continue;
            }
            switch (usage) {
                case 0:
                    (0, output_js_1.badPractice)(`DANE: ${mxName}: Found a PKIX-TA record, not supported for SMTP: ${record} (not checked)`);
                    break;
                case 1:
                    (0, output_js_1.badPractice)(`DANE: ${mxName}: Found a PKIX-EE record, not supported for SMTP: ${record} (not checked)`);
                    break;
                case 2:
                    (0, output_js_1.goodNews)(`DANE: ${mxName}: Found a DANE-TA record: ${record} (not checked)`);
                    break;
                case 3:
                    (0, output_js_1.goodNews)(`DANE: ${mxName}: Found a DANE-EE record: ${record} (not checked)`);
                    break;
                default: (0, output_js_1.badNews)(`DANE: ${mxName}: Unknown Usage ${usage}!`);
            }
        }
    }
}
//# sourceMappingURL=checks.js.map