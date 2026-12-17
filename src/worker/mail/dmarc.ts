// DMARC (RFC 7489) from DKIM alone: whether a verified DKIM signature aligns with the From domain,
// and what policy that domain publishes. SPF isn't evaluated: email() doesn't give the Worker the
// connecting IP, so a message passes only through an aligned DKIM signature.
import type { DkimResult, DkimStatus, TxtLookup } from './dkim';
import { domainOf, parseAddressList } from './address';
import { recordTags } from './tags';

// pass: an aligned DKIM pass (whether or not the domain publishes a record).
// fail: no aligned pass, and the domain publishes a policy.
// none: no aligned pass, and no DMARC record.
// temperror: a policy or key lookup failed and the result depends on it.
// null: not checked (the message was over the DKIM size limit).
export type DmarcResult = 'pass' | 'fail' | 'none' | 'temperror';
export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface DmarcEvaluation {
  result: DmarcResult | null;
  policy: DmarcPolicy | null; // the policy that applies to the From domain, when one was found
  domain: string | null; // the From domain, when there is exactly one
}

// The organizational domain, approximated without the public suffix list: the last two labels,
// or three under a country code's common second level (example.co.uk).
export function orgDomain(domain: string): string {
  const labels = domain.split('.');
  const three = labels.length > 2 && /^[a-z]{2}$/.test(labels[labels.length - 1]) && /^(co|com|net|org|ac|gov|edu|ne|or|go)$/.test(labels[labels.length - 2]);
  return labels.slice(three ? -3 : -2).join('.');
}

interface DmarcRecord {
  policy: DmarcPolicy;
  strict: boolean; // adkim=s
  fromOrg: boolean; // published at the organizational domain, not at the From domain itself
}

const POLICIES = new Set(['none', 'quarantine', 'reject']);

// A domain's DMARC record, or null when it has none (none, or more than one, per RFC 7489 6.6.3).
async function dmarcRecord(lookup: TxtLookup, domain: string): Promise<Map<string, string> | null> {
  const found = (await lookup(`_dmarc.${domain}`)).filter((r) => /^v\s*=\s*DMARC1\s*(;|$)/.test(r.trim()));
  return found.length === 1 ? recordTags(found[0]) : null;
}

// The record at the From domain, else at its organizational domain with sp= in place of p=.
async function findPolicy(lookup: TxtLookup, domain: string): Promise<DmarcRecord | null> {
  let t = await dmarcRecord(lookup, domain);
  let fromOrg = false;
  if (!t) {
    const org = orgDomain(domain);
    if (org === domain) return null;
    t = await dmarcRecord(lookup, org);
    fromOrg = true;
    if (!t) return null;
  }
  const p = t.get('p')?.toLowerCase();
  const sp = t.get('sp')?.toLowerCase();
  const chosen = fromOrg && sp && POLICIES.has(sp) ? sp : p;
  // A record without a valid p= is treated as p=none (RFC 7489 6.6.3).
  const policy = (chosen && POLICIES.has(chosen) ? chosen : 'none') as DmarcPolicy;
  return { policy, strict: t.get('adkim')?.toLowerCase() === 's', fromOrg };
}

// Whether one of the signing domains aligns with the From domain. Relaxed mode accepts a parent or a
// subdomain of it, and a sibling (mail.shop.com for news.shop.com) only when the organizational
// domain they share publishes a DMARC record. orgDomain doesn't know every public suffix, and
// without that proof two strangers under one it misses (a.me.uk, b.me.uk) would vouch for each other.
async function aligns(signers: string[], from: string, record: DmarcRecord | null, lookup: TxtLookup): Promise<boolean> {
  if (signers.includes(from)) return true;
  if (record?.strict) return false;
  const org = orgDomain(from);
  const same = signers.filter((d) => orgDomain(d) === org);
  if (same.some((d) => from.endsWith(`.${d}`) || d.endsWith(`.${from}`))) return true;
  return same.length > 0 && !!record && (record.fromOrg || !!(await dmarcRecord(lookup, org)));
}

const STRICTNESS: DmarcPolicy[] = ['none', 'quarantine', 'reject'];

// fromHeaders: the value of every From header in the message, in order. shownFrom: the address the
// reader sees as the sender. It is the envelope sender when there is no usable From header, and then
// its domain's policy still applies, though nothing can align with it.
export async function evaluateDmarc(fromHeaders: string[], dkim: DkimResult, lookup: TxtLookup, shownFrom = ''): Promise<DmarcEvaluation> {
  if (!dkim.checked) return { result: null, policy: null, domain: null };
  const addresses = fromHeaders.flatMap((v) => parseAddressList(v)).map((a) => a.address);
  const domains = [...new Set([shownFrom, ...addresses].filter((a) => a.includes('@')).map(domainOf).filter(Boolean))];
  if (!domains.length) return { result: 'none', policy: null, domain: null };
  const single = fromHeaders.length === 1 && addresses.length === 1 && domains.length === 1 ? domains[0] : null;

  // Several From addresses never align. Each of their domains is looked up, and the strictest
  // policy applies, so a forged From added beside a signed one can't escape its domain's policy,
  // nor can one beside a domain whose DNS fails.
  const lookups = await Promise.allSettled(domains.slice(0, 3).map((d) => findPolicy(lookup, d)));
  const failed = lookups.some((r) => r.status === 'rejected');
  const found = lookups.flatMap((r) => (r.status === 'fulfilled' && r.value ? [r.value] : []));
  const policy = found.length ? found.reduce((a, b) => (STRICTNESS.indexOf(b.policy) > STRICTNESS.indexOf(a.policy) ? b : a)).policy : null;

  if (single) {
    // A signature that leaves the end of the body unsigned (l=) vouches for nothing: anyone can
    // replace what the reader sees.
    const signers = (status: DkimStatus) => dkim.signatures.flatMap((s) => (s.status === status && s.domain && !s.partial ? [s.domain] : []));
    const passing = signers('pass');
    // An exact match aligns under either adkim mode, so it doesn't need the record.
    if (failed) return { result: passing.includes(single) ? 'pass' : 'temperror', policy, domain: single };
    try {
      if (await aligns(passing, single, found[0] ?? null, lookup)) return { result: 'pass', policy, domain: single };
      // A signature that would have aligned, had its key been readable, isn't a failure.
      if (await aligns(signers('temperror'), single, found[0] ?? null, lookup)) return { result: 'temperror', policy, domain: single };
    } catch {
      return { result: 'temperror', policy, domain: single };
    }
  } else if (failed && (policy === null || policy === 'none')) {
    return { result: 'temperror', policy, domain: null };
  }
  return { result: policy ? 'fail' : 'none', policy, domain: single };
}
