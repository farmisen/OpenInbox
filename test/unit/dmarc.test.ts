// DMARC from DKIM alone: alignment of verified signatures with the From domain, and the policy the
// From domain publishes (directly, or at its organizational domain through sp=).
import { describe, expect, it } from 'vitest';
import { verifyDkim, type DkimResult, type DkimStatus, type TxtLookup } from '../../src/worker/mail/dkim';
import { evaluateDmarc } from '../../src/worker/mail/dmarc';
import dns from '../fixtures/dkim/dns.json';
import relaxed from '../fixtures/dkim/relaxed.eml?raw';
import subdomain from '../fixtures/dkim/subdomain.eml?raw';
import thirdParty from '../fixtures/dkim/third-party.eml?raw';

const lookupFrom =
  (map: Record<string, string[]>, calls: string[] = []): TxtLookup =>
  async (name) => {
    calls.push(name);
    return map[name] ?? [];
  };
const failing: TxtLookup = async () => {
  throw new Error('SERVFAIL');
};
const sigs = (...list: [string, DkimStatus][]): DkimResult => ({ checked: true, signatures: list.map(([domain, status]) => ({ status, domain, selector: 's' })) });
const fromOf = (eml: string) => [...eml.matchAll(/^From: (.*)$/gm)].map((m) => m[1]);

describe('DMARC alignment and policy', () => {
  it('passes a message signed by its own From domain, with or without a DMARC record', async () => {
    const dkim = await verifyDkim(new TextEncoder().encode(relaxed), lookupFrom(dns as Record<string, string[]>));
    expect(await evaluateDmarc(fromOf(relaxed), dkim, lookupFrom({ '_dmarc.signer.test': ['v=DMARC1; p=reject'] }))).toEqual({ result: 'pass', policy: 'reject', domain: 'signer.test' });
    expect(await evaluateDmarc(fromOf(relaxed), dkim, lookupFrom({}))).toEqual({ result: 'pass', policy: null, domain: 'signer.test' });
  });

  it('aligns a parent-domain signature in relaxed mode only', async () => {
    const dkim = await verifyDkim(new TextEncoder().encode(subdomain), lookupFrom(dns as Record<string, string[]>));
    expect(dkim.signatures[0]).toMatchObject({ status: 'pass', domain: 'signer.test' });
    const from = fromOf(subdomain);
    expect((await evaluateDmarc(from, dkim, lookupFrom({ '_dmarc.signer.test': ['v=DMARC1; p=quarantine'] }))).result).toBe('pass');
    expect(await evaluateDmarc(from, dkim, lookupFrom({ '_dmarc.signer.test': ['v=DMARC1; p=quarantine; adkim=s'] }))).toEqual({ result: 'fail', policy: 'quarantine', domain: 'mail.signer.test' });
  });

  it('fails a message signed only by an unrelated domain when the From domain has a policy', async () => {
    const dkim = await verifyDkim(new TextEncoder().encode(thirdParty), lookupFrom(dns as Record<string, string[]>));
    expect(dkim.signatures[0]).toMatchObject({ status: 'pass', domain: 'esp.test' });
    expect(await evaluateDmarc(fromOf(thirdParty), dkim, lookupFrom({ '_dmarc.signer.test': ['v=DMARC1; p=reject'] }))).toEqual({ result: 'fail', policy: 'reject', domain: 'signer.test' });
  });

  it('reports none when nothing aligns and there is no record', async () => {
    expect(await evaluateDmarc(['a@nobody.test'], sigs(['esp.test', 'pass']), lookupFrom({}))).toEqual({ result: 'none', policy: null, domain: 'nobody.test' });
    expect((await evaluateDmarc(['a@nobody.test'], sigs(), lookupFrom({}))).result).toBe('none');
  });

  it('ignores failed signatures, even from the From domain', async () => {
    const r = await evaluateDmarc(['a@shop.test'], sigs(['shop.test', 'fail'], ['shop.test', 'permerror']), lookupFrom({ '_dmarc.shop.test': ['v=DMARC1; p=reject'] }));
    expect(r.result).toBe('fail');
  });

  it("uses the organizational domain's record, with sp= for subdomains", async () => {
    const map = { '_dmarc.shop.test': ['v=DMARC1; p=none; sp=reject'] };
    expect((await evaluateDmarc(['a@mail.shop.test'], sigs(), lookupFrom(map))).policy).toBe('reject');
    expect((await evaluateDmarc(['a@shop.test'], sigs(), lookupFrom(map))).policy).toBe('none');
    // The From domain's own record wins over the organizational domain's.
    expect((await evaluateDmarc(['a@mail.shop.test'], sigs(), lookupFrom({ ...map, '_dmarc.mail.shop.test': ['v=DMARC1; p=quarantine'] }))).policy).toBe('quarantine');
  });

  it('treats several DMARC records, or none valid, as no record, and a bad p= as none', async () => {
    expect((await evaluateDmarc(['a@two.test'], sigs(), lookupFrom({ '_dmarc.two.test': ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] }))).result).toBe('none');
    expect((await evaluateDmarc(['a@spf.test'], sigs(), lookupFrom({ '_dmarc.spf.test': ['v=spf1 -all'] }))).result).toBe('none');
    expect((await evaluateDmarc(['a@odd.test'], sigs(), lookupFrom({ '_dmarc.odd.test': ['v=DMARC1; p=bogus'] })))).toEqual({ result: 'fail', policy: 'none', domain: 'odd.test' });
  });

  it('gives a temporary failure when the lookup fails, unless the signer matches the From domain exactly', async () => {
    expect(await evaluateDmarc(['a@shop.test'], sigs(['esp.test', 'pass']), failing)).toEqual({ result: 'temperror', policy: null, domain: 'shop.test' });
    expect((await evaluateDmarc(['a@mail.shop.test'], sigs(['shop.test', 'pass']), failing)).result).toBe('temperror');
    expect((await evaluateDmarc(['a@shop.test'], sigs(['shop.test', 'pass']), failing)).result).toBe('pass');
  });

  it('gives a temporary failure when the key of a signature that would align could not be read', async () => {
    const map = { '_dmarc.shop.test': ['v=DMARC1; p=reject'], '_dmarc.strict.test': ['v=DMARC1; p=reject; adkim=s'] };
    const result = async (from: string, ...list: [string, DkimStatus][]) => (await evaluateDmarc([from], sigs(...list), lookupFrom(map))).result;
    expect(await result('a@shop.test', ['shop.test', 'temperror'])).toBe('temperror');
    expect(await result('a@mail.shop.test', ['shop.test', 'temperror'])).toBe('temperror');
    // Another signature still decides, and one that couldn't align changes nothing.
    expect(await result('a@shop.test', ['shop.test', 'temperror'], ['shop.test', 'pass'])).toBe('pass');
    expect(await result('a@shop.test', ['esp.test', 'temperror'])).toBe('fail');
    expect(await result('a@mail.strict.test', ['strict.test', 'temperror'])).toBe('fail');
  });

  it('aligns sibling subdomains only when the domain above them publishes a record', async () => {
    const sibling = (map: Record<string, string[]>) => evaluateDmarc(['a@news.shop.test'], sigs(['mail.shop.test', 'pass']), lookupFrom(map));
    const own = { '_dmarc.news.shop.test': ['v=DMARC1; p=reject'] };
    expect((await sibling({ '_dmarc.shop.test': ['v=DMARC1; p=reject'] })).result).toBe('pass');
    expect((await sibling({ ...own, '_dmarc.shop.test': ['v=DMARC1; p=none'] })).result).toBe('pass');
    expect((await sibling({})).result).toBe('none');
    // me.uk is a public suffix orgDomain doesn't know: strangers there don't vouch for each other.
    expect(await evaluateDmarc(['a@victim.me.uk'], sigs(['evil.me.uk', 'pass']), lookupFrom({ '_dmarc.victim.me.uk': ['v=DMARC1; p=reject'] }))).toEqual({
      result: 'fail',
      policy: 'reject',
      domain: 'victim.me.uk',
    });
  });

  it('does not count a signature that leaves part of the body unsigned', async () => {
    const partial: DkimResult = { checked: true, signatures: [{ status: 'pass', domain: 'shop.test', selector: 's', partial: true }] };
    expect((await evaluateDmarc(['a@shop.test'], partial, lookupFrom({ '_dmarc.shop.test': ['v=DMARC1; p=reject'] }))).result).toBe('fail');
    expect((await evaluateDmarc(['a@shop.test'], partial, lookupFrom({}))).result).toBe('none');
  });

  it("applies a domain's policy even when the lookup for another From domain fails", async () => {
    const lookup = (victim: string[]): TxtLookup => async (name) => {
      if (name.endsWith('evil.test')) throw new Error('SERVFAIL');
      return name === '_dmarc.victim.test' ? victim : [];
    };
    const from = ['ceo@victim.test, x@evil.test'];
    expect(await evaluateDmarc(from, sigs(), lookup(['v=DMARC1; p=reject']))).toEqual({ result: 'fail', policy: 'reject', domain: null });
    expect((await evaluateDmarc(from, sigs(), lookup([]))).result).toBe('temperror');
  });

  it('applies the policy of the sender shown when there is no From address, without aligning', async () => {
    const lookup = lookupFrom({ '_dmarc.victim.test': ['v=DMARC1; p=reject'] });
    expect(await evaluateDmarc([], sigs(['victim.test', 'pass']), lookup, 'ceo@victim.test')).toEqual({ result: 'fail', policy: 'reject', domain: null });
    expect((await evaluateDmarc(['not an address'], sigs(), lookup, 'ceo@victim.test')).result).toBe('fail');
  });

  it("never aligns several From addresses, and applies the strictest of their domains' policies", async () => {
    const map = { '_dmarc.victim.test': ['v=DMARC1; p=reject'], '_dmarc.signer.test': ['v=DMARC1; p=none'] };
    const signed = sigs(['signer.test', 'pass']);
    expect(await evaluateDmarc(['Boss <ceo@victim.test>', 'alice@signer.test'], signed, lookupFrom(map))).toEqual({ result: 'fail', policy: 'reject', domain: null });
    expect((await evaluateDmarc(['ceo@victim.test, alice@signer.test'], signed, lookupFrom(map))).result).toBe('fail');
  });

  it('reports none for a message with no From address', async () => {
    expect(await evaluateDmarc([], sigs(['signer.test', 'pass']), lookupFrom({}))).toEqual({ result: 'none', policy: null, domain: null });
  });

  it('looks nothing up for a message that was not checked', async () => {
    const calls: string[] = [];
    expect(await evaluateDmarc(['a@shop.test'], { checked: false, signatures: [] }, lookupFrom({}, calls))).toEqual({ result: null, policy: null, domain: null });
    expect(calls).toEqual([]);
  });
});
