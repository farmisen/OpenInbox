// DKIM verification against messages signed by an independent implementation (dkimpy, see
// test/fixtures/dkim) and RFC 8463's worked example, plus tampered and forged variants.
import { describe, expect, it } from 'vitest';
import { DKIM_MAX_BYTES, dkimSummary, verifyDkim, type TxtLookup } from '../../src/worker/mail/dkim';
import { txtRecords } from '../../src/worker/lib/doh';
import { useFakeApis } from '../helpers/fake';
import { signDkim } from '../helpers/dkim-sign';
import dns from '../fixtures/dkim/dns.json';
import relaxed from '../fixtures/dkim/relaxed.eml?raw';
import simple from '../fixtures/dkim/simple.eml?raw';
import relaxedSimple from '../fixtures/dkim/relaxed-simple.eml?raw';
import ed25519 from '../fixtures/dkim/ed25519.eml?raw';
import oversigned from '../fixtures/dkim/oversigned.eml?raw';
import length from '../fixtures/dkim/length.eml?raw';
import pkcs1 from '../fixtures/dkim/pkcs1.eml?raw';
import subdomain from '../fixtures/dkim/subdomain.eml?raw';
import sha1 from '../fixtures/dkim/sha1.eml?raw';
import emptyBody from '../fixtures/dkim/empty-body.eml?raw';
import emptyBodySimple from '../fixtures/dkim/empty-body-simple.eml?raw';
import twoSignatures from '../fixtures/dkim/two-signatures.eml?raw';
import thirdParty from '../fixtures/dkim/third-party.eml?raw';
import rfc8463 from '../fixtures/dkim/rfc8463.eml?raw';

const RFC8463_DNS: Record<string, string[]> = {
  'brisbane._domainkey.football.example.com': ['v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='],
  'test._domainkey.football.example.com': [
    'v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB',
  ],
};
const SHORT_KEY = 'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAOsN6HS++aWou6I07Q245do2CtSqsCLt4PApvFfQ5KCJdras8sJ/2okOItgNY/00EtW/Fn6ZVSQ/xIk2plG1twsCAwEAAQ==';

const records = (extra: Record<string, string[]> = {}): Record<string, string[]> => ({ ...(dns as Record<string, string[]>), ...RFC8463_DNS, ...extra });
function lookupFrom(map: Record<string, string[]>, calls: string[] = []): TxtLookup {
  return async (name) => {
    calls.push(name);
    return map[name] ?? [];
  };
}
const bytes = (s: string) => new TextEncoder().encode(s);
const verify = (s: string, map = records()) => verifyDkim(bytes(s), lookupFrom(map));
const statuses = async (s: string, map = records()) => (await verify(s, map)).signatures.map((r) => r.status);

describe('DKIM verification', () => {
  it.each([
    ['relaxed/relaxed', relaxed],
    ['simple/simple', simple],
    ['relaxed/simple', relaxedSimple],
    ['Ed25519', ed25519],
    ['over-signed From and Subject', oversigned],
    ['l= body length', length],
    ['a key published as bare PKCS#1', pkcs1],
    ['a parent domain signing for a subdomain', subdomain],
    ['an empty body (relaxed)', emptyBody],
    ['an empty body (simple)', emptyBodySimple],
  ])('passes %s', async (_, message) => {
    const r = await verify(message);
    expect(r.checked).toBe(true);
    expect(r.signatures).toEqual([{ status: 'pass', domain: 'signer.test', selector: expect.any(String) }]);
    expect(dkimSummary(r)).toBe('pass');
  });

  it("passes both of RFC 8463's example signatures (Ed25519 and RSA)", async () => {
    const r = await verify(rfc8463);
    expect(r.signatures.map((s) => [s.selector, s.status])).toEqual([
      ['brisbane', 'pass'],
      ['test', 'pass'],
    ]);
  });

  it('reads LF-only line endings as CRLF', async () => {
    expect(await statuses(relaxed.replace(/\r\n/g, '\n'))).toEqual(['pass']);
  });

  it('fails when one body character changes', async () => {
    for (const m of [relaxed, simple, ed25519]) {
      const r = await verify(m.replace('Second paragraph', 'Second paragraphs'));
      expect(r.signatures[0]).toMatchObject({ status: 'fail', reason: "body hash doesn't match" });
    }
  });

  it('fails when a signed header changes', async () => {
    for (const m of [relaxed, simple, ed25519]) {
      const r = await verify(m.replace(/^Subject: (.*)$/m, 'Subject: $1!'));
      expect(r.signatures[0]).toMatchObject({ status: 'fail', reason: "signature doesn't verify" });
    }
  });

  it('fails when a second From is added above an over-signed one', async () => {
    const forged = (m: string) => m.replace(/^From: /m, 'From: Boss <ceo@signer.test>\r\nFrom: ');
    // Bottom-up selection signs the lower From, so an added From above is unsigned; the hash of
    // the over-signed message then covers an extra From and fails.
    expect(await statuses(forged(oversigned))).toEqual(['fail']);
    // Without over-signing the added From is simply not covered, so the signature still verifies;
    // DMARC treats a message with two From headers as unaligned.
    expect(await statuses(forged(relaxed))).toEqual(['pass']);
  });

  it('fails when a From is added below the signed one', async () => {
    const forged = relaxed.replace(/^(From: .*)$/m, '$1\r\nFrom: Boss <ceo@signer.test>');
    expect(await statuses(forged)).toEqual(['fail']);
  });

  it('ignores content appended after l=, but says so, and still fails changes inside it', async () => {
    expect((await verify(length)).signatures[0].partial).toBeUndefined();
    expect((await verify(length.replace(/\r\n$/, '\r\nAppended by a list footer.\r\n'))).signatures[0]).toMatchObject({ status: 'pass', partial: true });
    expect(await statuses(length.replace('Hello', 'Jello'))).toEqual(['fail']);
  });

  it('ignores Authentication-Results headers entirely', async () => {
    const forged = relaxed.replace(/^/, 'Authentication-Results: mx.cloudflare.net; dkim=fail; dmarc=fail\r\n');
    expect(await statuses(forged)).toEqual(['pass']);
    const unsigned = 'Authentication-Results: mx.cloudflare.net; dkim=pass header.d=signer.test; dmarc=pass\r\nFrom: a@signer.test\r\n\r\nHi\r\n';
    const r = await verify(unsigned);
    expect(r.signatures).toEqual([]);
    expect(dkimSummary(r)).toBe('none');
  });

  it('rejects rsa-sha1', async () => {
    expect((await verify(sha1)).signatures[0]).toMatchObject({ status: 'fail', reason: 'rsa-sha1 is not accepted' });
  });

  it('gives a permanent failure when the key record is missing or revoked', async () => {
    expect((await verify(relaxed, records({ 'sel2048._domainkey.signer.test': [] }))).signatures[0]).toMatchObject({ status: 'permerror', reason: 'no key record' });
    expect((await verify(relaxed, records({ 'sel2048._domainkey.signer.test': ['v=DKIM1; k=rsa; p='] }))).signatures[0]).toMatchObject({ status: 'permerror', reason: 'key has been revoked' });
  });

  it('gives a permanent failure for a key under 1024 bits or of the wrong type', async () => {
    expect((await verify(relaxed, records({ 'sel2048._domainkey.signer.test': [`v=DKIM1; k=rsa; p=${SHORT_KEY}`] }))).signatures[0]).toMatchObject({
      status: 'permerror',
      reason: 'RSA key is shorter than 1024 bits',
    });
    const edKey = (dns as Record<string, string[]>)['seled._domainkey.signer.test'];
    expect((await verify(relaxed, records({ 'sel2048._domainkey.signer.test': edKey }))).signatures[0].status).toBe('permerror');
  });

  it('gives a temporary failure when the key lookup fails', async () => {
    const r = await verifyDkim(bytes(relaxed), async () => {
      throw new Error('timeout');
    });
    expect(r.signatures[0].status).toBe('temperror');
    expect(dkimSummary(r)).toBe('temperror');
  });

  it('checks every signature: a missing key on one does not hide a pass on another', async () => {
    const r = await verify(twoSignatures);
    expect(r.signatures.map((s) => [s.domain, s.status])).toEqual([
      ['other.test', 'permerror'],
      ['signer.test', 'pass'],
    ]);
    expect(dkimSummary(r)).toBe('pass');
  });

  it("reports the signer's domain, which may differ from the From domain", async () => {
    expect((await verify(thirdParty)).signatures).toEqual([{ status: 'pass', domain: 'esp.test', selector: 'sel2048' }]);
  });

  it('fails expired signatures and ones dated in the future', async () => {
    const t = Number(/t=(\d+)/.exec(relaxed)![1]);
    const expiring = relaxed.replace('DKIM-Signature: v=1;', `DKIM-Signature: v=1; x=${t + 60};`);
    expect((await verifyDkim(bytes(expiring), lookupFrom(records()), t + 61)).signatures[0]).toMatchObject({ status: 'fail', reason: 'signature has expired' });
    expect((await verifyDkim(bytes(relaxed), lookupFrom(records()), t - 3600)).signatures[0]).toMatchObject({ status: 'fail', reason: 'signature is dated in the future' });
    // Small clock differences are tolerated.
    expect((await verifyDkim(bytes(relaxed), lookupFrom(records()), t - 60)).signatures[0].status).toBe('pass');
  });

  it('gives a permanent failure for malformed signatures', async () => {
    const cases = [
      relaxed.replace(/ d=signer\.test;/, ''), // missing d=
      relaxed.replace('v=1;', 'v=2;'),
      relaxed.replace('h=from :', 'h='), // From not signed
      relaxed.replace('a=rsa-sha256', 'a=rsa-sha512'),
      relaxed.replace('DKIM-Signature: v=1;', 'DKIM-Signature: v=1; v=1;'), // duplicate tag
      relaxed.replace('i=@signer.test', 'i=@elsewhere.test'),
    ];
    for (const m of cases) expect((await verify(m)).signatures[0].status).toBe('permerror');
  });

  it('checks at most five signatures, with one key lookup per selector', async () => {
    const sig = relaxed.slice(0, relaxed.indexOf('Received:'));
    const calls: string[] = [];
    const r = await verifyDkim(bytes(sig.repeat(6) + relaxed.slice(sig.length)), lookupFrom(records(), calls));
    expect(r.signatures).toHaveLength(5);
    expect(r.signatures.every((s) => s.status === 'pass')).toBe(true);
    expect(calls).toEqual(['sel2048._domainkey.signer.test']);
  });

  it('skips messages over the size limit without any DNS lookup', async () => {
    const calls: string[] = [];
    const big = relaxed + 'x'.repeat(DKIM_MAX_BYTES);
    const r = await verifyDkim(bytes(big), lookupFrom(records(), calls));
    expect(r).toEqual({ checked: false, signatures: [] });
    expect(dkimSummary(r)).toBeNull();
    expect(calls).toEqual([]);
  });

  it('keeps a header that ends in the byte A0, which is no whitespace', async () => {
    // "à" is C3 A0 in UTF-8, and headers are read byte by byte.
    const s = await signDkim('From: a@signer.test\nSubject: Voilà\n\nHi\n', 'signer.test');
    expect(await statuses(s.message, { [s.keyName]: [s.keyRecord] })).toEqual(['pass']);
  });

  it('holds i= to d= itself when the key says t=s', async () => {
    const record = (dns as Record<string, string[]>)['sel2048._domainkey.signer.test'][0];
    const strict = records({ 'sel2048._domainkey.signer.test': [`${record}; t=y:s`] });
    expect(await statuses(relaxed, strict)).toEqual(['pass']);
    // The key's rule is checked before the signature, which this edit breaks.
    const r = await verify(relaxed.replace('i=@signer.test', 'i=@mail.signer.test'), strict);
    expect(r.signatures[0]).toMatchObject({ status: 'permerror', reason: 'the key only allows i= at d= itself' });
  });

  it('refuses an h= with an absurd number of names before doing any work for it', async () => {
    const calls: string[] = [];
    const r = await verifyDkim(bytes(relaxed.replace('h=from :', `h=from :${' a :'.repeat(50_000)}`)), lookupFrom(records(), calls));
    expect(r.signatures[0]).toMatchObject({ status: 'permerror', reason: 'too many names in h=' });
    expect(calls).toEqual([]);
  });

  it('looks up the keys of several signatures at the same time', async () => {
    const sig = relaxed.slice(0, relaxed.indexOf('Received:'));
    const message = [1, 2, 3].map((n) => sig.replace('s=sel2048', `s=s${n}`)).join('') + relaxed.slice(sig.length);
    let started = 0;
    let release = () => {};
    const allStarted = new Promise<void>((resolve) => (release = resolve));
    const r = await verifyDkim(bytes(message), async () => {
      if (++started === 3) release();
      await allStarted; // never settles if the lookups run one after another
      return [];
    });
    expect(r.signatures.map((s) => s.reason)).toEqual(Array(3).fill('no key record'));
  });

  it('handles long runs of whitespace in linear time', async () => {
    const start = performance.now();
    await verify(relaxed.replace('Second paragraph.', ' '.repeat(400_000) + 'x'));
    expect(performance.now() - start).toBeLessThan(2000);
  });
});

describe('DNS-over-HTTPS TXT lookups', () => {
  const DOH = { DOH_API_BASE: 'https://doh.test/dns-query' };
  it('tells a missing record from a failed lookup', async () => {
    const fake = useFakeApis();
    fake.state.publicTxt['sel._domainkey.a.test'] = ['v=DKIM1; p=abc'];
    fake.state.publicTxtFail.push('sel._domainkey.broken.test');
    expect(await txtRecords(DOH, 'sel._domainkey.a.test')).toEqual(['v=DKIM1; p=abc']);
    expect(await txtRecords(DOH, 'sel._domainkey.none.test')).toEqual([]);
    await expect(txtRecords(DOH, 'sel._domainkey.broken.test')).rejects.toThrow(/status 2/);
  });
});
