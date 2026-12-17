// DKIM verification (RFC 6376, with Ed25519 from RFC 8463) of an inbound message's raw bytes.
// Authentication-Results headers in the message are never read: a sender can write any of them.
//
// Supported: rsa-sha256 and ed25519-sha256; simple and relaxed canonicalization; l=; x= and t=.
// rsa-sha1 and RSA keys under 1024 bits fail. Keys are fetched by a TXT lookup the caller supplies,
// which returns [] for "no record" and throws when the lookup itself fails.
import { Buffer } from 'node:buffer';
import { splitTags } from './tags';

export type DkimStatus = 'pass' | 'fail' | 'permerror' | 'temperror';

export interface DkimSignatureResult {
  status: DkimStatus;
  domain: string | null; // d=, lowercased
  selector: string | null; // s=
  partial?: true; // l= leaves the end of the body unsigned, so anyone could have written it
  reason?: string;
}

// checked is false when the message is over the size limit and nothing was verified.
export interface DkimResult {
  checked: boolean;
  signatures: DkimSignatureResult[];
}

export type TxtLookup = (name: string) => Promise<string[]>;

// Bounds the CPU spent on one message (free plan: 10 ms per invocation, parsing included) and the
// DNS subrequests (one per signature).
export const DKIM_MAX_BYTES = 512 * 1024;
export const DKIM_MAX_SIGNATURES = 5;
const MAX_SIGNED_NAMES = 200; // names in h=; real signers list a few dozen at most
const MIN_RSA_BITS = 1024;
const CLOCK_SKEW = 15 * 60; // seconds of t= in the future still accepted

class DkimError extends Error {
  constructor(
    readonly status: DkimStatus,
    message: string,
  ) {
    super(message);
  }
}
const perm = (reason: string) => new DkimError('permerror', reason);

interface RawHeader {
  name: string; // lowercased
  raw: string; // "Name: value" including folding, without the final line break
}

// Splits the raw message into header fields and body, with every bare LF read as CRLF.
function splitMessage(bytes: Uint8Array): { headers: RawHeader[]; body: Buffer } {
  const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1').replace(/\r?\n/g, '\r\n');
  const sep = text.indexOf('\r\n\r\n');
  const headerText = sep === -1 ? text : text.slice(0, sep + 2);
  const body = Buffer.from(sep === -1 ? '' : text.slice(sep + 4), 'latin1');
  const headers: RawHeader[] = [];
  for (const line of headerText.split('\r\n')) {
    if (!line) continue;
    if ((line[0] === ' ' || line[0] === '\t') && headers.length) {
      headers[headers.length - 1].raw += '\r\n' + line;
      continue;
    }
    const i = line.indexOf(':');
    if (i <= 0) continue;
    headers.push({ name: line.slice(0, i).trim().toLowerCase(), raw: line });
  }
  return { headers, body };
}

// tag=value; tag=value (RFC 6376 3.2). Folding whitespace around names and values is dropped.
function parseTags(text: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const [name, value] of splitTags(text)) {
    if (value === null) throw perm('malformed tag list');
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name)) throw perm('malformed tag name');
    if (tags.has(name)) throw perm(`duplicate tag ${name}`);
    tags.set(name, value.replace(/\r\n/g, ''));
  }
  return tags;
}

const headerValue = (h: RawHeader) => h.raw.slice(h.raw.indexOf(':') + 1);

// Only spaces and tabs count as whitespace: trim() would also drop the byte A0, which ends
// characters such as "à" in raw UTF-8.
function canonHeader(h: RawHeader, relaxed: boolean): string {
  if (!relaxed) return h.raw;
  const value = headerValue(h)
    .replace(/\r\n(?=[ \t])/g, '')
    .replace(/[ \t]+/g, ' ')
    .replace(/^ | $/g, '');
  return `${h.name}:${value}`;
}

// One pass over the bytes (a regex for trailing whitespace backtracks quadratically on long runs).
// Relaxed drops whitespace at line ends and folds runs into one space; both drop empty lines at the
// end and end on CRLF, except that relaxed leaves an empty body empty.
function canonBody(body: Uint8Array, relaxed: boolean): Uint8Array {
  const out = new Uint8Array(body.length + 2);
  let o = 0;
  let space = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (relaxed) {
      if (c === 0x20 || c === 0x09) {
        space = true;
        continue;
      }
      if (c === 0x0d && body[i + 1] === 0x0a) space = false;
      if (space) {
        out[o++] = 0x20;
        space = false;
      }
    }
    out[o++] = c;
  }
  while (o >= 2 && out[o - 2] === 0x0d && out[o - 1] === 0x0a) o -= 2;
  if (o > 0 || !relaxed) {
    out[o++] = 0x0d;
    out[o++] = 0x0a;
  }
  return out.subarray(0, o);
}

function fromBase64(value: string): Uint8Array {
  const clean = value.replace(/[\s]/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw perm('malformed base64');
  return new Uint8Array(Buffer.from(clean, 'base64'));
}

const sha256 = async (data: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// DER length and SPKI wrapping for keys published as a bare PKCS#1 RSAPublicKey.
function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return [0x80 | bytes.length, ...bytes];
}
function pkcs1ToSpki(pkcs1: Uint8Array): Uint8Array {
  const algorithm = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
  const bitString = [0x03, ...derLength(pkcs1.length + 1), 0x00, ...pkcs1];
  const inner = [...algorithm, ...bitString];
  return new Uint8Array([0x30, ...derLength(inner.length), ...inner]);
}

interface PublicKey {
  kind: 'rsa' | 'ed25519';
  key: CryptoKey;
  exactIdentity: boolean; // t=s: i= must be at d= itself, not a subdomain
}

async function importKey(record: Map<string, string>, algorithm: 'rsa' | 'ed25519'): Promise<PublicKey> {
  const version = record.get('v');
  if (version !== undefined && version !== 'DKIM1') throw perm('key record has the wrong version');
  const kind = (record.get('k') ?? 'rsa').toLowerCase();
  if (kind !== algorithm) throw perm(`key type ${kind} doesn't match the signature`);
  const hashes = record.get('h');
  if (hashes !== undefined && !hashes.toLowerCase().split(':').map((s) => s.trim()).includes('sha256')) throw perm("key doesn't allow sha256");
  const services = record.get('s');
  if (services !== undefined && !services.split(':').map((s) => s.trim()).some((s) => s === '*' || s === 'email')) throw perm("key isn't for email");
  const exactIdentity = (record.get('t') ?? '').split(':').some((f) => f.trim() === 's');
  const p = record.get('p');
  if (p === undefined) throw perm('key record has no p=');
  if (!p.replace(/\s/g, '')) throw perm('key has been revoked');
  const der = fromBase64(p);
  if (kind === 'ed25519') {
    if (der.length !== 32) throw perm('malformed Ed25519 key');
    return { kind, key: await crypto.subtle.importKey('raw', der, { name: 'Ed25519' }, false, ['verify']), exactIdentity };
  }
  const rsa = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey('spki', der, rsa, false, ['verify']);
  } catch {
    try {
      key = await crypto.subtle.importKey('spki', pkcs1ToSpki(der), rsa, false, ['verify']);
    } catch {
      throw perm('malformed RSA key');
    }
  }
  if (((key.algorithm as { modulusLength?: number }).modulusLength ?? 0) < MIN_RSA_BITS) throw perm('RSA key is shorter than 1024 bits');
  return { kind, key, exactIdentity };
}

async function fetchKey(lookup: TxtLookup, selector: string, domain: string, algorithm: 'rsa' | 'ed25519'): Promise<PublicKey> {
  let records: string[];
  try {
    records = await lookup(`${selector}._domainkey.${domain}`);
  } catch (e) {
    throw new DkimError('temperror', `key lookup failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  const parsed = records.map((r) => {
    try {
      return parseTags(r);
    } catch {
      return null;
    }
  });
  const record = parsed.find((t) => t?.has('p'));
  if (!record) throw perm('no key record');
  return importKey(record, algorithm);
}

const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SELECTOR = /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/i;

interface BodyHash {
  hash: Uint8Array;
  length: number; // of the whole canonical body
}

// Hashes the body for each canonicalization and l= once, however many signatures ask for it.
// l= past the end of the body hashes all of it; the caller compares it with length.
function bodyHasher(body: Uint8Array): (relaxed: boolean, l: number | undefined) => Promise<BodyHash> {
  const canonical = new Map<boolean, Uint8Array>();
  const hashes = new Map<string, Promise<BodyHash>>();
  return (relaxed, l) => {
    const id = `${relaxed}/${l ?? ''}`;
    let hash = hashes.get(id);
    if (!hash) {
      const bytes = canonical.get(relaxed) ?? canonBody(body, relaxed);
      canonical.set(relaxed, bytes);
      hash = sha256(l === undefined ? bytes : bytes.subarray(0, l)).then((h) => ({ hash: h, length: bytes.length }));
      hashes.set(id, hash);
    }
    return hash;
  };
}

// What the signatures of one message share.
interface MessageContext {
  headers: Map<string, RawHeader[]>; // by lowercased name, top to bottom
  hashBody: ReturnType<typeof bodyHasher>;
  lookup: TxtLookup;
  now: number;
  keys: Map<string, Promise<PublicKey>>;
}

async function verifyOne(sig: RawHeader, m: MessageContext): Promise<DkimSignatureResult> {
  let domain: string | null = null;
  let selector: string | null = null;
  let partial = false;
  try {
    const tags = parseTags(headerValue(sig));
    domain = tags.get('d')?.toLowerCase() ?? null;
    selector = tags.get('s') ?? null;
    for (const t of ['v', 'a', 'b', 'bh', 'd', 'h', 's']) if (!tags.get(t)) throw perm(`missing ${t}=`);
    if (tags.get('v') !== '1') throw perm('unsupported version');
    if (!domain || !DOMAIN.test(domain)) throw perm('malformed d=');
    if (!selector || !SELECTOR.test(selector)) throw perm('malformed s=');

    const a = tags.get('a')!.toLowerCase();
    if (a === 'rsa-sha1') throw new DkimError('fail', 'rsa-sha1 is not accepted');
    if (a !== 'rsa-sha256' && a !== 'ed25519-sha256') throw perm(`unsupported algorithm ${a}`);
    const algorithm = a === 'rsa-sha256' ? 'rsa' : 'ed25519';

    const [hc = 'simple', bc = 'simple', ...extra] = (tags.get('c') ?? 'simple/simple').toLowerCase().split('/');
    if (extra.length || !['simple', 'relaxed'].includes(hc) || !['simple', 'relaxed'].includes(bc)) throw perm('unsupported canonicalization');

    const signed = tags
      .get('h')!
      .split(':')
      .map((n) => n.trim().toLowerCase());
    if (!signed.includes('from')) throw perm("From isn't signed");
    if (signed.length > MAX_SIGNED_NAMES) throw perm('too many names in h=');

    const identity = tags.get('i');
    let idDomain = domain;
    if (identity !== undefined) {
      const at = identity.lastIndexOf('@');
      idDomain = identity.slice(at + 1).toLowerCase();
      if (at === -1 || (idDomain !== domain && !idDomain.endsWith(`.${domain}`))) throw perm('i= is outside d=');
    }

    const t = tags.get('t');
    const x = tags.get('x');
    if (t !== undefined && !/^\d+$/.test(t)) throw perm('malformed t=');
    if (x !== undefined && !/^\d+$/.test(x)) throw perm('malformed x=');
    if (t !== undefined && x !== undefined && Number(x) < Number(t)) throw perm('x= is before t=');
    if (x !== undefined && Number(x) < m.now) throw new DkimError('fail', 'signature has expired');
    if (t !== undefined && Number(t) > m.now + CLOCK_SKEW) throw new DkimError('fail', 'signature is dated in the future');

    const lTag = tags.get('l');
    if (lTag !== undefined && !/^\d+$/.test(lTag)) throw perm('malformed l=');
    const l = lTag === undefined ? undefined : Number(lTag);

    const body = await m.hashBody(bc === 'relaxed', l);
    if (l !== undefined && l > body.length) throw new DkimError('fail', 'l= is longer than the body');
    partial = l !== undefined && l < body.length;
    if (!equalBytes(body.hash, fromBase64(tags.get('bh')!))) throw new DkimError('fail', "body hash doesn't match");

    // Header hash input: each name in h= takes the next instance from the bottom; a name listed
    // more often than it appears adds nothing (over-signing), so a header added later fails.
    const relaxed = hc === 'relaxed';
    const used = new Map<string, number>();
    let data = '';
    for (const name of signed) {
      const instances = m.headers.get(name) ?? [];
      const n = used.get(name) ?? 0;
      used.set(name, n + 1);
      const h = instances[instances.length - 1 - n];
      if (h) data += canonHeader(h, relaxed) + '\r\n';
    }
    // The signature header itself, with b= emptied and no trailing line break.
    const colon = sig.raw.indexOf(':');
    const stripped = sig.raw.slice(0, colon + 1) + sig.raw.slice(colon + 1).replace(/(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*/, '$1$2');
    data += canonHeader({ name: sig.name, raw: stripped }, relaxed);
    const signedBytes = new Uint8Array(Buffer.from(data, 'latin1'));

    const cacheKey = `${selector}._domainkey.${domain}/${algorithm}`;
    let pending = m.keys.get(cacheKey);
    if (!pending) {
      pending = fetchKey(m.lookup, selector, domain, algorithm);
      m.keys.set(cacheKey, pending);
    }
    const key = await pending;
    if (key.exactIdentity && idDomain !== domain) throw perm('the key only allows i= at d= itself');
    const signature = fromBase64(tags.get('b')!);
    const ok =
      key.kind === 'ed25519'
        ? await crypto.subtle.verify({ name: 'Ed25519' }, key.key, signature, await sha256(signedBytes))
        : await crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key.key, signature, signedBytes);
    if (!ok) throw new DkimError('fail', "signature doesn't verify");
    return { status: 'pass', domain, selector, ...(partial && { partial: true as const }) };
  } catch (e) {
    const status = e instanceof DkimError ? e.status : 'permerror';
    return { status, domain, selector, ...(partial && { partial: true as const }), reason: e instanceof Error ? e.message : String(e) };
  }
}

// Verifies up to DKIM_MAX_SIGNATURES signatures, topmost first. They run side by side, so slow key
// lookups don't add up. now is in seconds.
export async function verifyDkim(raw: Uint8Array, lookup: TxtLookup, now = Math.floor(Date.now() / 1000)): Promise<DkimResult> {
  if (raw.byteLength > DKIM_MAX_BYTES) return { checked: false, signatures: [] };
  const { headers: list, body } = splitMessage(raw);
  const headers = new Map<string, RawHeader[]>();
  for (const h of list) {
    const same = headers.get(h.name);
    if (same) same.push(h);
    else headers.set(h.name, [h]);
  }
  const context: MessageContext = { headers, hashBody: bodyHasher(body), lookup, now, keys: new Map() };
  const sigs = (headers.get('dkim-signature') ?? []).slice(0, DKIM_MAX_SIGNATURES);
  return { checked: true, signatures: await Promise.all(sigs.map((sig) => verifyOne(sig, context))) };
}

// One word for the whole message: any pass wins, then a lookup failure, then a failure.
export function dkimSummary(r: DkimResult): DkimStatus | 'none' | null {
  if (!r.checked) return null;
  const s = r.signatures.map((x) => x.status);
  if (s.includes('pass')) return 'pass';
  if (s.includes('temperror')) return 'temperror';
  if (s.length) return s.includes('fail') ? 'fail' : 'permerror';
  return 'none';
}
