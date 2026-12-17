// Signs test messages with DKIM (rsa-sha256, relaxed/relaxed). Integration tests publish the key in
// the fake DNS with dkimSign; e2e tests publish it through the mock server (test/e2e/signed.ts).
// Interoperability with real signers is covered by the dkimpy-signed fixtures in test/fixtures/dkim.
import { Buffer } from 'node:buffer';
import type { FakeState } from '../mock/fake-apis';

const SIGNED = ['from', 'to', 'subject', 'date', 'message-id'];
let keyPair: Promise<CryptoKeyPair> | null = null;

const b64 = (data: ArrayBuffer | Uint8Array) => Buffer.from(data instanceof Uint8Array ? data : new Uint8Array(data)).toString('base64');

function key(): Promise<CryptoKeyPair> {
  keyPair ??= crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
  return keyPair;
}

const relaxedHeader = (name: string, value: string) => `${name.toLowerCase()}:${value.replace(/\r?\n(?=[ \t])/g, '').replace(/[ \t]+/g, ' ').trim()}`;

function relaxedBody(body: string): string {
  const lines = body.split('\r\n').map((l) => l.replace(/[ \t]+/g, ' ').replace(/ $/, ''));
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.length ? lines.join('\r\n') + '\r\n' : '';
}

export interface Signed {
  message: string; // with a DKIM-Signature for the domain on top; LF line endings become CRLF
  keyName: string; // where the key's TXT record belongs
  keyRecord: string;
}

// length signs only that many bytes of the canonical body (l=).
export async function signDkim(eml: string, domain: string, { selector = 'test', length }: { selector?: string; length?: number } = {}): Promise<Signed> {
  const pair = await key();
  const message = eml.replace(/\r?\n/g, '\r\n');
  const sep = message.indexOf('\r\n\r\n');
  const headers = message
    .slice(0, sep)
    .split(/\r\n(?![ \t])/)
    .map((h) => [h.slice(0, h.indexOf(':')), h.slice(h.indexOf(':') + 1)] as [string, string]);
  const body = new TextEncoder().encode(relaxedBody(message.slice(sep + 4)));
  const bh = b64(await crypto.subtle.digest('SHA-256', body.slice(0, length)));
  const names = SIGNED.filter((n) => headers.some(([h]) => h.toLowerCase() === n));
  const sigValue = ` v=1; a=rsa-sha256; c=relaxed/relaxed; d=${domain}; s=${selector}; t=${Math.floor(Date.now() / 1000)}; ${length === undefined ? '' : `l=${length}; `}h=${names.join(':')}; bh=${bh}; b=`;
  let data = '';
  for (const n of names) {
    const [name, value] = headers.filter(([h]) => h.toLowerCase() === n).pop()!;
    data += relaxedHeader(name, value) + '\r\n';
  }
  data += relaxedHeader('DKIM-Signature', sigValue);
  const b = b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(data)));
  return {
    message: `DKIM-Signature:${sigValue}${b}\r\n${message}`,
    keyName: `${selector}._domainkey.${domain}`,
    keyRecord: `v=DKIM1; k=rsa; p=${b64((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer)}`,
  };
}

// Signs and publishes the key in the fake DNS, so the message passes our own verification.
export async function dkimSign(fake: { state: FakeState }, eml: string, domain: string, options?: { selector?: string; length?: number }): Promise<string> {
  const s = await signDkim(eml, domain, options);
  fake.state.publicTxt[s.keyName] = [s.keyRecord];
  return s.message;
}
