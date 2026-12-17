// TXT lookups over DNS-over-HTTPS (Cloudflare's public resolver; DOH_API_BASE points tests and dev
// at the fake in test/mock/fake-apis.ts). A name that doesn't exist (NXDOMAIN) or has no TXT records
// gives an empty list; anything else that isn't an answer (HTTP error, SERVFAIL, timeout) throws, so
// callers can tell "no record" from "couldn't look".
import type { Env } from '../env';
import { unquoteTxt } from '../cloudflare/spf';

const DOH = 'https://cloudflare-dns.com/dns-query';
const NOERROR = 0;
const NXDOMAIN = 3;
const TXT = 16;

export async function txtRecords(env: Pick<Env, 'DOH_API_BASE'>, name: string): Promise<string[]> {
  const res = await fetch(`${env.DOH_API_BASE || DOH}?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`DNS lookup for ${name} failed (${res.status})`);
  const r = await res.json<{ Status?: number; Answer?: { type: number; data: string }[] }>();
  if (r.Status !== NOERROR && r.Status !== NXDOMAIN) throw new Error(`DNS lookup for ${name} failed (status ${r.Status})`);
  return (r.Answer ?? []).filter((a) => a.type === TXT).map((a) => unquoteTxt(a.data));
}
