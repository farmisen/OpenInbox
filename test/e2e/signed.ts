// Signs a message for its sender's domain and publishes the key in the mock server's DNS, so the app
// shows a verified sender.
import { signDkim } from '../helpers/dkim-sign';

const MOCK = 'http://127.0.0.1:8790';

export async function signed(raw: string, domain: string): Promise<string> {
  const s = await signDkim(raw, domain);
  const res = await fetch(`${MOCK}/__mock/txt`, { method: 'POST', body: JSON.stringify({ name: s.keyName, records: [s.keyRecord] }) });
  if (!res.ok) throw new Error(`The mock server didn't take the DKIM key (${res.status}). Restart it if it predates /__mock/txt.`);
  return s.message;
}
