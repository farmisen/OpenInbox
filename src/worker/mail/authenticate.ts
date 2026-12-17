// Inbound sender authentication: our own DKIM verification and DMARC alignment. Authentication-
// Results headers in the message are never read, whatever server they name, because a sender can
// write any of them and Cloudflare doesn't always add its own.
//
// Only an aligned DKIM pass (DMARC pass) makes a message trusted (sender logos, the Verified sender
// badge). Authentication sends a message to Spam only when the From domain publishes p=quarantine
// or p=reject and the message has no aligned DKIM pass; a failed DNS lookup never does.
import { dkimSummary, verifyDkim, type TxtLookup } from './dkim';
import { evaluateDmarc, type DmarcPolicy } from './dmarc';

export interface InboundAuth {
  spf: null; // not evaluated: email() doesn't give the Worker the connecting IP
  dkim: string | null; // pass, fail, permerror, temperror or none; null when not checked
  dmarc: string | null; // pass, fail, none or temperror; null when not checked
  policy: DmarcPolicy | null;
  spamReason: string | null;
}

// shownFrom: the address the message will show as its sender.
export async function authenticate(raw: Uint8Array, headerList: [string, string][], shownFrom: string, lookup: TxtLookup): Promise<InboundAuth> {
  const dkim = await verifyDkim(raw, lookup);
  const from = headerList.filter(([name]) => name.toLowerCase() === 'from').map(([, value]) => value);
  const dmarc = await evaluateDmarc(from, dkim, lookup, shownFrom);
  const enforced = dmarc.policy === 'quarantine' || dmarc.policy === 'reject';
  return {
    spf: null,
    dkim: dkimSummary(dkim),
    dmarc: dmarc.result,
    policy: dmarc.policy,
    spamReason: dmarc.result === 'fail' && enforced ? `No valid DKIM signature from the sender's domain, which publishes DMARC p=${dmarc.policy}` : null,
  };
}

export const NOT_CHECKED: InboundAuth = { spf: null, dkim: null, dmarc: null, policy: null, spamReason: null };
