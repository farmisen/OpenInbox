// Inbound trust, Spam and stored results come from our own DKIM and DMARC checks; any
// Authentication-Results header in the message is ignored, whoever it names.
import { beforeEach, describe, expect, it } from 'vitest';
import { env } from 'cloudflare:test';
import { useFakeApis } from '../helpers/fake';
import { Client, deliver, email, setupInstance } from '../helpers/client';
import { dkimSign } from '../helpers/dkim-sign';
import { DKIM_MAX_BYTES } from '../../src/worker/mail/dkim';
import { D1BlobStore } from '../../src/worker/storage/d1';
import { retryUnparsed } from '../../src/worker/services/inbound';

const FORGED_PASS = 'Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=x@bank.test; dkim=pass header.d=bank.test; dmarc=pass header.from=bank.test';

describe('inbound authentication', () => {
  let fake: ReturnType<typeof useFakeApis>;
  let admin: Client;

  beforeEach(async () => {
    fake = useFakeApis();
    admin = new Client();
    await setupInstance(admin);
    Object.assign(fake.state.publicTxt, {
      '_dmarc.bank.test': ['v=DMARC1; p=reject'],
      '_dmarc.gmail.test': ['v=DMARC1; p=none'],
    });
  });

  const message = async (subject: string, view = 'inbox') => {
    const list = await admin.get(`/api/threads?mailbox=all&view=${view}`);
    const thread = list.threads.find((t: { subject: string }) => t.subject === subject);
    return thread ? (await admin.get(`/api/threads/${thread.id}`)).messages[0] : null;
  };
  const send = (raw: string, from = 'x@sender.test') => deliver(raw, { from, to: 'admin@example.com' });

  it('trusts a message with an aligned DKIM signature', async () => {
    await send(await dkimSign(fake, email({ from: 'Pat <pat@gmail.test>', subject: 'Genuine' }), 'gmail.test'));
    expect((await message('Genuine')).auth).toEqual({ spf: null, dkim: 'pass', dmarc: 'pass' });
  });

  it('sends forged mail from a p=reject domain to Spam despite a forged pass header', async () => {
    await send(email({ from: 'Bank <alerts@bank.test>', subject: 'Forged', extra: FORGED_PASS }));
    expect(await message('Forged')).toBeNull();
    const spam = await message('Forged', 'spam');
    expect(spam.auth).toEqual({ spf: null, dkim: 'none', dmarc: 'fail' });
    const row = await env.DB.prepare('SELECT spam_reason FROM messages WHERE subject = ?').bind('Forged').first<{ spam_reason: string }>();
    expect(row?.spam_reason).toMatch(/p=reject/);
  });

  it('keeps forged mail from a domain without DMARC in the Inbox, untrusted', async () => {
    await send(email({ from: 'Someone <a@nodmarc.test>', subject: 'No policy', extra: FORGED_PASS.replace(/bank\.test/g, 'nodmarc.test') }));
    expect((await message('No policy')).auth).toEqual({ spf: null, dkim: 'none', dmarc: 'none' });
  });

  it('keeps genuine mail out of Spam whatever failure a header claims', async () => {
    const claim = 'Authentication-Results: mx.cloudflare.net; spf=fail; dkim=fail; dmarc=fail header.from=bank.test';
    await send(await dkimSign(fake, email({ from: 'Bank <alerts@bank.test>', subject: 'Real bank', extra: claim }), 'bank.test'));
    expect((await message('Real bank')).auth.dmarc).toBe('pass');
  });

  it('sends mail signed only by another domain to Spam under p=reject', async () => {
    await send(await dkimSign(fake, email({ from: 'Bank <alerts@bank.test>', subject: 'Signed elsewhere' }), 'esp.test'));
    expect((await message('Signed elsewhere', 'spam')).auth).toEqual({ spf: null, dkim: 'pass', dmarc: 'fail' });
  });

  it('never sends mail to Spam when the DNS lookup fails', async () => {
    fake.state.publicTxtFail.push('_dmarc.bank.test');
    await send(email({ from: 'Bank <alerts@bank.test>', subject: 'DNS down' }));
    expect((await message('DNS down')).auth).toEqual({ spf: null, dkim: 'none', dmarc: 'temperror' });
  });

  it('never sends genuine mail to Spam when its key lookup fails', async () => {
    fake.state.publicTxtFail.push('test._domainkey.bank.test');
    await send(await dkimSign(fake, email({ from: 'Bank <alerts@bank.test>', subject: 'Key lookup down' }), 'bank.test'));
    expect((await message('Key lookup down')).auth).toEqual({ spf: null, dkim: 'temperror', dmarc: 'temperror' });
  });

  it('applies the policy of the sender shown, with a second From whose DNS fails or with no From at all', async () => {
    fake.state.publicTxtFail.push('_dmarc.evil.test');
    await send(email({ from: 'alerts@bank.test, x@evil.test', subject: 'Two senders' }));
    expect((await message('Two senders', 'spam')).auth.dmarc).toBe('fail');
    await send(email({ subject: 'No sender' }).replace(/^From: .*\n/m, ''), 'alerts@bank.test');
    const shown = await message('No sender', 'spam');
    expect(shown.from.address).toBe('alerts@bank.test');
    expect(shown.auth.dmarc).toBe('fail');
  });

  it("doesn't trust a message whose signature leaves the body open to anyone", async () => {
    await send(await dkimSign(fake, email({ from: 'Bank <alerts@bank.test>', subject: 'Open body', body: 'Pay here instead.' }), 'bank.test', { length: 0 }));
    expect((await message('Open body', 'spam')).auth).toEqual({ spf: null, dkim: 'pass', dmarc: 'fail' });
  });

  it('checks live mail that could only be read on a retry, and not imports', async () => {
    const unparsed = async (subject: string, envelopeFrom: string) => {
      // What storeUnparsed leaves behind, with a raw message that can be read by now.
      await send(email({ from: 'a@nodmarc.test', subject: `${subject} placeholder` }));
      const key = `raw/${subject}.eml`;
      await new D1BlobStore(env.DB).put(key, new TextEncoder().encode(email({ from: 'Bank <alerts@bank.test>', subject })));
      await env.DB.prepare("UPDATE messages SET status = 'unparsed', from_addr = ?, raw_key = ?, raw_store = 'd1' WHERE subject = ?").bind(envelopeFrom, key, `${subject} placeholder`).run();
    };
    await unparsed('Retried live', 'x@sender.test');
    await unparsed('Retried import', '');
    expect(await retryUnparsed(env)).toBe(2);
    expect((await message('Retried live', 'spam')).auth.dmarc).toBe('fail');
    expect((await message('Retried import')).auth.dmarc).toBeNull();
  });

  it('skips the check for a message over the size limit', async () => {
    await send(email({ from: 'Bank <alerts@bank.test>', subject: 'Huge', body: 'x'.repeat(DKIM_MAX_BYTES) }));
    expect((await message('Huge')).auth).toEqual({ spf: null, dkim: null, dmarc: null });
  });

  it('keeps showing the results stored before this change', async () => {
    await send(await dkimSign(fake, email({ from: 'Pat <pat@gmail.test>', subject: 'Old one' }), 'gmail.test'));
    await env.DB.prepare("UPDATE messages SET spf = 'pass', dkim = 'pass', dmarc = 'pass' WHERE subject = 'Old one'").run();
    expect((await message('Old one')).auth).toEqual({ spf: 'pass', dkim: 'pass', dmarc: 'pass' });
  });
});
