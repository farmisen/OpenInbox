# /// script
# requires-python = ">=3.10"
# dependencies = ["dkimpy==1.1.8", "pynacl", "cryptography"]
# ///
"""Signs the DKIM fixtures with dkimpy, an implementation independent of src/worker/mail/dkim.ts.

    uv run test/fixtures/dkim/generate.py [output directory]

Writes every .eml here except rfc8463.eml (the example in RFC 8463, appendix A) and dns.json, the keys'
TXT records. Each run makes new keys and doesn't keep the private halves, so it replaces all of them
together. By default it writes next to this file. Nothing in the app or its tests runs this script.
"""

import base64
import json
import sys
from pathlib import Path

import dkim
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from nacl.signing import SigningKey

out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_pem = rsa_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption())
spki = rsa_key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
pkcs1 = rsa_key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.PKCS1)
ed_key = SigningKey.generate()
ed_seed = base64.b64encode(bytes(ed_key))

HEADERS = [b"from", b"to", b"subject", b"date", b"message-id", b"mime-version", b"content-type"]
# Whitespace runs, a tab, trailing whitespace and empty lines at the end, for canonicalization.
BODY = b"Hello  there,\t \r\n\r\nThis line   has runs of    spaces and a tab\there.  \r\nSecond paragraph.\r\n\r\n\r\n\r\n"


def message(subject: str, sender: str = "Sender <alice@signer.test>", body: bytes = BODY) -> bytes:
    head = [
        "Received: from mx.example.net by mx.cloudflare.net",
        f"From: {sender}",
        "To: Owner <owner@example.com>",
        f"Subject: {subject}",
        "Date: Wed, 16 Dec 2026 10:00:00 +0000",
        f"Message-ID: <{subject.replace(' ', '-')}@signer.test>",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
    ]
    return "\r\n".join(head).encode() + b"\r\n\r\n" + body


def sign(msg: bytes, c: str = "relaxed/relaxed", d: str = "signer.test", s: str = "sel2048", a: str = "rsa-sha256", headers: list[bytes] = HEADERS, length: bool = False) -> bytes:
    key = ed_seed if a.startswith("ed25519") else rsa_pem
    canon = tuple(part.encode() for part in c.split("/"))
    return dkim.sign(msg, s.encode(), d.encode(), key, canonicalize=canon, signature_algorithm=a.encode(), include_headers=headers, length=length) + msg


fixtures = {
    "relaxed": sign(message("Relaxed relaxed")),
    "simple": sign(message("Simple simple"), c="simple/simple"),
    "relaxed-simple": sign(message("Relaxed simple"), c="relaxed/simple"),
    "ed25519": sign(message("Ed25519 signed"), s="seled", a="ed25519-sha256"),
    "oversigned": sign(message("Over signed"), headers=[*HEADERS, b"from", b"subject"]),
    "length": sign(message("Body length"), length=True),
    "pkcs1": sign(message("Bare PKCS1 key"), s="selpkcs1"),
    "subdomain": sign(message("Parent domain signs", sender="Sender <news@mail.signer.test>")),
    "sha1": sign(message("Old sha1"), a="rsa-sha1"),
    "empty-body": sign(message("Empty body", body=b"")),
    "empty-body-simple": sign(message("Empty body simple", body=b""), c="simple/simple"),
    "third-party": sign(message("Third party"), d="esp.test"),
    # The upper signature's key is never published.
    "two-signatures": sign(sign(message("Two signatures")), d="other.test", s="gone"),
}
for name, eml in fixtures.items():
    (out / f"{name}.eml").write_bytes(eml)


def rsa_record(der: bytes) -> list[str]:
    return [f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"]


dns = {
    "sel2048._domainkey.signer.test": rsa_record(spki),
    "selpkcs1._domainkey.signer.test": rsa_record(pkcs1),
    "seled._domainkey.signer.test": [f"v=DKIM1; k=ed25519; p={base64.b64encode(bytes(ed_key.verify_key)).decode()}"],
    "sel2048._domainkey.esp.test": rsa_record(spki),
}
(out / "dns.json").write_text(json.dumps(dns, indent=2) + "\n")
