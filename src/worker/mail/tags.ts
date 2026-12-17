// "name=value; name=value" lists, the syntax DKIM signatures, DKIM keys, DMARC and BIMI records share.

// Every part in order, trimmed. A part without "=" has a null value; empty parts are dropped.
export function splitTags(text: string): [name: string, value: string | null][] {
  const out: [string, string | null][] = [];
  for (const part of text.split(';')) {
    const i = part.indexOf('=');
    if (i !== -1) out.push([part.slice(0, i).trim(), part.slice(i + 1).trim()]);
    else if (part.trim()) out.push([part.trim(), null]);
  }
  return out;
}

// A DNS record's tags by lowercased name, forgiving: stray parts are skipped and the first of a
// repeated tag counts.
export function recordTags(record: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const [name, value] of splitTags(record)) {
    const key = name.toLowerCase();
    if (key && value !== null && !tags.has(key)) tags.set(key, value);
  }
  return tags;
}
