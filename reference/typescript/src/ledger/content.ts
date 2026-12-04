import { createHash } from 'node:crypto';

// The bytes of a content item served in a read, and their digests (§6.6). An item's bytes are the
// WTF-8 encoding of the string the item carries after JSON parsing: its `text`, or its `blob` without
// decoding the base64. WTF-8 is UTF-8 for a string that has a UTF-8 encoding and also encodes a lone
// surrogate, so every string has bytes; a surrogate pair is encoded as the code point it forms.

export interface ContentItem {
  uri?: string;
  text?: string;
  blob?: string;
  [key: string]: unknown;
}

export interface ContentEntry {
  hash: string;
  size: number;
}

export function wtf8(value: string): Buffer {
  const bytes: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    let code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code < 0x80) bytes.push(code);
    else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    else if (code < 0x10000) bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    else bytes.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
  }
  return Buffer.from(bytes);
}

export function itemBytes(item: ContentItem): Buffer {
  if (typeof item.text === 'string') return wtf8(item.text);
  if (typeof item.blob === 'string') return wtf8(item.blob);
  throw new Error('a content item carries neither a text nor a blob string');
}

// The `contents` entries of a retrieval outcome for the items served, in order (§6.6).
export function contentEntries(items: readonly ContentItem[]): ContentEntry[] {
  return items.map((item) => {
    const data = itemBytes(item);
    return { hash: `sha256:${createHash('sha256').update(data).digest('hex')}`, size: data.length };
  });
}
