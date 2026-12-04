"""The bytes of a content item served in a read, and their digests (§6.6).

An item's bytes are the WTF-8 encoding of the string the item carries after JSON parsing: its `text`, or its
`blob` without decoding the base64. WTF-8 is UTF-8 for a string that has a UTF-8 encoding and also encodes a
lone surrogate, so every string has bytes; a surrogate pair is encoded as the code point it forms.
"""

import hashlib


def wtf8(value: str) -> bytes:
    """Encode a string as WTF-8.

    Args:
        value: The string, which may hold lone surrogates and surrogate pairs as separate code points.

    Returns:
        The WTF-8 bytes: every pair joined into the code point it forms, every lone surrogate encoded as UTF-8
        would encode the code point.
    """
    joined = value.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
    return joined.encode('utf-8', 'surrogatepass')


def item_bytes(item: dict) -> bytes:
    """Return the bytes of one `resources/read` content item (§6.6).

    Raises:
        ValueError: The item carries neither a `text` nor a `blob` string.
    """
    for field in ('text', 'blob'):
        value = item.get(field)
        if isinstance(value, str):
            return wtf8(value)
    raise ValueError('a content item carries neither a text nor a blob string')


def content_entries(items: list[dict]) -> list[dict]:
    """Return the `contents` entries of a retrieval outcome for the items served, in order (§6.6)."""
    entries = []
    for item in items:
        data = item_bytes(item)
        entries.append({'hash': 'sha256:' + hashlib.sha256(data).hexdigest(), 'size': len(data)})
    return entries
