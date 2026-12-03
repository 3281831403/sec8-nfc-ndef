"""NDEF TLV framing, record headers, chunk rules, text decoding and tag state.

The tag dump starts with a zero filled padding byte, then exactly one NDEF TLV
whose length uses the one byte form below 255 and the three byte big endian form
above it, then a terminator.  A record header carries the short record, chunk and
id flags; the text record status byte splits the language code from the text and
chooses UTF-8 or UTF-16.  ``evaluate`` runs tlv, record, chunk, text, tag and
settle in that order.
"""

from __future__ import annotations

TNF_EMPTY = 0
TNF_WELL_KNOWN = 1
TNF_MEDIA = 2
TNF_URI = 3
TNF_EXTERNAL = 4
TNF_UNKNOWN = 5
TNF_UNCHANGED = 6
TNFS = (0, 1, 2, 3, 4, 5, 6)
MAX_LANG = 63
STATES = ("idle", "selected", "reading", "writing", "halted")
EVENTS = ("select", "read", "write", "halt")
TERMINAL = ("halted",)
_TRANSITIONS = {
    ("idle", "select"): "selected",
    ("selected", "read"): "reading",
    ("selected", "write"): "writing",
    ("selected", "halt"): "halted",
    ("reading", "read"): "reading",
    ("reading", "halt"): "halted",
    ("writing", "write"): "writing",
    ("writing", "halt"): "halted",
}
_NEED_STATE = {"read": "selected"}
_HEX = set("0123456789abcdef")
_ERROR = "invalid ndef input"


def _hex(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    if not value or len(value) % 2 or not set(value) <= _HEX:
        raise ValueError(_ERROR)
    return value


def parse_tlv(text):
    """Return the single NDEF payload; length forms and terminator are strict."""
    value = _hex(text)
    data = bytes.fromhex(value)
    index = 0
    while index < len(data) and data[index] == 0x00:
        index += 1
    if index >= len(data) or data[index] != 0x03:
        raise ValueError(_ERROR)
    index += 1
    if index >= len(data):
        raise ValueError(_ERROR)
    first = data[index]
    index += 1
    if first == 0xFF:
        if index + 2 > len(data):
            raise ValueError(_ERROR)
        length = int.from_bytes(data[index:index + 2], "big")
        index += 2
    else:
        length = first
    if length < 1 or index + length > len(data):
        raise ValueError(_ERROR)
    payload = data[index:index + length]
    index += length
    if index >= len(data) or data[index] != 0xFE:
        raise ValueError(_ERROR)
    index += 1
    while index < len(data):
        if data[index] != 0x00:
            raise ValueError(_ERROR)
        index += 1
    return {"ndef": payload.hex(), "length": length}


def parse_record(text):
    """Return a record dictionary; flag combinations and ranges are enforced."""
    value = _hex(text)
    data = bytes.fromhex(value)
    if len(data) < 2:
        raise ValueError(_ERROR)
    header = data[0]
    cf = (header >> 5) & 1
    sr = (header >> 4) & 1
    il = (header >> 3) & 1
    tnf = header & 0x07
    if tnf not in TNFS:
        raise ValueError(_ERROR)
    type_len = data[1]
    index = 2
    if sr:
        if index + 1 > len(data):
            raise ValueError(_ERROR)
        payload_len = data[index]
        index += 1
    else:
        if index + 4 > len(data):
            raise ValueError(_ERROR)
        payload_len = int.from_bytes(data[index:index + 4], "big")
        index += 4
    if il:
        if index + 1 > len(data):
            raise ValueError(_ERROR)
        id_len = data[index]
        index += 1
    else:
        id_len = 0
    if index + type_len + id_len + payload_len > len(data):
        raise ValueError(_ERROR)
    record_type = data[index:index + type_len]
    index += type_len
    identifier = data[index:index + id_len]
    index += id_len
    payload = data[index:index + payload_len]
    index += payload_len
    if index != len(data):
        raise ValueError(_ERROR)
    if tnf == TNF_EMPTY and (type_len or payload_len or id_len):
        raise ValueError(_ERROR)
    return {
        "tnf": tnf,
        "type": record_type.decode("ascii", "replace"),
        "payload": payload.hex(),
        "id": identifier.hex(),
        "chunked": bool(cf),
    }


def decode_text(payload_hex):
    """Split a text record into language code and text."""
    value = _hex(payload_hex)
    data = bytes.fromhex(value)
    if not data:
        raise ValueError(_ERROR)
    status = data[0]
    lang_len = status & 0x3F
    if lang_len > MAX_LANG:
        raise ValueError(_ERROR)
    if 1 + lang_len > len(data):
        raise ValueError(_ERROR)
    language = data[1:1 + lang_len]
    if not all(0x20 <= byte <= 0x7E for byte in language):
        raise ValueError(_ERROR)
    body = data[1 + lang_len:]
    if status & 0x80:
        text = body.decode("utf-16-be")
    else:
        text = body.decode("utf-8")
    return {"lang": language.decode("ascii"), "text": text}


def check_chunks(records):
    """Validate the message begin, chunk and end flags across records."""
    if not records:
        raise ValueError(_ERROR)
    total = len(records)
    for tnf, record_type, _, _ in records:
        if tnf not in TNFS or not isinstance(record_type, str):
            raise ValueError(_ERROR)
    ends = [index for index, item in enumerate(records) if item[3]]
    if ends != [total - 1]:
        raise ValueError(_ERROR)
    for index in range(total - 1):
        tnf, record_type, chunked, _ = records[index]
        next_tnf, next_type, _, _ = records[index + 1]
        if chunked and (next_tnf != tnf or next_type != record_type):
            raise ValueError(_ERROR)
    return True


def tag_state(state, event):
    """Return the successor tag state; halted is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the six ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "tlv",
        "reason": "bad_tlv",
        "tnf": None,
        "text": None,
        "lang": None,
        "state": None,
    }
    try:
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    try:
        tlv = parse_tlv(text)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "record"
    result["reason"] = "bad_record"
    try:
        record = parse_record(tlv["ndef"])
    except (ValueError, KeyError, TypeError):
        return result
    result["tnf"] = record["tnf"]
    result["stage"] = "chunk"
    result["reason"] = "bad_chunk"
    try:
        check_chunks(ctx["records"])
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "text"
    result["reason"] = "not_text"
    if record["tnf"] != TNF_WELL_KNOWN or record["type"] != "T":
        return result
    try:
        decoded = decode_text(record["payload"])
    except (ValueError, KeyError, TypeError):
        return result
    result["text"] = decoded["text"]
    result["lang"] = decoded["lang"]
    result["stage"] = "tag"
    result["reason"] = "event_mismatch"
    if _NEED_STATE.get(event) != state:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = tag_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result