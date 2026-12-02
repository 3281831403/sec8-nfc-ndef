"""Public smoke tests for NDEF TLV and record handling."""

from __future__ import annotations

import pytest

from ndef import (
    check_chunks,
    decode_text,
    evaluate,
    parse_record,
    parse_tlv,
    tag_state,
)


def rec(tnf=1, rtype="T", payload_hex="", cf=0, me=1, sr=1, id_hex=""):
    type_hex = rtype.encode("ascii").hex()
    if sr:
        length_hex = bytes([len(payload_hex) // 2]).hex()
    else:
        length_hex = (len(payload_hex) // 2).to_bytes(4, "big").hex()
    if id_hex:
        id_len_hex = bytes([len(id_hex) // 2]).hex()
        il = 1
    else:
        id_len_hex = ""
        il = 0
    header = (me << 6) | (cf << 5) | (sr << 4) | (il << 3) | tnf
    return bytes([header, len(type_hex) // 2]).hex() + length_hex + id_len_hex + type_hex + id_hex + payload_hex


def tlv(payload_hex, pad=0):
    size = len(payload_hex) // 2
    if size < 255:
        length_hex = bytes([size]).hex()
    else:
        length_hex = "ff" + size.to_bytes(2, "big").hex()
    return "00" * pad + "03" + length_hex + payload_hex + "fe"


def text_payload(text, lang="en", utf16=False):
    status = (0x80 if utf16 else 0) | len(lang)
    body = text.encode("utf-16-be" if utf16 else "utf-8").hex()
    return bytes([status]).hex() + lang.encode("ascii").hex() + body


CTX = {"records": [(1, "T", 0, True)], "state": "selected", "event": "read"}


def test_tlv_framing_and_length_forms() -> None:
    small = parse_tlv(tlv(rec(payload_hex=text_payload("hi"))))
    assert small["ndef"] == rec(payload_hex=text_payload("hi"))
    assert parse_tlv("0000" + tlv("00", pad=2))["length"] == 1
    large = rec(payload_hex="41" * 300, sr=0)
    assert parse_tlv(tlv(large))["length"] == len(bytes.fromhex(large))
    with pytest.raises(ValueError):
        parse_tlv("03" + "01" + "00")
    with pytest.raises(ValueError):
        parse_tlv("04" + "0100fe")
    with pytest.raises(ValueError):
        parse_tlv("0301")


def test_record_header_flags() -> None:
    record = parse_record(rec(payload_hex="41" * 300, sr=0))
    assert len(record["payload"]) == 600
    assert record["tnf"] == 1
    assert record["type"] == "T"
    assert record["chunked"] is False
    with_id = parse_record(rec(payload_hex="41", id_hex="0a0b"))
    assert with_id["id"] == "0a0b"
    assert with_id["payload"] == "41"
    assert parse_record(rec(tnf=0, rtype="", payload_hex="", sr=1))["tnf"] == 0
    with pytest.raises(ValueError):
        parse_record(rec(tnf=7, rtype="T", payload_hex="41"))
    with pytest.raises(ValueError):
        parse_record(rec(payload_hex="41") + "00")


def test_text_record_decoding() -> None:
    assert decode_text(text_payload("hello")) == {"lang": "en", "text": "hello"}
    assert decode_text(text_payload("h\u00e9llo", lang="fr")) == {"lang": "fr", "text": "h\u00e9llo"}
    assert decode_text(text_payload("\u4f60\u597d", lang="zh", utf16=True)) == {
        "lang": "zh", "text": "\u4f60\u597d",
    }
    with pytest.raises(ValueError):
        decode_text("")
    with pytest.raises(ValueError):
        decode_text("0264ff")


def test_chunk_rules_and_tag_state() -> None:
    assert check_chunks([(1, "T", 1, False), (1, "T", 0, True)]) is True
    assert check_chunks([(1, "T", 0, True)]) is True
    with pytest.raises(ValueError):
        check_chunks([])
    with pytest.raises(ValueError):
        check_chunks([(1, "T", 0, True), (1, "T", 0, True)])
    with pytest.raises(ValueError):
        check_chunks([(1, "T", 0, False)])
    with pytest.raises(ValueError):
        check_chunks([(1, "T", 1, False), (2, "T", 0, True)])
    assert tag_state("idle", "select") == "selected"
    assert tag_state("selected", "read") == "reading"
    assert tag_state("writing", "halt") == "halted"
    with pytest.raises(ValueError):
        tag_state("halted", "select")
    with pytest.raises(ValueError):
        tag_state("reading", "write")


def test_pipeline_reads_a_text_record() -> None:
    record = rec(payload_hex=text_payload("hi"))
    assert evaluate(tlv(record), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "tnf": 1,
        "text": "hi",
        "lang": "en",
        "state": "reading",
    }
    url = rec(tnf=3, rtype="U", payload_hex="046578616d706c65")
    assert evaluate(tlv(url), CTX) == {
        "verdict": "none",
        "stage": "text",
        "reason": "not_text",
        "tnf": 3,
        "text": None,
        "lang": None,
        "state": "selected",
    }
    double_end = evaluate(tlv(record), dict(CTX, records=[(1, "T", 0, True), (1, "T", 0, True)]))
    assert (double_end["stage"], double_end["reason"], double_end["state"]) == (
        "chunk", "bad_chunk", "selected"
    )