import io
import json
import struct
import zlib

from PIL import Image

from art50 import provenance as p
from art50.generate import generate_image, generate_text


def _insert_png_chunk(data: bytes) -> bytes:
    """Add a harmless tEXt chunk before IEND, i.e. edit the file after signing."""
    body = b"Comment\x00edited after signing"
    chunk = struct.pack(">I", len(body)) + b"tEXt" + body + struct.pack(">I", zlib.crc32(b"tEXt" + body))
    idx = data.rfind(b"IEND") - 4
    return data[:idx] + chunk + data[idx:]


def test_mark_and_verify_image():
    png, pid = p.mark_image(generate_image("verify me"))
    rep = p.verify_image(png, "out.png").as_dict()
    c, w = rep["c2pa"], rep["watermark"]
    assert c["present"] and c["signature_valid"] and c["content_unchanged"]
    assert c["declares_ai_generated"]
    assert not c["signer_trusted"] and c["only_problem_is_untrusted_test_cert"]
    assert c["watermark_payload_id"] == f"{pid:06x}"
    assert w["found"] and w["payload_id"] == f"{pid:06x}"
    assert any("matches the id recorded" in line for line in rep["summary"])


def test_edit_after_signing_is_detected():
    png, _ = p.mark_image(generate_image("tamper"))
    rep = p.verify_image(_insert_png_chunk(png)).as_dict()
    assert rep["c2pa"]["present"]
    assert not rep["c2pa"]["content_unchanged"]


def test_stripped_metadata_still_has_watermark():
    png, pid = p.mark_image(generate_image("strip"))
    buf = io.BytesIO()
    Image.open(io.BytesIO(png)).convert("RGB").save(buf, "JPEG", quality=85)
    rep = p.verify_image(buf.getvalue()).as_dict()
    assert rep["c2pa"]["present"] is False
    assert rep["watermark"]["found"] and rep["watermark"]["payload_id"] == f"{pid:06x}"


def test_plain_image_has_nothing():
    buf = io.BytesIO()
    generate_image("plain").save(buf, "PNG")
    rep = p.verify_image(buf.getvalue()).as_dict()
    assert not rep["c2pa"]["present"] and not rep["watermark"]["found"]


def test_not_an_image():
    rep = p.verify_image(b"hello").as_dict()
    assert rep["mime"] is None


def test_text_sidecar():
    text = generate_text("what does article 50 require?")
    side = json.loads(json.dumps(p.mark_text(text)))  # survives JSON round trip
    ok = p.verify_text(text, side)
    assert ok["signature_valid"] and ok["content_unchanged"] and ok["signed_by_demo_test_ca"]
    assert ok["declares_ai_generated"] and not ok["signer_trusted"]

    edited = p.verify_text(text + " (edited)", side)
    assert edited["signature_valid"] and not edited["content_unchanged"]

    side["claim"]["digital_source_type"] = "human"
    forged = p.verify_text(text, side)
    assert not forged["signature_valid"]


def test_text_sidecar_garbage():
    assert p.verify_text("x", {"nope": 1})["signature_valid"] is False
