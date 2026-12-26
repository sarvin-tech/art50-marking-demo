"""Provenance marking and verification.

* Images: a real C2PA manifest (open-source ``c2pa-python``), signed with the
  demo's PUBLIC TEST certificate, plus the invisible watermark from
  ``watermark.py``. The manifest records the IPTC digital source type
  ``trainedAlgorithmicMedia`` and the watermark id, so the two marks point at
  each other.
* Text: C2PA has no mature way to embed a manifest in plain text yet, so the
  demo issues a *C2PA-style* signed sidecar (JSON, ES256, same test
  certificate) that binds the exact text by SHA-256. It is labelled as such
  and is NOT a C2PA manifest. It proves "this exact text was issued by this
  key"; it does not survive edits and it is not a watermark.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

import c2pa
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from . import watermark
from .certs import public_key_fingerprint, test_credentials

__version__ = "0.1.0"
GENERATOR = {"name": "art50-marking-demo", "version": __version__}
AI_SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
WATERMARK_ASSERTION = "org.art50demo.watermark"
TEXT_SPEC = "art50demo.text-provenance.v1"
TEXT_SPEC_NOTE = "C2PA-style signed sidecar for text. Not a C2PA manifest. Test certificate, not trusted."

_MIME = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}


def _signer() -> c2pa.Signer:
    cr = test_credentials()
    info = c2pa.C2paSignerInfo(c2pa.C2paSigningAlg.ES256, cr.chain_pem, cr.signer_key_pem, None)
    return c2pa.Signer.from_info(info)


def new_payload_id() -> int:
    return secrets.randbits(24)


# --------------------------------------------------------------------------- images


def mark_image(image: Image.Image, title: str = "ai-output.png", payload_id: int | None = None) -> tuple[bytes, int]:
    """Watermark ``image``, then attach a signed C2PA manifest. Returns (png_bytes, payload_id)."""
    payload_id = new_payload_id() if payload_id is None else payload_id
    marked = watermark.embed(image, payload_id)
    raw = io.BytesIO()
    marked.save(raw, "PNG")

    manifest = {
        "claim_generator_info": [GENERATOR],
        "title": title,
        "format": "image/png",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": AI_SOURCE_TYPE,
                            "softwareAgent": {"name": GENERATOR["name"], "version": __version__},
                        }
                    ]
                },
            },
            {
                "label": WATERMARK_ASSERTION,
                "data": {
                    "algorithm": watermark.ALGORITHM,
                    "payload_id": f"{payload_id:06x}",
                    "note": "Demo soft-binding link between the C2PA manifest and the invisible watermark.",
                },
            },
        ],
    }
    out = io.BytesIO()
    with c2pa.Builder(manifest) as builder, _signer() as signer:
        builder.sign(signer, "image/png", io.BytesIO(raw.getvalue()), out)
    return out.getvalue(), payload_id


def _codes(results: dict | None, kind: str) -> list[str]:
    if not results:
        return []
    active = results.get("activeManifest") or {}
    return [item.get("code", "") for item in active.get(kind, [])]


def read_c2pa(data: bytes, mime: str) -> dict[str, Any]:
    try:
        reader = c2pa.Reader(mime, io.BytesIO(data))
    except Exception as exc:  # no manifest, or unsupported/corrupt file
        msg = str(exc)
        return {"present": False, "detail": msg[:200]}
    with reader:
        manifest = reader.get_active_manifest() or {}
        results = reader.get_validation_results() or {}
        state = reader.get_validation_state()

    success, failure = _codes(results, "success"), _codes(results, "failure")
    assertions = {a.get("label"): a.get("data") for a in manifest.get("assertions", [])}
    actions = (assertions.get("c2pa.actions.v2") or assertions.get("c2pa.actions") or {}).get("actions", [])
    source_types = sorted({a.get("digitalSourceType") for a in actions if a.get("digitalSourceType")})
    wm_assertion = assertions.get(WATERMARK_ASSERTION) or {}
    sig = manifest.get("signature_info") or {}

    signature_ok = "claimSignature.validated" in success
    content_ok = not any(c.startswith(("assertion.dataHash.mismatch", "assertion.boxesHash.mismatch")) for c in failure)
    untrusted_only = set(failure) <= {"signingCredential.untrusted"}
    return {
        "present": True,
        "validation_state": state,
        "signature_valid": signature_ok,
        "content_unchanged": content_ok and signature_ok,
        "signer_trusted": "signingCredential.untrusted" not in failure and signature_ok,
        "only_problem_is_untrusted_test_cert": signature_ok and untrusted_only and bool(failure),
        "signer": sig.get("common_name"),
        "issuer": sig.get("issuer"),
        "declares_ai_generated": AI_SOURCE_TYPE in source_types,
        "digital_source_types": source_types,
        "claim_generator": manifest.get("claim_generator_info"),
        "watermark_payload_id": wm_assertion.get("payload_id"),
        "failures": failure,
    }


@dataclass
class ImageReport:
    filename: str
    mime: str | None
    c2pa: dict[str, Any] = field(default_factory=dict)
    watermark: dict[str, Any] = field(default_factory=dict)
    summary: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": "image",
            "filename": self.filename,
            "mime": self.mime,
            "c2pa": self.c2pa,
            "watermark": self.watermark,
            "summary": self.summary,
        }


def verify_image(data: bytes, filename: str = "upload") -> ImageReport:
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        return ImageReport(filename, None, summary=["Not a readable image (PNG, JPEG or WebP)."])
    mime = _MIME.get(img.format or "")
    report = ImageReport(filename, mime)
    report.c2pa = read_c2pa(data, mime) if mime else {"present": False, "detail": "format not supported"}
    report.watermark = watermark.detect(img).as_dict()

    s = report.summary
    c, w = report.c2pa, report.watermark
    if c.get("present"):
        if c["signature_valid"] and c["content_unchanged"]:
            s.append("C2PA manifest found; signature checks out and the pixels match what was signed.")
        else:
            s.append("C2PA manifest found but it does NOT validate (file changed after signing, or bad signature).")
        if c.get("only_problem_is_untrusted_test_cert"):
            s.append("Signer is the demo's public TEST certificate, so it is not trusted. A production setup uses a CA-issued certificate.")
        if c.get("declares_ai_generated"):
            s.append("Manifest declares the content as AI-generated (IPTC trainedAlgorithmicMedia).")
    else:
        s.append("No C2PA manifest found (never signed, or metadata stripped).")
    if w["found"]:
        if w["payload_intact"]:
            s.append(f"Invisible watermark found (id {w['payload_id']}).")
        else:
            s.append("Invisible watermark found, but the id is too damaged to read.")
        if c.get("watermark_payload_id") and w.get("payload_id"):
            same = c["watermark_payload_id"] == w["payload_id"]
            s.append("Watermark id matches the id recorded in the manifest." if same else "Watermark id does NOT match the manifest.")
    else:
        s.append("No invisible watermark from this demo found.")
    return report


# --------------------------------------------------------------------------- text


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def mark_text(text: str) -> dict[str, Any]:
    cr = test_credentials()
    claim = {
        "spec": TEXT_SPEC,
        "note": TEXT_SPEC_NOTE,
        "claim_generator": GENERATOR,
        "created": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "digital_source_type": AI_SOURCE_TYPE,
        "disclosure": "This text was generated by an AI system.",
        "content_hash": {"alg": "sha256", "value": _sha256(text), "encoding": "utf-8"},
    }
    sig = cr.signer_key.sign(_canonical(claim), ec.ECDSA(hashes.SHA256()))
    return {
        "claim": claim,
        "signature": {
            "alg": "ES256",
            "value": base64.b64encode(sig).decode(),
            "cert_chain_pem": cr.chain_pem.decode(),
        },
    }


def verify_text(text: str, sidecar: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"kind": "text", "summary": []}
    s = out["summary"]
    try:
        claim = sidecar["claim"]
        sig = base64.b64decode(sidecar["signature"]["value"])
        certs = x509.load_pem_x509_certificates(sidecar["signature"]["cert_chain_pem"].encode())
    except Exception:
        out.update(signature_valid=False, content_unchanged=False)
        s.append("Sidecar is not in the expected format.")
        return out

    signer_cert = certs[0]
    try:
        signer_cert.public_key().verify(sig, _canonical(claim), ec.ECDSA(hashes.SHA256()))
        sig_ok = True
    except (InvalidSignature, ValueError, TypeError):
        sig_ok = False

    ca_fp = test_credentials().ca_public_fingerprint
    chain_is_demo = False
    if len(certs) > 1:
        try:
            certs[1].public_key().verify(
                signer_cert.signature, signer_cert.tbs_certificate_bytes, ec.ECDSA(signer_cert.signature_hash_algorithm)
            )
            chain_is_demo = public_key_fingerprint(certs[1].public_key()) == ca_fp
        except Exception:
            chain_is_demo = False

    content_ok = sig_ok and claim.get("content_hash", {}).get("value") == _sha256(text)
    out.update(
        spec=claim.get("spec"),
        signature_valid=sig_ok,
        content_unchanged=content_ok,
        signed_by_demo_test_ca=chain_is_demo,
        signer_trusted=False,
        declares_ai_generated=claim.get("digital_source_type") == AI_SOURCE_TYPE,
        created=claim.get("created"),
    )
    if not sig_ok:
        s.append("Signature does NOT verify: the sidecar was altered or forged.")
    elif not content_ok:
        s.append("Signature is valid, but the text differs from what was signed (edited after signing).")
    else:
        s.append("Signature valid and the text is exactly what was signed.")
    if sig_ok and chain_is_demo:
        s.append("Signed with the demo's public TEST certificate (not trusted; anyone can reproduce it).")
    if out["declares_ai_generated"]:
        s.append("Sidecar declares the text as AI-generated.")
    s.append("Text has no watermark in this demo: robust text watermarking needs control of the model's generation step.")
    return out
