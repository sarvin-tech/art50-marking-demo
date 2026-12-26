# Art. 50 Marking Demo

A small, working, open-source reference for the **technical** side of
Article 50 of the EU AI Act (Regulation (EU) 2024/1689):

1. **Chatbot disclosure**: the user is told they are talking to an AI system
   before the first message, and every reply carries a visible, screen-reader
   friendly "AI-generated" label (Art. 50(1)).
2. **Signed provenance on generated images**: a real
   [C2PA](https://c2pa.org) manifest, made with the open-source
   [`c2pa-python`](https://github.com/contentauth/c2pa-python) library. It
   declares the image AI-generated (IPTC digital source type
   `trainedAlgorithmicMedia`) and is cryptographically signed (Art. 50(2):
   machine-readable marking).
3. **Signed provenance on generated text**: a *C2PA-style* signed JSON record
   (ES256) that binds the exact reply text by SHA-256. This is clearly **not**
   a C2PA manifest; see limits below.
4. **Invisible image watermark**: a light DWT + DCT watermark written with
   numpy and PyWavelets. Its id is also written into the C2PA manifest, so
   the two marks point at each other and the image can still be recognised
   after its metadata is stripped.
5. **Verify page**: upload an image (or paste a text reply plus its record)
   and get a plain-language report of every mark found.

**Live demo:** <https://art50-marking-demo.vercel.app/>

> **Test certificate only.** Everything is signed with a public test
> certificate derived from fixed seeds in `art50/certs.py`. Anyone can
> reproduce it, so a valid signature here shows the marking works, not who
> made a file. The verifier says so in every report.
>
> **No AI model inside.** Outputs come from a tiny stand-in generator
> (`art50/generate.py`). In a real product that is where the model or API
> call sits; everything after it is the marking layer.

## What the verifier checks

| Check | Image | Text |
|---|---|---|
| Provenance record present | C2PA manifest in the file | signed JSON record |
| Signature valid | yes (c2pa-rs validation) | yes (ES256) |
| Content unchanged since signing | yes (C2PA data hash) | yes (SHA-256 of the text) |
| Declares AI-generated | IPTC `trainedAlgorithmicMedia` | same value in the record |
| Signer trusted | no: test certificate | no: test certificate |
| Invisible watermark | yes, with id cross-check | n/a (see limits) |

Measured in the test suite: the watermark changes pixels by at most 3/255
(PSNR above 45 dB), survives PNG round trips and JPEG re-encoding at quality
75 and 90, and is not found in unmarked images.

## Limits (read these)

- **Text watermarking needs control of the model.** Robust text watermarks
  work by steering the model's token sampling, so they are only possible when
  you run the model yourself (open-weights models). A product that calls a
  hosted model through an API cannot watermark the text; it can only attach
  signed metadata and show the disclosure. This demo does exactly that for
  text, and says so.
- **Metadata is easy to strip.** Screenshots, re-encoding and most upload
  pipelines drop C2PA manifests. That is why images also get a watermark.
- **The demo watermark is teaching-grade.** It does not survive heavy crops,
  rotation, resizing, strong JPEG (quality ≤ 50) or a deliberate attack. A
  production build should use a vetted, benchmarked watermark and test it
  against the client's real pipeline.
- **Real signing needs a real certificate.** For production, the product
  owner buys a signing certificate from a certificate authority and keeps the
  key in a KMS or HSM. That cost is theirs; it is not included here.
- **Audio and video** are not covered by this demo.
- **Not legal advice.** This shows one way to implement the technical
  measures. Whether a product is in scope, which exceptions apply and what
  else is required is a legal question for a qualified adviser.

## Run it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
uvicorn api.index:app --reload   # then open http://127.0.0.1:8000
```

## API

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/health` | | status |
| POST | `/api/chat` | `{"message": "..."}` | reply, label, disclosure, signed record |
| POST | `/api/generate-image` | `{"prompt": "..."}` | base64 PNG with watermark + C2PA manifest |
| POST | `/api/verify/image` | multipart `file` (≤ 4 MB) | report |
| POST | `/api/verify/text` | `{"text": "...", "sidecar": {...}}` | report |

Uploaded files are processed in memory and never stored.

## Layout

```
art50/certs.py        public TEST CA + signer (deterministic, not trusted)
art50/watermark.py    DWT + DCT + QIM image watermark (embed / detect)
art50/provenance.py   C2PA signing + reading for images; signed text record
art50/generate.py     stand-in generator (no model)
api/index.py          FastAPI app (Vercel Python function)
public/index.html     demo UI: disclosure, marking, verify
tests/                pytest suite (runs in CI)
```

## Need this in your product?

ASAMENTIS builds the marking and disclosure layer into AI products as a
fixed-price service, including white-label delivery for AI-compliance
consultants: <https://asamentis.com/eu-ai-act-article-50-marking/>

## License

MIT
