"""HTTP API for the demo (FastAPI). Runs as one Vercel Python function or locally:

    uvicorn api.index:app --reload
"""

from __future__ import annotations

import base64
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, File, HTTPException, UploadFile  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from art50 import __version__  # noqa: E402
from art50.generate import generate_image, generate_text  # noqa: E402
from art50.provenance import mark_image, mark_text, verify_image, verify_text  # noqa: E402

MAX_UPLOAD = 4 * 1024 * 1024  # Vercel request bodies are capped at 4.5 MB
DISCLOSURE = (
    "You are chatting with an AI system, not a person. Answers are generated automatically "
    "and are marked as AI-generated."
)

app = FastAPI(title="Art. 50 Marking Demo", version=__version__)


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=500)


class ImageIn(BaseModel):
    prompt: str = Field(min_length=1, max_length=200)


class TextVerifyIn(BaseModel):
    text: str = Field(max_length=20000)
    sidecar: dict


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "version": __version__, "certificate": "public TEST certificate (not trusted)"}


@app.get("/api/disclosure")
def disclosure() -> dict:
    return {"text": DISCLOSURE}


@app.post("/api/chat")
def chat(body: ChatIn) -> dict:
    reply = generate_text(body.message)
    return {
        "reply": reply,
        "label": "AI-generated",
        "disclosure": DISCLOSURE,
        "provenance": mark_text(reply),
    }


@app.post("/api/generate-image")
def gen_image(body: ImageIn) -> dict:
    png, payload_id = mark_image(generate_image(body.prompt), title="ai-output.png")
    return {
        "label": "AI-generated",
        "watermark_id": f"{payload_id:06x}",
        "png_base64": base64.b64encode(png).decode(),
        "bytes": len(png),
    }


@app.post("/api/verify/image")
async def verify_image_route(file: UploadFile = File(...)) -> dict:
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large for the demo (max 4 MB).")
    return verify_image(data, file.filename or "upload").as_dict()


@app.post("/api/verify/text")
def verify_text_route(body: TextVerifyIn) -> dict:
    return verify_text(body.text, body.sidecar)


@app.get("/")
def index() -> FileResponse:  # Vercel serves public/ itself; this is for local runs and tests
    return FileResponse(ROOT / "public" / "index.html")
