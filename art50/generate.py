"""Stand-in "generator" for the demo.

There is no AI model in this repository. To show the marking pipeline we need
an output to mark, so this module draws a deterministic abstract picture and a
short canned text reply from the prompt. In a client project this is where
their real model call (or API call) sits; everything after it is the part we
build.
"""

from __future__ import annotations

import hashlib

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


def _seed(prompt: str) -> int:
    return int.from_bytes(hashlib.sha256(prompt.encode("utf-8")).digest()[:8], "big")


def generate_image(prompt: str, size: int = 512) -> Image.Image:
    rng = np.random.default_rng(_seed(prompt))
    yy, xx = np.mgrid[0:size, 0:size] / size
    base = np.zeros((size, size, 3))
    for ch in range(3):
        a, b, c = rng.uniform(0.5, 3.0, 3)
        base[..., ch] = 0.5 + 0.5 * np.sin(a * np.pi * xx + b * np.pi * yy + c)
    img = Image.fromarray((base * 200 + 30).astype(np.uint8), "RGB")
    draw = ImageDraw.Draw(img, "RGBA")
    for _ in range(int(rng.integers(6, 14))):
        r = int(rng.integers(size // 16, size // 4))
        cx, cy = rng.integers(0, size, 2)
        color = tuple(int(v) for v in rng.integers(0, 255, 3)) + (int(rng.integers(60, 160)),)
        draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=color)
    img = img.filter(ImageFilter.GaussianBlur(1.2))
    noise = rng.normal(0, 4, (size, size, 3))
    arr = np.clip(np.asarray(img, dtype=np.float64) + noise, 0, 255).astype(np.uint8)
    return Image.fromarray(arr, "RGB")


_REPLIES = [
    "Here is a short answer to “{p}”. This reply was produced by an automated system for the demo.",
    "Thanks for asking about “{p}”. This is a canned demo answer standing in for a model's output.",
    "About “{p}”: in a real product a language model would answer here. This demo returns fixed text.",
]


def generate_text(prompt: str) -> str:
    p = prompt.strip()[:120] or "your question"
    return _REPLIES[_seed(p) % len(_REPLIES)].format(p=p)
