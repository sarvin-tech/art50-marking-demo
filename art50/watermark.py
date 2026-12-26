"""Small imperceptible image watermark (DWT + block DCT + QIM).

This is a teaching-grade watermark written from scratch with numpy and
PyWavelets so the demo stays light enough for a free serverless function.

How it works
------------
1. Take the luma (brightness) of the image.
2. One-level Haar wavelet transform; keep the low-frequency (LL) band.
3. Cut LL into 8x8 blocks and take each block's DCT.
4. Hide one bit per block in a mid/low-frequency coefficient using
   quantisation index modulation (QIM). Blocks are shuffled with a key and
   every payload bit is repeated across many blocks.
5. Detection repeats steps 1-3 and takes a majority vote per bit.

Payload: 64 bits = 32-bit fixed magic word + 24-bit id + 8-bit checksum. The id is also written
into the signed C2PA manifest, so the verifier can link the two marks even if
the metadata is later stripped (the idea behind C2PA "soft binding").

Robustness (see tests): survives PNG round-trips and JPEG re-encoding at
quality >= 75. It does NOT survive heavy crops, rotation, resizing or a
determined attacker. Production systems should use a vetted, benchmarked
watermark (for images, e.g. an open-source neural watermark) and test it
against the client's own pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pywt
from PIL import Image

ALGORITHM = "art50demo.dwt-dct-qim.v1"
MAGIC = 0xA50C2BA5  # fixed 32-bit marker
PAYLOAD_BITS = 64
BLOCK = 8
COEF = (2, 1)  # low/mid frequency coefficient used for the bit
DELTA = 18.0  # quantisation step (strength); higher = more robust, more visible
DEFAULT_KEY = 5050
MIN_SIDE = 128
MAGIC_MATCH_THRESHOLD = 28  # of 32 magic bits; random chance ~1e-5


def _dct_matrix(n: int = BLOCK) -> np.ndarray:
    m = np.zeros((n, n))
    for k in range(n):
        a = np.sqrt(1 / n) if k == 0 else np.sqrt(2 / n)
        for i in range(n):
            m[k, i] = a * np.cos(np.pi * (2 * i + 1) * k / (2 * n))
    return m


_D = _dct_matrix()


ID_MASK = 0xFFFFFF


def crc8(value: int) -> int:
    crc = 0
    for byte in value.to_bytes(3, "big"):
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def _bits_from_id(payload_id: int) -> np.ndarray:
    payload_id &= ID_MASK
    word = (MAGIC << 32) | (payload_id << 8) | crc8(payload_id)
    return np.array([(word >> (63 - i)) & 1 for i in range(PAYLOAD_BITS)], dtype=np.uint8)


def _luma(rgb: np.ndarray) -> np.ndarray:
    return 0.299 * rgb[..., 0] + 0.587 * rgb[..., 1] + 0.114 * rgb[..., 2]


def _usable(h: int, w: int) -> tuple[int, int]:
    step = 2 * BLOCK
    return (h // step) * step, (w // step) * step


def _block_order(n_blocks: int, key: int) -> np.ndarray:
    rng = np.random.default_rng(key)
    return rng.permutation(n_blocks)


def _blocks_view(ll: np.ndarray) -> np.ndarray:
    bh, bw = ll.shape[0] // BLOCK, ll.shape[1] // BLOCK
    return ll.reshape(bh, BLOCK, bw, BLOCK).swapaxes(1, 2).reshape(bh * bw, BLOCK, BLOCK)


def _unblocks(blocks: np.ndarray, shape: tuple[int, int]) -> np.ndarray:
    bh, bw = shape[0] // BLOCK, shape[1] // BLOCK
    return blocks.reshape(bh, bw, BLOCK, BLOCK).swapaxes(1, 2).reshape(shape)


def embed(image: Image.Image, payload_id: int, key: int = DEFAULT_KEY) -> Image.Image:
    """Return a copy of ``image`` carrying the watermark (``payload_id`` is 24 bits)."""
    rgb = np.asarray(image.convert("RGB"), dtype=np.float64)
    h, w = _usable(*rgb.shape[:2])
    if min(h, w) < MIN_SIDE:
        raise ValueError(f"image too small for the watermark (min {MIN_SIDE}px per side)")

    y = _luma(rgb[:h, :w])
    ll, details = pywt.dwt2(y, "haar")
    blocks = _blocks_view(ll.copy())
    coeffs = np.einsum("ij,njk,lk->nil", _D, blocks, _D)

    bits = _bits_from_id(payload_id)
    order = _block_order(len(coeffs), key)
    for slot, blk in enumerate(order):
        bit = bits[slot % PAYLOAD_BITS]
        c = coeffs[blk][COEF]
        dither = DELTA / 2 if bit else 0.0
        coeffs[blk][COEF] = DELTA * np.round((c - dither) / DELTA) + dither

    new_blocks = np.einsum("ji,njk,kl->nil", _D, coeffs, _D)
    new_ll = _unblocks(new_blocks, ll.shape)
    new_y = pywt.idwt2((new_ll, details), "haar")

    out = rgb.copy()
    diff = (new_y - y)[..., None]
    out[:h, :w] = out[:h, :w] + diff
    return Image.fromarray(np.clip(np.round(out), 0, 255).astype(np.uint8), "RGB")


@dataclass
class Detection:
    found: bool
    magic_bits_matched: int
    payload_id: int | None
    payload_intact: bool = False
    algorithm: str = ALGORITHM

    def as_dict(self) -> dict:
        return {
            "found": self.found,
            "algorithm": self.algorithm,
            "magic_bits_matched": f"{self.magic_bits_matched}/32",
            "payload_id": f"{self.payload_id:06x}" if self.payload_id is not None else None,
            "payload_intact": self.payload_intact,
        }


def detect(image: Image.Image, key: int = DEFAULT_KEY) -> Detection:
    rgb = np.asarray(image.convert("RGB"), dtype=np.float64)
    h, w = _usable(*rgb.shape[:2])
    if min(h, w) < MIN_SIDE:
        return Detection(False, 0, None)

    y = _luma(rgb[:h, :w])
    ll, _ = pywt.dwt2(y, "haar")
    coeffs = np.einsum("ij,njk,lk->nil", _D, _blocks_view(ll), _D)
    order = _block_order(len(coeffs), key)

    votes = np.zeros(PAYLOAD_BITS)
    for slot, blk in enumerate(order):
        c = coeffs[blk][COEF]
        d0 = abs(c - DELTA * np.round(c / DELTA))
        d1 = abs(c - (DELTA * np.round((c - DELTA / 2) / DELTA) + DELTA / 2))
        votes[slot % PAYLOAD_BITS] += 1 if d1 < d0 else -1
    bits = (votes > 0).astype(np.uint8)

    magic_bits = _bits_from_id(0)[:32]
    matched = int((bits[:32] == magic_bits).sum())
    found = matched >= MAGIC_MATCH_THRESHOLD
    if not found:
        return Detection(False, matched, None)
    word = int("".join(map(str, bits[32:])), 2)
    pid, check = word >> 8, word & 0xFF
    if crc8(pid) != check:
        # watermark present but too damaged to read the id reliably
        return Detection(True, matched, None, payload_intact=False)
    return Detection(True, matched, pid, payload_intact=True)
