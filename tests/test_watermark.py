import io

import pytest
from PIL import Image

from art50 import watermark as wm
from art50.generate import generate_image


@pytest.mark.parametrize("prompt", ["harbour at dusk", "a red bicycle", "x"])
def test_roundtrip_png(prompt):
    img = generate_image(prompt)
    marked = wm.embed(img, 0x12AB34)
    det = wm.detect(marked)
    assert det.found and det.payload_intact and det.payload_id == 0x12AB34


def test_unmarked_image_not_detected():
    for prompt in ["one", "two", "three", "four"]:
        assert not wm.detect(generate_image(prompt)).found


@pytest.mark.parametrize("quality", [90, 75])
def test_survives_jpeg(quality):
    marked = wm.embed(generate_image("jpeg test"), 0x00BEEF)
    buf = io.BytesIO()
    marked.save(buf, "JPEG", quality=quality)
    det = wm.detect(Image.open(io.BytesIO(buf.getvalue())))
    assert det.found and det.payload_id == 0x00BEEF


def test_imperceptible():
    import numpy as np

    img = generate_image("quality")
    marked = wm.embed(img, 1)
    diff = np.asarray(marked, float) - np.asarray(img, float)
    psnr = 10 * np.log10(255**2 / np.mean(diff**2))
    assert psnr > 45  # far below what the eye notices
    assert np.abs(diff).max() <= 3


def test_too_small():
    with pytest.raises(ValueError):
        wm.embed(Image.new("RGB", (64, 64)), 1)
    assert not wm.detect(Image.new("RGB", (64, 64))).found


def test_crc():
    assert wm.crc8(0) == 0
    assert wm.crc8(0x123456) != wm.crc8(0x123457)
