import base64

from fastapi.testclient import TestClient

from api.index import app

client = TestClient(app)


def test_health_and_index():
    assert client.get("/api/health").json()["ok"] is True
    page = client.get("/")
    assert page.status_code == 200 and "not a person" in page.text


def test_chat_has_disclosure_and_provenance():
    r = client.post("/api/chat", json={"message": "hi"}).json()
    assert r["label"] == "AI-generated" and "AI system" in r["disclosure"]
    v = client.post("/api/verify/text", json={"text": r["reply"], "sidecar": r["provenance"]}).json()
    assert v["content_unchanged"] is True


def test_generate_then_verify_image():
    r = client.post("/api/generate-image", json={"prompt": "harbour"}).json()
    png = base64.b64decode(r["png_base64"])
    v = client.post("/api/verify/image", files={"file": ("out.png", png, "image/png")}).json()
    assert v["c2pa"]["content_unchanged"] and v["watermark"]["payload_id"] == r["watermark_id"]


def test_validation():
    assert client.post("/api/chat", json={"message": ""}).status_code == 422
    big = b"0" * (4 * 1024 * 1024 + 10)
    assert client.post("/api/verify/image", files={"file": ("big.png", big, "image/png")}).status_code == 413
