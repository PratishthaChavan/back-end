from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image

from app.core.config import settings
from tests.conftest import USER, csrf, put_cookie


@pytest.fixture(autouse=True)
def upload_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path))
    return tmp_path


def image_bytes(fmt="PNG", size=(800, 600), mode="RGB") -> bytes:
    buf = BytesIO()
    img = Image.new(mode, size, (200, 30, 90))
    if fmt == "JPEG":
        exif = Image.Exif()
        exif[0x010F] = "SecretCam"  # Make tag; must be stripped by re-encoding
        img.save(buf, format=fmt, exif=exif)
    else:
        img.save(buf, format=fmt)
    return buf.getvalue()


async def upload(client, data: bytes, filename="a.png", content_type="image/png"):
    return await client.post(
        "/users/me/avatar", files={"file": (filename, data, content_type)}, headers=csrf(client)
    )


def stored_files(upload_dir: Path) -> list[Path]:
    return sorted((upload_dir / "avatars").glob("*")) if (upload_dir / "avatars").exists() else []


# ---------- profile ----------

async def test_get_profile_requires_auth(client):
    assert (await client.get("/users/me")).status_code == 401


async def test_get_and_update_profile(logged_in):
    r = await logged_in.get("/users/me")
    user = r.json()["data"]["user"]
    assert r.status_code == 200 and user["email"] == USER["email"]
    assert user["phone"] is None and user["bio"] is None and user["avatar_url"] is None
    assert "avatar_path" not in user and "hashed_password" not in user

    r = await logged_in.put(
        "/users/me",
        json={"full_name": "  Alice   Smith ", "phone": "+1 (555) 123-4567", "bio": " Hello "},
        headers=csrf(logged_in),
    )
    user = r.json()["data"]["user"]
    assert r.status_code == 200 and r.json()["message"] == "Profile updated"
    assert (user["full_name"], user["phone"], user["bio"]) == ("Alice Smith", "+1 (555) 123-4567", "Hello")

    # Blank optional fields are cleared
    r = await logged_in.put("/users/me", json={"full_name": "Alice", "phone": "", "bio": "  "}, headers=csrf(logged_in))
    assert r.json()["data"]["user"]["phone"] is None and r.json()["data"]["user"]["bio"] is None


async def test_update_profile_validation(logged_in):
    async def put(body):
        return await logged_in.put("/users/me", json=body, headers=csrf(logged_in))

    r = await put({"full_name": "   ", "phone": "abc", "bio": "x" * 501})
    assert r.status_code == 422
    assert {e["field"] for e in r.json()["errors"]} == {"full_name", "phone", "bio"}

    # Email is read-only: unknown fields are rejected
    r = await put({"full_name": "A", "email": "hacker@example.com"})
    assert r.status_code == 422
    assert (await logged_in.get("/users/me")).json()["data"]["user"]["email"] == USER["email"]


async def test_profile_update_requires_csrf(logged_in):
    r = await logged_in.put("/users/me", json={"full_name": "X"})
    assert r.status_code == 403


# ---------- avatar ----------

@pytest.mark.parametrize("fmt,ctype,ext", [("PNG", "image/png", "png"), ("JPEG", "image/jpeg", "jpg"), ("WEBP", "image/webp", "webp")])
async def test_upload_avatar_formats(logged_in, upload_dir, fmt, ctype, ext):
    r = await upload(logged_in, image_bytes(fmt), f"photo.{ext}", ctype)
    assert r.status_code == 200, r.text
    url = r.json()["data"]["user"]["avatar_url"]
    assert url.startswith("/uploads/avatars/1_") and url.endswith(f".{ext}")

    [f] = stored_files(upload_dir)
    with Image.open(f) as img:
        assert img.format == fmt and max(img.size) == 512  # downscaled
        assert not img.getexif()  # metadata stripped


async def test_uploads_are_served_with_safe_headers(client):
    r = await client.get("/uploads/avatars/anything.png")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in r.headers["content-security-policy"]


async def test_replace_avatar_deletes_previous_file(logged_in, upload_dir):
    first = (await upload(logged_in, image_bytes())).json()["data"]["user"]["avatar_url"]
    second = (await upload(logged_in, image_bytes("JPEG"), "b.jpg", "image/jpeg")).json()["data"]["user"]["avatar_url"]
    assert first != second
    files = stored_files(upload_dir)
    assert [f.name for f in files] == [second.rsplit("/", 1)[1]]


async def test_remove_avatar(logged_in, upload_dir):
    await upload(logged_in, image_bytes())
    r = await logged_in.delete("/users/me/avatar", headers=csrf(logged_in))
    assert r.status_code == 200 and r.json()["data"]["user"]["avatar_url"] is None
    assert stored_files(upload_dir) == []
    # Idempotent
    assert (await logged_in.delete("/users/me/avatar", headers=csrf(logged_in))).status_code == 200


@pytest.mark.parametrize(
    "data,filename,ctype,status",
    [
        (b"<?php echo 'hi'; ?>", "shell.png", "image/png", 415),         # fake image content
        (b"GIF89a" + b"\x00" * 100, "a.gif", "image/gif", 415),          # disallowed type
        (None, "a.gif", "image/png", 415),                                # real GIF disguised as PNG
        (image_bytes("PNG"), "a.png", "text/html", 415),                  # bad declared type
        (b"", "a.png", "image/png", 400),                                 # empty
        (image_bytes("PNG")[:200], "a.png", "image/png", 415),            # truncated/corrupt
    ],
)
async def test_rejects_unsafe_uploads(logged_in, upload_dir, data, filename, ctype, status):
    if data is None:
        buf = BytesIO()
        Image.new("RGB", (10, 10)).save(buf, format="GIF")
        data = buf.getvalue()
    r = await upload(logged_in, data, filename, ctype)
    assert r.status_code == status, r.text
    assert r.json()["success"] is False
    assert stored_files(upload_dir) == []


async def test_rejects_oversized_upload(logged_in, upload_dir, monkeypatch):
    monkeypatch.setattr(settings, "MAX_AVATAR_SIZE_MB", 1)
    big = image_bytes("PNG") + b"\x00" * (1024 * 1024)
    r = await upload(logged_in, big)
    assert r.status_code == 413 and "too large" in r.json()["message"]
    assert stored_files(upload_dir) == []


async def test_avatar_requires_auth_and_csrf(client, logged_in):
    r = await logged_in.post("/users/me/avatar", files={"file": ("a.png", image_bytes(), "image/png")})
    assert r.status_code == 403  # missing CSRF
    logged_in.cookies.clear()
    r = await logged_in.post("/users/me/avatar", files={"file": ("a.png", image_bytes(), "image/png")})
    assert r.status_code == 401


async def test_users_only_touch_their_own_avatar(client, upload_dir):
    await client.post("/auth/signup", json=USER)
    alice_url = (await upload(client, image_bytes())).json()["data"]["user"]["avatar_url"]
    client.cookies.clear()

    await client.post("/auth/signup", json={**USER, "email": "bob@example.com"})
    await client.delete("/users/me/avatar", headers=csrf(client))  # Bob deletes *his* (none)
    assert len(stored_files(upload_dir)) == 1 and alice_url.endswith(stored_files(upload_dir)[0].name)


# ---------- password ----------

async def test_change_password(logged_in, client, db):
    other_device = logged_in.cookies.get("refresh_token")
    r = await logged_in.put(
        "/users/me/password",
        json={"current_password": USER["password"], "new_password": "newsecret456"},
        headers=csrf(logged_in),
    )
    assert r.status_code == 200
    # This session continues (fresh cookies were issued)
    assert (await logged_in.get("/users/me")).status_code == 200
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 200

    # Old sessions are revoked
    put_cookie(logged_in, "refresh_token", other_device, path="/auth")
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 401

    # Login works only with the new password
    login = lambda pw: client.post("/auth/login", json={"email": USER["email"], "password": pw})  # noqa: E731
    assert (await login(USER["password"])).status_code == 401
    assert (await login("newsecret456")).status_code == 200


async def test_change_password_validation(logged_in):
    async def put(body):
        return await logged_in.put("/users/me/password", json=body, headers=csrf(logged_in))

    r = await put({"current_password": "wrong-pass", "new_password": "newsecret456"})
    assert r.status_code == 400 and r.json()["message"] == "Current password is incorrect"
    assert (await put({"current_password": USER["password"], "new_password": "short"})).status_code == 422
    assert (await put({"current_password": USER["password"], "new_password": USER["password"]})).status_code == 422


# ---------- activity ----------

async def test_activity_lists_real_sign_ins(logged_in, client):
    await client.post("/auth/login", json={"email": USER["email"], "password": USER["password"]})
    r = await logged_in.get("/users/me/activity")
    sign_ins = r.json()["data"]["sign_ins"]
    assert r.status_code == 200 and len(sign_ins) == 2
    assert [s["current"] for s in sign_ins] == [True, False]  # newest login is this client
    assert all(s["active"] for s in sign_ins)
