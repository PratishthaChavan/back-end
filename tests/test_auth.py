import asyncio
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select, update

from app.core.config import settings
from app.core.security import create_refresh_token
from app.models.refresh_session import RefreshSession
from tests.conftest import USER, csrf, put_cookie


def set_cookie_headers(response) -> list[str]:
    return response.headers.get_list("set-cookie")


def make_token(**claims) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": "1", "type": "access", "iat": now, "exp": now + timedelta(minutes=5), "jti": "x" * 32}
    payload.update(claims)
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


async def sessions(db) -> list[RefreshSession]:
    db.expire_all()
    return list((await db.execute(select(RefreshSession).order_by(RefreshSession.id))).scalars())


# ---------- 1-3: signup / login / protected route ----------

async def test_signup_authenticates_user_and_sets_cookies(client, db):
    r = await client.post("/auth/signup", json=USER)
    assert r.status_code == 201
    body = r.json()
    assert body["success"] is True and body["message"] == "Signup successful"
    assert body["data"]["user"]["email"] == USER["email"]
    # Tokens are never in the JSON body
    assert "token" not in r.text.lower().replace("csrf", "")

    cookies = set_cookie_headers(r)
    access = next(c for c in cookies if c.startswith("access_token="))
    refresh = next(c for c in cookies if c.startswith("refresh_token="))
    csrf_cookie = next(c for c in cookies if c.startswith("csrf_token="))
    assert "HttpOnly" in access and "Path=/" in access and "SameSite=lax" in access
    assert "HttpOnly" in refresh and "Path=/auth" in refresh
    assert "HttpOnly" not in csrf_cookie
    assert r.headers["X-CSRF-Token"] == client.cookies.get("csrf_token")

    # Authenticated immediately, no separate login needed
    me = await client.get("/auth/me")
    assert me.status_code == 200 and me.json()["data"]["user"]["full_name"] == "Alice"

    [s] = await sessions(db)
    assert s.token_hash != client.cookies.get("refresh_token")  # only the hash is stored
    assert len(s.token_hash) == 64 and s.revoked_at is None


async def test_login_sets_both_cookies(client):
    await client.post("/auth/signup", json=USER)
    client.cookies.clear()

    r = await client.post("/auth/login", json={"email": USER["email"], "password": USER["password"]})
    assert r.status_code == 200 and r.json()["message"] == "Login successful"
    names = {c.split("=")[0] for c in set_cookie_headers(r)}
    assert {"access_token", "refresh_token", "csrf_token"} <= names
    assert (await client.get("/auth/me")).status_code == 200


async def test_login_wrong_password_and_validation_errors(client):
    await client.post("/auth/signup", json=USER)
    r = await client.post("/auth/login", json={"email": USER["email"], "password": "nope-nope"})
    assert r.status_code == 401 and r.json() == {
        "success": False, "message": "Incorrect email or password", "data": None
    }
    r = await client.post("/auth/signup", json={**USER, "email": "bad", "password": "1"})
    assert r.status_code == 422 and r.json()["success"] is False
    assert {e["field"] for e in r.json()["errors"]} == {"email", "password"}
    r = await client.post("/auth/signup", json=USER)
    assert r.status_code == 409


async def test_access_token_claims(logged_in):
    payload = jwt.decode(
        logged_in.cookies.get("access_token"), settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
    )
    assert payload["type"] == "access" and {"sub", "iat", "exp", "jti"} <= payload.keys()
    assert payload["exp"] - payload["iat"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60

    refresh = jwt.decode(
        logged_in.cookies.get("refresh_token"), settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
    )
    assert refresh["type"] == "refresh" and "fid" in refresh
    assert refresh["exp"] - refresh["iat"] == settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400


# ---------- 4-6: expired access token -> refresh -> rotate ----------

async def test_expired_access_token_returns_401(logged_in):
    put_cookie(logged_in, "access_token", make_token(exp=datetime.now(timezone.utc) - timedelta(seconds=1)))
    r = await logged_in.get("/auth/me")
    assert r.status_code == 401 and r.json()["message"] == "Token has expired"


async def test_refresh_rotates_tokens_and_session(logged_in, db):
    old_access = logged_in.cookies.get("access_token")
    old_refresh = logged_in.cookies.get("refresh_token")
    put_cookie(logged_in, "access_token", make_token(exp=datetime.now(timezone.utc) - timedelta(seconds=1)))
    assert (await logged_in.get("/auth/me")).status_code == 401

    r = await logged_in.post("/auth/refresh", headers=csrf(logged_in))
    assert r.status_code == 200 and r.json()["data"]["user"]["email"] == USER["email"]
    assert logged_in.cookies.get("access_token") != old_access
    assert logged_in.cookies.get("refresh_token") != old_refresh
    assert r.headers["X-CSRF-Token"] == csrf(logged_in)["X-CSRF-Token"]  # CSRF token stays stable

    old, new = await sessions(db)
    assert old.revoked_at is not None and old.replaced_by_jti == new.jti
    assert new.revoked_at is None and new.family_id == old.family_id

    # The original request now succeeds with the new access token
    assert (await logged_in.get("/auth/me")).status_code == 200


# ---------- 7-8: expired / revoked / reused refresh tokens ----------

async def test_expired_refresh_token_requires_login(logged_in):
    expired = make_token(type="refresh", fid="f", exp=datetime.now(timezone.utc) - timedelta(seconds=1))
    put_cookie(logged_in, "refresh_token", expired, path="/auth")
    r = await logged_in.post("/auth/refresh", headers=csrf(logged_in))
    assert r.status_code == 401
    assert any(c.startswith('refresh_token=""') for c in set_cookie_headers(r))  # cookies cleared


async def test_refresh_rejected_when_session_expired_in_db(logged_in, db):
    await db.execute(update(RefreshSession).values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    await db.commit()
    r = await logged_in.post("/auth/refresh", headers=csrf(logged_in))
    assert r.status_code == 401


async def test_reused_refresh_token_revokes_whole_family(logged_in, db):
    stolen = logged_in.cookies.get("refresh_token")
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 200
    legit = logged_in.cookies.get("refresh_token")

    # Move the rotation outside the concurrency grace window
    await db.execute(update(RefreshSession).values(revoked_at=datetime.now(timezone.utc) - timedelta(minutes=1))
                     .where(RefreshSession.revoked_at.is_not(None)))
    await db.commit()

    # Attacker replays the old token -> rejected AND the family is revoked
    put_cookie(logged_in, "refresh_token", stolen, path="/auth")
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 401
    assert all(s.revoked_at is not None for s in await sessions(db))

    # ...so the legitimate user's newest token is dead too
    put_cookie(logged_in, "refresh_token", legit, path="/auth")
    put_cookie(logged_in, "csrf_token", "t")
    assert (await logged_in.post("/auth/refresh", headers={"X-CSRF-Token": "t"})).status_code == 401


async def test_concurrent_refresh_with_same_token(logged_in, db):
    """Two tabs refreshing at once with the same cookie: both succeed, nobody is logged out."""
    headers = csrf(logged_in)
    cookie = {"refresh_token": logged_in.cookies.get("refresh_token"), "csrf_token": headers["X-CSRF-Token"]}
    results = await asyncio.gather(
        *[logged_in.post("/auth/refresh", headers={**headers, "Cookie": "; ".join(f"{k}={v}" for k, v in cookie.items())})
          for _ in range(2)]
    )
    assert [r.status_code for r in results] == [200, 200]
    rows = await sessions(db)
    assert len({s.family_id for s in rows}) == 1
    assert len([s for s in rows if s.revoked_at is None]) == 2  # family NOT revoked


async def test_lost_refresh_response_is_recoverable(logged_in, db):
    """Page reloads mid-refresh: server rotated, browser never stored the new cookies."""
    old = logged_in.cookies.get("refresh_token")
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 200
    put_cookie(logged_in, "refresh_token", old, path="/auth")  # browser still has the old one
    r = await logged_in.post("/auth/refresh", headers=csrf(logged_in))
    assert r.status_code == 200
    assert (await logged_in.get("/auth/me")).status_code == 200


async def test_grace_window_does_not_revive_logged_out_session(logged_in, db):
    old = logged_in.cookies.get("refresh_token")
    headers = csrf(logged_in)
    assert (await logged_in.post("/auth/refresh", headers=headers)).status_code == 200
    assert (await logged_in.post("/auth/logout", headers=headers)).status_code == 200
    # Within the grace window, but the family was logged out -> rejected
    put_cookie(logged_in, "refresh_token", old, path="/auth")
    put_cookie(logged_in, "csrf_token", headers["X-CSRF-Token"])
    assert (await logged_in.post("/auth/refresh", headers=headers)).status_code == 401
    assert all(s.revoked_at is not None for s in await sessions(db))


async def test_forged_refresh_token_with_unknown_jti(logged_in):
    forged = create_refresh_token(1, "somefamily").token  # valid signature, never persisted
    put_cookie(logged_in, "refresh_token", forged, path="/auth")
    assert (await logged_in.post("/auth/refresh", headers=csrf(logged_in))).status_code == 401


# ---------- 9: logout ----------

async def test_logout_revokes_session_and_clears_cookies(logged_in, db):
    old_refresh = logged_in.cookies.get("refresh_token")
    headers = csrf(logged_in)
    r = await logged_in.post("/auth/logout", headers=headers)
    assert r.status_code == 200 and r.json() == {"success": True, "message": "Logged out", "data": None}
    assert {c.split("=")[0] for c in set_cookie_headers(r)} == {"access_token", "refresh_token", "csrf_token"}
    assert all('=""' in c for c in set_cookie_headers(r))
    assert all(s.revoked_at is not None for s in await sessions(db))
    assert (await logged_in.get("/auth/me")).status_code == 401

    # The logged-out refresh token cannot be used again
    put_cookie(logged_in, "refresh_token", old_refresh, path="/auth")
    put_cookie(logged_in, "csrf_token", headers["X-CSRF-Token"])
    assert (await logged_in.post("/auth/refresh", headers=headers)).status_code == 401


async def test_logout_with_expired_or_invalid_or_missing_token(client, logged_in, db):
    expired = make_token(type="refresh", fid="f", exp=datetime.now(timezone.utc) - timedelta(days=1))
    for value in (expired, "garbage"):
        put_cookie(logged_in, "refresh_token", value, path="/auth")
        put_cookie(logged_in, "csrf_token", "t")
        assert (await logged_in.post("/auth/logout", headers={"X-CSRF-Token": "t"})).status_code == 200
    logged_in.cookies.clear()
    assert (await logged_in.post("/auth/logout")).status_code == 200


# ---------- 11: invalid tokens / CSRF ----------

async def test_invalid_access_tokens_rejected(logged_in):
    me = lambda: logged_in.get("/auth/me")  # noqa: E731
    logged_in.cookies.clear()
    assert (await me()).status_code == 401

    put_cookie(logged_in, "access_token", "not-a-jwt")
    assert (await me()).json()["message"] == "Invalid token"

    put_cookie(logged_in, "access_token", jwt.encode({"sub": "1"}, "wrong-secret-wrong-secret-wrong-secret"))
    assert (await me()).status_code == 401

    # A refresh token can't be used as an access token
    put_cookie(logged_in, "access_token", make_token(type="refresh"))
    assert (await me()).json()["message"] == "Invalid token type"


async def test_csrf_required_for_cookie_authenticated_writes(logged_in):
    r = await logged_in.post("/auth/refresh")
    assert r.status_code == 403 and r.json()["message"] == "CSRF token missing or invalid"
    assert (await logged_in.post("/auth/refresh", headers={"X-CSRF-Token": "wrong"})).status_code == 403
    assert (await logged_in.post("/auth/logout")).status_code == 403
    # GET is not affected; login/signup are exempt
    assert (await logged_in.get("/auth/me")).status_code == 200
    r = await logged_in.post("/auth/login", json={"email": USER["email"], "password": USER["password"]})
    assert r.status_code == 200


async def test_csrf_token_echoed_on_responses(logged_in):
    r = await logged_in.get("/auth/me")
    assert r.headers["X-CSRF-Token"] == logged_in.cookies.get("csrf_token")


async def test_cors_allows_credentials_for_configured_origin(client):
    r = await client.options("/auth/refresh", headers={
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-csrf-token",
    })
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert r.headers["access-control-allow-credentials"] == "true"
    r = await client.options("/auth/refresh", headers={
        "Origin": "http://evil.example", "Access-Control-Request-Method": "POST",
    })
    assert "access-control-allow-origin" not in r.headers
