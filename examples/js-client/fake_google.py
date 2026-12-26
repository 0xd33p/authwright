"""The example application with stand-ins for Google and GitHub, for the client test only.

A test cannot sign in to the real Google. Here the "code" that Google would give the browser
is written by the test itself, so never run this anywhere else.
"""

import base64
import hashlib
import json
import os
import sys
import time
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

import authwright.github
import authwright.google

_CLIENT_ID = "test-client-id"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _google(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/oauth2/v3/certs":
        key = json.loads(RSAAlgorithm.to_jwk(_KEY.public_key()))
        return httpx.Response(200, json={"keys": [key | {"kid": "test", "alg": "RS256"}]})
    form = {name: values[0] for name, values in parse_qs(request.content.decode()).items()}
    code = json.loads(_decode(form["code"]))
    # What Google does with PKCE: the verifier must match the challenge of this sign-in.
    digest = hashlib.sha256(form["code_verifier"].encode()).digest()
    if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != code["challenge"]:
        return httpx.Response(400, json={"error": "invalid_grant"})
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": _CLIENT_ID,
        "iat": now,
        "exp": now + 3600,
        "nonce": code["nonce"],
        "sub": code["sub"],
        "email": code["email"],
        "email_verified": True,
        "name": "Grace",
    }
    id_token = jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": "test"})
    return httpx.Response(200, json={"access_token": "test", "id_token": id_token})


def _github(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/login/oauth/access_token":
        form = {name: values[0] for name, values in parse_qs(request.content.decode()).items()}
        code = json.loads(_decode(form["code"]))
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != code["challenge"]:
            return httpx.Response(200, json={"error": "bad_verification_code"})
        return httpx.Response(200, json={"access_token": form["code"], "scope": "user:email"})
    code = json.loads(_decode(request.headers["authorization"].removeprefix("Bearer ")))
    if request.url.path == "/user/emails":
        return httpx.Response(
            200, json=[{"email": code["email"], "primary": True, "verified": True}]
        )
    return httpx.Response(200, json={"id": int(code["sub"]), "login": "linus", "name": None})


os.environ["GITHUB_CLIENT_ID"] = _CLIENT_ID
os.environ["GITHUB_CLIENT_SECRET"] = "test-client-secret"  # noqa: S105
authwright.github.GitHub = partial(
    authwright.github.GitHub,
    http_client=httpx.AsyncClient(transport=httpx.MockTransport(_github)),
)
os.environ["GOOGLE_CLIENT_ID"] = _CLIENT_ID
os.environ["GOOGLE_CLIENT_SECRET"] = "test-client-secret"  # noqa: S105
authwright.google.Google = partial(
    authwright.google.Google,
    http_client=httpx.AsyncClient(transport=httpx.MockTransport(_google)),
)
sys.path.insert(0, str(Path(__file__).parent.parent / "fastapi-app"))

from app import app, auth  # noqa: E402


@app.post("/test/make-admin/{user_id}")
async def make_admin(user_id: str) -> None:
    await auth.auth.set_role(user_id, "admin")


__all__ = ["app"]
