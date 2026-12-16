#!/usr/bin/env python3
"""Sandbox OpenID4VP verifier for the d-you PID (given name, family name)."""

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import segno
from jwcrypto import jwe, jwk, jwt
from jwcrypto.common import json_encode

ROOT = Path(__file__).resolve().parent
CERTS = ROOT / "certs"
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8765"))
REQUEST_TTL = 600
SESSIONS: dict[str, dict] = {}
LOCK = threading.Lock()


def _der(pem: bytes) -> bytes:
    if b"-----BEGIN" not in pem:
        return pem
    body = b"".join(line for line in pem.splitlines() if not line.startswith(b"-----"))
    return base64.b64decode(body)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _env_bytes(name: str) -> bytes | None:
    raw = os.environ.get(name)
    if not raw:
        return None
    raw = raw.replace("\\n", "\n")
    if "-----BEGIN" in raw:
        return raw.encode()
    return base64.b64decode(raw)


def _first_file(pattern: str) -> bytes:
    return next(CERTS.glob(pattern)).read_bytes()


SIGNING_KEY = jwk.JWK.from_pem(_env_bytes("SIGNING_KEY") or (CERTS / "private.key").read_bytes())
ACCESS_CERT_DER = _der(_env_bytes("ACCESS_CERT") or _first_file("sandbox-access-certificate-*.cer"))
REGISTRATION_JWT = (
    os.environ.get("REGISTRATION_JWT") or _first_file("sandbox-registration-certificate-*.jwt").decode()
).strip()
CLIENT_ID = "x509_hash:" + _b64url(hashlib.sha256(ACCESS_CERT_DER).digest())
X5C = base64.b64encode(ACCESS_CERT_DER).decode()


def public_base() -> str | None:
    configured = os.environ.get("PUBLIC_URL", "").rstrip("/")
    if configured:
        return configured
    url_file = ROOT / "public-url.txt"
    if url_file.exists():
        stored = url_file.read_text().strip().rstrip("/")
        if stored:
            return stored
    try:
        with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=0.5) as response:
            payload = json.load(response)
    except Exception:
        return None
    for tunnel in payload.get("tunnels", []):
        if tunnel.get("proto") == "https":
            return tunnel["public_url"].rstrip("/")
    return None


def new_session(base: str) -> dict:
    session_id = secrets.token_urlsafe(18)
    kid = secrets.token_urlsafe(12)
    enc_key = jwk.JWK.generate(kty="EC", crv="P-256", alg="ECDH-ES", use="enc", kid=kid)
    now = int(time.time())
    public_jwk = json.loads(enc_key.export_public())
    public_jwk.update({"alg": "ECDH-ES", "use": "enc", "kid": kid})
    claims = {
        "iss": CLIENT_ID,
        "aud": "https://self-issued.me/v2",
        "iat": now,
        "exp": now + REQUEST_TTL,
        "response_type": "vp_token",
        "response_mode": "direct_post.jwt",
        "client_id": CLIENT_ID,
        "response_uri": f"{base}/response/{session_id}",
        "nonce": secrets.token_urlsafe(24),
        "state": session_id,
        "dcql_query": {
            "credentials": [
                {
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": {"vct_values": ["urn:eudi:pid:de:1"]},
                    "claims": [{"path": ["family_name"]}, {"path": ["given_name"]}],
                }
            ]
        },
        "client_metadata": {
            "jwks": {"keys": [public_jwk]},
            "vp_formats_supported": {
                "dc+sd-jwt": {
                    "kb-jwt_alg_values": ["ES256"],
                    "sd-jwt_alg_values": ["ES256"],
                }
            },
            "encrypted_response_enc_values_supported": ["A128GCM"],
        },
        "verifier_info": [{"format": "registration_cert", "data": REGISTRATION_JWT}],
    }
    token = jwt.JWT(
        header={"alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": [X5C]},
        claims=json_encode(claims),
    )
    token.make_signed_token(SIGNING_KEY)
    request_uri = f"{base}/request/{session_id}"
    query = urllib.parse.urlencode(
        {
            "client_id": CLIENT_ID,
            "request_uri": request_uri,
            "request_uri_method": "get",
        }
    )
    session = {
        "id": session_id,
        "request": token.serialize(),
        "deeplink": f"openid4vp://?{query}",
        "enc_key": enc_key,
        "nonce": claims["nonce"],
        "exp": claims["exp"],
        "result": None,
        "error": None,
    }
    with LOCK:
        SESSIONS[session_id] = session
    return session


def _jwt_part(token: str, index: int) -> dict:
    return json.loads(_b64url_decode(token.split(".")[index]))


def _pem_cert(der_b64: str) -> bytes:
    der = base64.b64decode(der_b64)
    wrapped = base64.encodebytes(der)
    return b"-----BEGIN CERTIFICATE-----\n" + wrapped + b"-----END CERTIFICATE-----\n"


def _check_kb(sd_jwt: str, nonce: str, client_id: str) -> tuple[dict, list[str]]:
    parts = sd_jwt.split("~")
    issuer, blobs, kb = parts[0], parts[1:-1], parts[-1]
    revealed: dict = {}
    errors: list[str] = []
    payload = _jwt_part(issuer, 1)
    expected: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            expected.update(node.get("_sd", []))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(payload)
    for blob in blobs:
        if not blob:
            continue
        digest = _b64url(hashlib.sha256(blob.encode()).digest())
        if expected and digest not in expected:
            errors.append("a disclosure is not covered by _sd")
        item = json.loads(_b64url_decode(blob))
        if isinstance(item, list) and len(item) == 3:
            revealed[str(item[1])] = item[2]
    sd_hash = _b64url(hashlib.sha256(f"{issuer}~{'~'.join(blobs)}~".encode()).digest())
    kb_claims = _jwt_part(kb, 1)
    if kb_claims.get("sd_hash") != sd_hash:
        errors.append("kb-jwt sd_hash mismatch")
    if kb_claims.get("nonce") != nonce:
        errors.append("kb-jwt nonce mismatch")
    if kb_claims.get("aud") != client_id:
        errors.append("kb-jwt audience mismatch")
    cnf = payload.get("cnf", {}).get("jwk")
    if not cnf:
        errors.append("credential has no holder key")
    else:
        try:
            jwt.JWT(key=jwk.JWK(**cnf), jwt=kb)
        except Exception as exc:
            errors.append(f"holder binding signature failed: {exc}")
    header = _jwt_part(issuer, 0)
    if header.get("x5c"):
        leaf = jwk.JWK.from_pem(_pem_cert(header["x5c"][0]))
        try:
            jwt.JWT(key=leaf, jwt=issuer)
        except Exception as exc:
            errors.append(f"issuer signature failed: {exc}")
    else:
        errors.append("issuer certificate missing; signature not checked")
    if payload.get("vct") not in (None, "urn:eudi:pid:de:1"):
        errors.append(f"unexpected vct {payload.get('vct')}")
    return revealed, errors


def accept(session: dict, body: bytes, content_type: str) -> None:
    form = urllib.parse.parse_qs(body.decode())
    encrypted = (form.get("response") or [None])[0]
    if not encrypted:
        session["error"] = "wallet POST had no response parameter"
        return
    token = jwe.JWE()
    token.deserialize(encrypted)
    token.decrypt(session["enc_key"])
    payload = json.loads(token.payload)
    print(
        "response fields",
        {key: type(value).__name__ for key, value in payload.items()},
        flush=True,
    )
    notes = []
    if "nonce" in payload and payload.get("nonce") != session["nonce"]:
        notes.append("outer nonce mismatch")
    if "aud" in payload and payload.get("aud") != CLIENT_ID:
        notes.append("outer audience mismatch")
    if "state" in payload and payload.get("state") != session["id"]:
        notes.append("outer state mismatch")
    vp = payload.get("vp_token")
    if isinstance(vp, dict):
        vp = next(iter(vp.values()))
        if isinstance(vp, list):
            vp = vp[0]
    if not isinstance(vp, str):
        session["error"] = "vp_token missing: " + ", ".join(notes)
        return
    claims, errors = _check_kb(vp, session["nonce"], CLIENT_ID)
    session["result"] = {
        "family_name": claims.get("family_name"),
        "given_name": claims.get("given_name"),
        "claims": claims,
        "checks": notes + errors,
        "content_type": content_type,
    }


def _page(session: dict) -> bytes:
    qr = segno.make(session["deeplink"], error="m")
    svg = qr.svg_inline(scale=5, svgclass="qr")
    html = f"""<!doctype html>
<html lang="de">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EUDI-Wallet Sandbox · A Complex World</title>
<style>
  :root {{ color-scheme: light; --lime: #aefe01; --ink: #12200a; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font: 17px/1.45 ui-sans-serif, system-ui, sans-serif; color: var(--ink); background: #fff; }}
  header, main {{ width: min(960px, calc(100% - 2rem)); margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: baseline; padding: 1.25rem 0; border-bottom: 1px solid #12200a; }}
  header a {{ color: inherit; text-decoration: none; font-weight: 700; letter-spacing: .04em; }}
  .tag {{ font-size: .8rem; letter-spacing: .08em; text-transform: uppercase; }}
  main {{ display: grid; grid-template-columns: 1.2fr .8fr; gap: 2.5rem; padding: 2.5rem 0 3rem; }}
  h1 {{ font-size: clamp(2rem, 4vw, 3.2rem); line-height: 1.05; margin: .4rem 0 1rem; }}
  ol {{ padding-left: 1.2rem; }}
  li {{ margin: .45rem 0; }}
  .panel {{ border: 1px solid #12200a; padding: 1rem; }}
  .qr {{ width: min(100%, 280px); height: auto; }}
  #out {{ min-height: 4.5rem; margin-top: 1rem; padding: .9rem; background: #f6f6f6; white-space: pre-wrap; }}
  a.cta {{ display: inline-block; margin-top: .8rem; background: var(--lime); color: #000; text-decoration: none; font-weight: 700; padding: .7rem 1rem; }}
  .note {{ font-size: .9rem; max-width: 38rem; }}
  @media (max-width: 800px) {{ main {{ grid-template-columns: 1fr; }} }}
</style>
<header>
  <a href="https://acw.gmbh">A Complex World</a>
  <span class="tag">Sandbox</span>
</header>
<main>
  <section>
    <p class="tag">d-you · EUDI-Wallet</p>
    <h1>Name vorzeigen, ohne den Ausweis hochzuladen.</h1>
    <p>Diese Seite ist ein Relying Party der deutschen Sandbox. Sie fordert nur Vor- und Nachname aus dem Personalausweis an. Die Wallet zeigt vorher, wer fragt und warum.</p>
    <ol>
      <li>d-you Sandbox installieren und <strong>Use simulated eID card</strong> aktivieren.</li>
      <li>QR-Code scannen. Die Wallet zeigt Unverified – A Complex World GmbH.</li>
      <li>Mit der Wallet-PIN bestätigen. Der Name erscheint hier, nicht auf einem Ausweisfoto.</li>
    </ol>
    <p class="note">Das ist der Onboarding-Schritt, kein Passwortersatz. Wiederkehrende Anmeldung bleibt ein normaler Login. Firmendaten und Vertretungsrechte kommen als eigenes Credential obendrauf.</p>
  </section>
  <section class="panel">
    {svg}
    <a class="cta" href="{session["deeplink"]}">In d-you öffnen</a>
    <div id="out">Warte auf die Wallet.</div>
  </section>
</main>
<script>
const out = document.getElementById("out");
async function poll() {{
  const res = await fetch("/status/{session["id"]}");
  const data = await res.json();
  if (data.error) {{ out.textContent = data.error; return; }}
  if (!data.result) {{ setTimeout(poll, 1000); return; }}
  const r = data.result;
  const checks = r.checks.length ? "\\n" + r.checks.join("\\n") : "\\nSignatur und Inhaberbindung geprüft.";
  out.textContent = (r.given_name || "?") + " " + (r.family_name || "?") + checks;
}}
poll();
</script>
"""
    return html.encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", ""):
            if not public_base():
                self._send(
                    503,
                    b"No public HTTPS URL. Start cloudflared or set PUBLIC_URL.",
                    "text/plain; charset=utf-8",
                )
                return
            self._send(200, b"", "text/html; charset=utf-8")
            return
        self.do_GET()

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            self._send(200, b"ok", "text/plain")
            return
        if path in ("/", ""):
            base = public_base()
            if not base:
                self._send(
                    503,
                    b"No public HTTPS URL. Start cloudflared or set PUBLIC_URL.",
                    "text/plain; charset=utf-8",
                )
                return
            self._send(200, _page(new_session(base)), "text/html; charset=utf-8")
            return
        if path.startswith("/request/"):
            session = SESSIONS.get(path.removeprefix("/request/"))
            if not session or session["exp"] < time.time():
                self._send(404, b"unknown request", "text/plain")
                return
            self._send(200, session["request"].encode(), "application/oauth-authz-req+jwt")
            return
        if path.startswith("/status/"):
            session = SESSIONS.get(path.removeprefix("/status/"))
            if not session:
                self._send(404, b"{}", "application/json")
                return
            body = json.dumps({"error": session["error"], "result": session["result"]}).encode()
            self._send(200, body, "application/json")
            return
        if path.startswith("/done/"):
            session = SESSIONS.get(path.removeprefix("/done/"))
            result = (session or {}).get("result") or {}
            if result.get("given_name") or result.get("family_name"):
                text = f"{result.get('given_name') or ''} {result.get('family_name') or ''}".strip()
            elif session and session.get("error"):
                text = session["error"]
            else:
                text = "Presentation received. You can close this view."
            self._send(200, text.encode(), "text/plain; charset=utf-8")
            return
        self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if not path.startswith("/response/"):
            self._send(404, b"not found", "text/plain")
            return
        session = SESSIONS.get(path.removeprefix("/response/"))
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        if not session:
            self._send(404, b"unknown session", "text/plain")
            return
        try:
            accept(session, body, self.headers.get("Content-Type", ""))
        except Exception as exc:
            session["error"] = f"{type(exc).__name__}: {exc}"
            print("response failed:", session["error"], flush=True)
        base = public_base() or ""
        payload = json.dumps({"redirect_uri": f"{base}/done/{session['id']}"}).encode()
        self._send(200, payload, "application/json")


def selftest() -> None:
    public = jwk.JWK.from_pem(_pem_cert(X5C))
    session = {
        "id": "selftest",
        "nonce": "nonce-1",
        "enc_key": None,
        "error": None,
        "result": None,
    }
    enc_key = jwk.JWK.generate(kty="EC", crv="P-256", alg="ECDH-ES", use="enc", kid="selftest")
    session["enc_key"] = enc_key
    signed = jwt.JWT(
        header={"alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": [X5C]},
        claims=json_encode({"client_id": CLIENT_ID, "nonce": "x"}),
    )
    signed.make_signed_token(SIGNING_KEY)
    jwt.JWT(key=public, jwt=signed.serialize())
    holder = jwk.JWK.generate(kty="EC", crv="P-256")
    issuer_claims = {
        "vct": "urn:eudi:pid:de:1",
        "cnf": {"jwk": json.loads(holder.export_public())},
        "_sd": [],
    }
    issued = jwt.JWT(
        header={"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [X5C]},
        claims=json_encode(issuer_claims),
    )
    issued.make_signed_token(SIGNING_KEY)
    disclosure = _b64url(json.dumps(["salt", "given_name", "ERIKA"]).encode())
    issuer_claims["_sd"] = [_b64url(hashlib.sha256(disclosure.encode()).digest())]
    issued = jwt.JWT(
        header={"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [X5C]},
        claims=json_encode(issuer_claims),
    )
    issued.make_signed_token(SIGNING_KEY)
    presented = f"{issued.serialize()}~{disclosure}~"
    kb = jwt.JWT(
        header={"alg": "ES256", "typ": "kb+jwt"},
        claims=json_encode(
            {
                "nonce": session["nonce"],
                "aud": CLIENT_ID,
                "iat": int(time.time()),
                "sd_hash": _b64url(hashlib.sha256(presented.encode()).digest()),
            }
        ),
    )
    kb.make_signed_token(holder)
    sd_jwt = presented + kb.serialize()
    outer = json_encode({"nonce": session["nonce"], "aud": CLIENT_ID, "state": session["id"], "vp_token": sd_jwt})
    encrypted = jwe.JWE(
        outer.encode(),
        json_encode({"alg": "ECDH-ES", "enc": "A128GCM", "kid": enc_key["kid"]}),
    )
    encrypted.add_recipient(jwk.JWK.from_json(enc_key.export_public()))
    accept(session, urllib.parse.urlencode({"response": encrypted.serialize(compact=True)}).encode(), "test")
    if session["error"] or session["result"]["given_name"] != "ERIKA" or session["result"]["checks"]:
        raise SystemExit(f"selftest failed: {session['error']} {session['result']}")
    print("selftest ok", CLIENT_ID, flush=True)


if __name__ == "__main__":
    selftest()
    if os.environ.get("SELFTEST_ONLY"):
        raise SystemExit(0)
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"listening on http://{HOST}:{PORT}", flush=True)
    httpd.serve_forever()
