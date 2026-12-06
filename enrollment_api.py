"""HTTP integration for pairing, behind a portal authentication middleware."""

import base64
import json
import re
import sqlite3
from urllib.parse import urlsplit

from pairing import PairingStore
from meshcentral_invite import validate_invite


MAX_BODY = 4096


def json_reply(start_response, status, payload):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    start_response(status, [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
    ])
    return [body]


def read_payload(environ):
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
        raise ValueError("JSON content is required")
    size = int(environ.get("CONTENT_LENGTH") or "0")
    if not 0 < size <= MAX_BODY:
        raise ValueError("Invalid request size")
    payload = json.loads(environ["wsgi.input"].read(size))
    if not isinstance(payload, dict):
        raise ValueError("Expected a JSON object")
    return payload


def create_app(database_path, portal_origin, *, mesh_origin=None, issue_mesh_invite=None):
    """Create the enrollment API. Only trusted middleware may set REMOTE_USER."""
    origin = urlsplit(portal_origin)
    if origin.scheme != "https" or not origin.hostname or origin.path or origin.query or origin.fragment:
        raise ValueError("Configure a canonical HTTPS origin without a trailing slash")
    store = PairingStore(database_path)
    if (mesh_origin is None) != (issue_mesh_invite is None):
        raise ValueError("Provide both a MeshCentral origin and an authenticated invitation provider")

    def app(environ, start_response):
        def respond(status, **payload):
            return json_reply(start_response, status, payload)

        method = environ["REQUEST_METHOD"]
        path = environ["PATH_INFO"]
        if method == "POST" and path == "/pairing/redeem":
            try:
                body = read_payload(environ)
                code, name = body["code"], body["name"]
                if not isinstance(code, str) or not isinstance(name, str):
                    raise ValueError("Invalid device fields")
                key = base64.b64decode(body["public_key"], validate=True)
                proof = base64.b64decode(body["signature"], validate=True)
                if len(key) != 32 or len(proof) != 64:
                    raise ValueError("Invalid key or signature")
                device_id, invite = store.redeem_with_invite(code, name, key, proof)
            except (KeyError, TypeError, ValueError, sqlite3.IntegrityError):
                return respond("400 Bad Request", error="Associazione non valida")
            if invite is not None:
                return respond("201 Created", device_id=device_id, mesh_invite=invite)
            return respond("201 Created", device_id=device_id)

        device_path = re.fullmatch(r"/devices/([a-f0-9-]{36})", path)
        if (method, path) not in {("POST", "/pairing/codes"), ("GET", "/devices")} and not (
            method == "DELETE" and device_path
        ):
            return respond("404 Not Found", error="Percorso non disponibile")

        account_id = environ.get("REMOTE_USER")
        if not account_id:
            return respond("401 Unauthorized", error="Accedi al tuo account")
        if method in {"POST", "DELETE"} and environ.get("HTTP_ORIGIN") != portal_origin:
            return respond("403 Forbidden", error="Origine della richiesta non autorizzata")
        if method == "POST":
            invite = None
            if issue_mesh_invite is not None:
                try:
                    invite = validate_invite(issue_mesh_invite(account_id), mesh_origin)
                except (LookupError, OSError, TypeError, ValueError):
                    return respond("503 Service Unavailable", error="Invito MeshCentral non disponibile")
            return respond("201 Created", code=store.issue(account_id, invite), expires_in=600)
        if method == "DELETE":
            if not store.revoke_device(account_id, device_path.group(1)):
                return respond("404 Not Found", error="Dispositivo non trovato")
            return respond("200 OK", revoked=True)
        return respond("200 OK", devices=[{"id": device_id, "name": name}
                                         for device_id, name in store.list_devices(account_id)])

    return app
