"""Windows-side enrollment client. Private keys remain with the Windows user."""

import base64
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pairing import pairing_message
from meshcentral_invite import validate_invite


class _Blob(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(data, decrypt=False):
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = _Blob(len(data), buf)
    result = _Blob()
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    function.restype = wintypes.BOOL
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.length)
    finally:
        kernel.LocalFree(result.data)


def load_device_key(directory):
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "device.key"
    if not target.exists():
        key = Ed25519PrivateKey.generate()
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temporary:
            path = Path(temporary.name)
            try:
                temporary.write(_dpapi(key.private_bytes_raw()))
                temporary.close()
                path.rename(target)
            except FileExistsError:
                pass
            finally:
                path.unlink(missing_ok=True)
    return Ed25519PrivateKey.from_private_bytes(_dpapi(target.read_bytes(), decrypt=True))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def enroll(portal_url, code, device_name, key, *, mesh_origin=None):
    portal = urlsplit(portal_url)
    if portal.scheme != "https" or not portal.hostname or portal.username or portal.password or portal.query or portal.fragment:
        raise ValueError("È necessario l'indirizzo HTTPS del portale Civis.")
    name = device_name.strip()
    payload = {
        "code": code,
        "name": name,
        "public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"),
        "signature": base64.b64encode(key.sign(pairing_message(code, name))).decode("ascii"),
    }
    request = Request(portal_url.rstrip("/") + "/pairing/redeem", method="POST",
                      headers={"Content-Type": "application/json"},
                      data=json.dumps(payload).encode("utf-8"))
    with build_opener(_NoRedirect()).open(request, timeout=15) as response:
        if response.status != 201:
            raise ValueError("Il portale non ha confermato l'associazione.")
        result = json.loads(response.read(4096))
        device_id = str(uuid.UUID(result["device_id"]))
        if mesh_origin is not None:
            return device_id, validate_invite(result["mesh_invite"], mesh_origin)
        return device_id


def enroll_current_user(portal_url, code, device_name, *, mesh_origin=None, key_directory=None):
    if os.name != "nt":
        raise OSError("Questo client richiede Windows.")
    directory = Path(key_directory) if key_directory is not None else Path(os.environ["LOCALAPPDATA"]) / "Civis Remote"
    return enroll(portal_url, code, device_name, load_device_key(directory), mesh_origin=mesh_origin)
