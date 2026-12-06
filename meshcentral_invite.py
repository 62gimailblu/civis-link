"""Validation shared by the Windows client and the MeshCentral bridge."""

import re
from urllib.parse import unquote, urlsplit


def validate_invite(url, mesh_origin):
    expected = urlsplit(mesh_origin)
    actual = urlsplit(url)
    if (
        expected.scheme != "https"
        or actual.scheme != "https"
        or not actual.hostname
        or (actual.hostname, actual.port or 443) != (expected.hostname, expected.port or 443)
        or actual.username is not None
        or actual.password is not None
        or actual.fragment
        or actual.path != expected.path.rstrip("/") + "/agentinvite"
        or not re.fullmatch(r"c=[A-Za-z0-9_@$-]{20,1800}={0,2}", unquote(actual.query))
    ):
        raise ValueError("Invito MeshCentral non valido per questo portale")
    return url
