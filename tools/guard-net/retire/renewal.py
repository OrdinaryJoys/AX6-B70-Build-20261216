# SPDX-License-Identifier: GPL-2.0-only
"""Check liveness attestations only, using OpenSSL 3 one-shot EVP.

No signing keys, persistent key handles, enrollment, recovery or verification
fallback. The independent admission checks still run via the pinned usign.
"""

import base64
import ctypes as ct
from functools import lru_cache


@lru_cache(maxsize=1)
def _bind():
    # Use the firmware's installed library and fix every ABI before first use.
    lib = ct.CDLL("/usr/lib/libcrypto.so.3")
    handle = ct.c_void_p
    size = ct.c_size_t
    buf = ct.POINTER(ct.c_ubyte)

    def api(symbol, restype, *args):
        func = getattr(lib, symbol)
        func.argtypes = args
        func.restype = restype

    api(
        "EVP_PKEY_new_raw_public_key_ex",
        handle,
        handle,
        ct.c_char_p,
        ct.c_char_p,
        buf,
        size,
    )
    api("EVP_PKEY_free", None, handle)
    api("EVP_MD_CTX_new", handle)
    api("EVP_MD_CTX_free", None, handle)
    api(
        "EVP_DigestVerifyInit",
        ct.c_int,
        handle,
        ct.POINTER(handle),
        handle,
        handle,
        handle,
    )
    api("EVP_DigestVerify", ct.c_int, handle, buf, size, buf, size)
    return lib


def _bytes(value):
    return (ct.c_ubyte * len(value)).from_buffer_copy(value)


def _verify(public, signature, body):
    _lib = _bind()
    key = _lib.EVP_PKEY_new_raw_public_key_ex(
        None, b"ED25519", None, _bytes(public), len(public)
    )
    if not key:
        raise ValueError("public key unavailable")
    try:
        ctx = _lib.EVP_MD_CTX_new()
        if not ctx:
            raise ValueError("verification context")
        try:
            if _lib.EVP_DigestVerifyInit(ctx, None, None, None, key) != 1:
                raise ValueError("verification unavailable")
            if (
                _lib.EVP_DigestVerify(
                    ctx, _bytes(signature), len(signature), _bytes(body), len(body)
                )
                != 1
            ):
                raise ValueError("invalid attestation")
        finally:
            _lib.EVP_MD_CTX_free(ctx)
    finally:
        _lib.EVP_PKEY_free(key)


def _record(blob, length):
    if type(blob) is not bytes or not 0 < len(blob) <= 512:
        raise ValueError("record size")
    comment, text, end = blob.split(b"\n")
    if (
        end
        or not comment.startswith(b"untrusted comment: ")
        or any(c < 32 or c == 127 for c in comment)
    ):
        raise ValueError("record")
    code = base64.b64decode(text, validate=True)
    if len(code) != 10 + length or code[:2] != b"Ed" or base64.b64encode(code) != text:
        raise ValueError("type")
    return code


def confirm(pair, body, proof):
    if (
        type(body) is not bytes
        or not 0 < len(body) <= 2048
        or type(proof) is not dict
        or set(proof) != {"policy", "witness"}
        or type(pair) is not tuple
        or len(pair) != 2
    ):
        raise ValueError("observation")
    public = [_record(key, 32) for key in pair]
    if public[0][10:] == public[1][10:] or public[0][:10] == public[1][:10]:
        raise ValueError("observation identities")
    for role, key in zip(("policy", "witness"), public):
        if type(proof[role]) is not str or len(proof[role]) > 684:
            raise ValueError("proof encoding")
        blob = base64.b64decode(proof[role], validate=True)
        if base64.b64encode(blob).decode("ascii") != proof[role]:
            raise ValueError("noncanonical encoding")
        signature = _record(blob, 64)
        if signature[:10] != key[:10]:
            raise ValueError("signature label")
        _verify(key[10:], signature[10:], body)
    return True
