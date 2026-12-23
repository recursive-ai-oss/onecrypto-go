#!/usr/bin/env python3
"""Writes Blowfish vectors computed by OpenSSL's legacy provider.

Usage: python3 blowfish-openssl.py > openssl-blowfish.txt

"openssl enc" cannot set a Blowfish key length, so this calls libcrypto's
public EVP interface. The inputs are derived with SHA-256, so the output is the
same on every run.
"""
import ctypes
import ctypes.util
import hashlib

lib = ctypes.CDLL(ctypes.util.find_library("crypto"))
V = ctypes.c_void_p
for name, res, args in [
    ("OSSL_PROVIDER_load", V, [V, ctypes.c_char_p]),
    ("EVP_CIPHER_fetch", V, [V, ctypes.c_char_p, ctypes.c_char_p]),
    ("EVP_CIPHER_CTX_new", V, []),
    ("EVP_CIPHER_CTX_free", None, [V]),
    ("EVP_CipherInit_ex", ctypes.c_int, [V, V, V, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]),
    ("EVP_CIPHER_CTX_set_key_length", ctypes.c_int, [V, ctypes.c_int]),
    ("EVP_CIPHER_CTX_set_padding", ctypes.c_int, [V, ctypes.c_int]),
    ("EVP_CipherUpdate", ctypes.c_int, [V, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]),
    ("OpenSSL_version", ctypes.c_char_p, [ctypes.c_int]),
]:
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args

if not lib.OSSL_PROVIDER_load(None, b"legacy") or not lib.OSSL_PROVIDER_load(None, b"default"):
    raise SystemExit("cannot load the OpenSSL providers")


def encrypt(mode, key, iv, plain):
    cipher = lib.EVP_CIPHER_fetch(None, b"BF-" + mode, None)
    ctx = lib.EVP_CIPHER_CTX_new()
    assert cipher and ctx
    assert lib.EVP_CipherInit_ex(ctx, cipher, None, None, None, 1) == 1
    assert lib.EVP_CIPHER_CTX_set_key_length(ctx, len(key)) == 1
    assert lib.EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
    assert lib.EVP_CipherInit_ex(ctx, None, None, key, iv, 1) == 1
    out = ctypes.create_string_buffer(len(plain) + 8)
    n = ctypes.c_int()
    assert lib.EVP_CipherUpdate(ctx, out, ctypes.byref(n), plain, len(plain)) == 1
    assert n.value == len(plain)
    lib.EVP_CIPHER_CTX_free(ctx)
    return out.raw[: n.value]


def data(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label} {i}".encode()).digest()
        i += 1
    return out[:n]


def line(*fields):
    print(*[f if isinstance(f, str) else f.hex() for f in fields])


print("# " + lib.OpenSSL_version(0).decode() + ", legacy provider")
print("# ecb key plaintext ciphertext")
for i in range(34):
    k, p = data(f"ecb key {i}", 8), data(f"ecb plain {i}", 8)
    line("ecb", k, p, encrypt(b"ECB", k, None, p))
for n in range(1, 25):
    k, p = data(f"length key {n}", n), data(f"length plain {n}", 8)
    line("ecb", k, p, encrypt(b"ECB", k, None, p))
print("# cbc, cfb64: key iv plaintext ciphertext")
for mode, name, n in [(b"CBC", "cbc", 32), (b"CFB", "cfb64", 29)]:
    k, iv, p = data(name + " key", 16), data(name + " iv", 8), data(name + " plain", n)
    line(name, k, iv, p, encrypt(mode, k, iv, p))
k, iv = data("example key", 16), data("example iv", 8)
plain = b"a value written by an old program"
line("cfb64", k, iv, plain, encrypt(b"CFB", k, iv, plain))
