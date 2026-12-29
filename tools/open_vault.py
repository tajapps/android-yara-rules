#!/usr/bin/env python3
"""python3 open_vault.py app.apk [base64 key]  -> settings, page and hidden APK. Runs nothing."""
import base64, hashlib, io, sys, zipfile
SHARED = "5QKa9iQBGMHfPjm/mjPmK1G6TxLtjrySIcWFGmcEUTE="   # key of 26 apps

def xor(data, key, iv):
    return bytes(b ^ key[i % len(key)] ^ iv[i % len(iv)] for i, b in enumerate(data))

def open_vault(blob, key):
    if blob[:4] == b"CRLX":            # outer layer
        n = blob[5]
        blob = xor(blob[6 + n:], hashlib.sha256(key + b"|crlx-v1").digest(), blob[6:6 + n])
    if blob[:4] != b"SVLT":            # inner layer
        return None
    n = blob[5]
    return xor(blob[6 + n:], key, blob[6:6 + n])   # a ZIP

apk = zipfile.ZipFile(sys.argv[1])
key = base64.b64decode(sys.argv[2] if len(sys.argv) > 2 else SHARED)
for name in apk.namelist():
    if name.startswith("assets/") and apk.open(name).read(4) in (b"CRLX", b"SVLT"):
        data = open_vault(apk.read(name), key)
        if not data or data[:2] != b"PK":
            sys.exit(name + ": wrong key")
        vault = zipfile.ZipFile(io.BytesIO(data))
        print(vault.read("vault-config.json").decode())
        for n in vault.namelist():
            if n.endswith(".apk"):
                print(n, hashlib.sha256(vault.read(n)).hexdigest())
