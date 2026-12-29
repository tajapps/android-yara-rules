#!/usr/bin/env python3
"""Scan an APK with the packs of this repository.

    pip install yara-python            (or: pip install yara-x)
    python3 tools/scan_apk.py app.apk [more.apk ...]

YARA alone sees an APK as one compressed file, so most rules cannot match it. This script scans the APK itself, then
every code, library, HTML and archive file inside it, in memory. It writes nothing to disk and runs nothing.
It does not decrypt packed code: rules marked "unpacked" need the decrypted file, which you can pass directly (a .dex).
"""
import io
import os
import sys
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "packs", "android-all.yar")
MAX_FILE = 100 * 1024 * 1024
MAX_DEPTH = 3
zipfile.ZipInfo._decodeExtra = lambda self, *a, **k: None      # malware breaks this field on purpose; Android ignores it


def read_entry(data, z, i):
    """One file of the archive, read the way Android does: malware sets false encryption flags, wrong checksums, unknown
    compression methods and wrong names in the local header to stop analysis tools. -> bytes or None"""
    try:
        with z.open(i) as h:
            return h.read(MAX_FILE + 1)
    except Exception:
        pass
    o = i.header_offset
    if data[o:o + 4] != b"PK\x03\x04":
        return None
    start = o + 30 + int.from_bytes(data[o + 26:o + 28], "little") + int.from_bytes(data[o + 28:o + 30], "little")
    raw = data[start:start + i.compress_size]
    if i.compress_type == 8:
        try:
            return zlib.decompressobj(-15).decompress(raw, MAX_FILE + 1)
        except zlib.error:
            pass
    return data[start:start + min(i.file_size, MAX_FILE)]           # anything else is stored as it is


def engine(path):
    """-> scan(bytes) giving [(rule, author, reference)]. The author is shown: the license asks for it."""
    src = open(path, encoding="utf-8").read()
    try:
        import yara
        rules = yara.compile(source=src)
        return lambda b: [(m.rule, m.meta.get("author", ""), m.meta.get("reference", "")) for m in rules.match(data=b)]
    except ImportError:
        pass
    try:
        import yara_x
    except ImportError:
        sys.exit("Install one of them first: pip install yara-python   or   pip install yara-x")
    rules = yara_x.compile(src)

    def scan(b):
        out = []
        for r in rules.scan(b).matching_rules:
            meta = dict(r.metadata)
            out.append((r.identifier, meta.get("author", ""), meta.get("reference", "")))
        return out
    return scan


def walk(data, name, scan, depth=0):
    for hit in scan(data):
        yield (name,) + hit
    if data[:2] != b"PK" or depth >= MAX_DEPTH:
        return
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception as e:
        print("  note: %s cannot be opened as a ZIP (%s)" % (name, type(e).__name__), file=sys.stderr)
        return
    for i in z.infolist():
        if not 64 < i.file_size <= MAX_FILE:
            continue
        part = read_entry(data, z, i)
        if part is None:
            print("  note: %s in %s cannot be read" % (i.filename[:60], name), file=sys.stderr)
            continue
        if len(part) > MAX_FILE:
            continue
        if part[:4] in (b"dex\n", b"\x7fELF") or part[:2] == b"PK" or i.filename.lower().endswith((".html", ".htm")):
            yield from walk(part, name + " > " + i.filename[:80], scan, depth + 1)


def main(paths):
    if not paths:
        sys.exit(__doc__)
    scan, found = engine(PACK), 0
    for p in paths:
        print(p)
        hits = {}
        with open(p, "rb") as h:
            for where, rule, author, ref in walk(h.read(), os.path.basename(p), scan):
                hits.setdefault((rule, author, ref), where)
        for (rule, author, ref), where in sorted(hits.items()):
            found += 1
            print("  MATCH %s  (author: %s)\n        in %s\n        %s" % (rule, author, where, ref))
        if not hits:
            print("  no match. This does not prove that the app is clean.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
