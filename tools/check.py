#!/usr/bin/env python3
"""Checks every rule and rebuilds the packs and index.json. Runs on every change (GitHub Actions).

    python3 tools/check.py           check only: fails when a rule is broken or a pack is out of date
    python3 tools/check.py --write   rebuild packs/ and index.json
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NEED = ("id", "family", "kind", "layer", "description", "author", "date", "reference", "license", "license_url")
LAYERS = ("apk", "inside", "unpacked")
LICENSE = "DRL 1.1"
RULE = re.compile(r"(?m)^rule\s+(\w+)\s*\{?")
HEAD = """/*
  {title}
  {n} rules, from https://github.com/alitajbakhsh/android-yara-rules
  License: Detection Rule License (DRL) 1.1. Keep the "author" of a rule when you share it and when you show its matches.
  This file is generated. Edit the files in rules/ instead.
*/

"""
PACKS = {
    "android-all.yar": ("All rules", LAYERS),
    "android-apk.yar": ("Rules that work on a normal APK (scan the APK and the files inside it)", ("apk", "inside")),
    "android-unpacked.yar": ("Rules for unpacked code: decrypted DEX files and memory", ("unpacked",)),
}


def split(text):
    pos = [m.start() for m in RULE.finditer(text)] + [len(text)]
    return [text[a:b].rstrip() + "\n" for a, b in zip(pos, pos[1:])]


def load():
    rules, errors = [], []
    for d, _, fs in sorted(os.walk(os.path.join(ROOT, "rules"))):
        for f in sorted(fs):
            if not f.endswith(".yar"):
                errors.append("%s: only .yar files belong in rules/" % f)
                continue
            p = os.path.relpath(os.path.join(d, f), ROOT).replace(os.sep, "/")
            for body in split(open(os.path.join(ROOT, p), encoding="utf-8").read()):
                name = RULE.match(body)[1]
                meta = dict(re.findall(r'(?m)^\s*(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', body.split("strings:")[0]))
                for k in NEED:
                    if not meta.get(k):
                        errors.append("%s: %s has no meta field %s" % (p, name, k))
                if meta.get("layer") not in LAYERS:
                    errors.append("%s: %s: layer must be one of %s" % (p, name, ", ".join(LAYERS)))
                if meta.get("license") != LICENSE:
                    errors.append("%s: %s: license must be %s" % (p, name, LICENSE))
                if meta.get("hash") and not re.fullmatch(r"[0-9a-f]{64}", meta["hash"]):
                    errors.append("%s: %s: hash must be a SHA-256" % (p, name))
                rules.append({"name": name, "file": p, "body": body, "meta": meta})
    for key in ("name",):
        seen = set()
        for r in rules:
            if r[key].lower() in seen:
                errors.append("%s: the name is used twice" % r[key])
            seen.add(r[key].lower())
    if len({r["meta"].get("id") for r in rules}) != len(rules):
        errors.append("two rules have the same id")
    return rules, errors


def compile_all(rules):
    errors, engines = [], 0
    src = "\n".join(r["body"] for r in rules)
    try:
        import yara
        engines += 1
        try:
            yara.compile(source=src, error_on_warning=True)
        except yara.Error as e:
            errors.append("yara: %s" % e)
    except ImportError:
        pass
    try:
        import yara_x
        engines += 1
        try:
            yara_x.compile(src)
        except yara_x.CompileError as e:
            errors.append("yara-x: %s" % e)
    except ImportError:
        pass
    if not engines:
        errors.append("no YARA engine installed (pip install yara-python yara-x)")
    return errors


def outputs(rules):
    out = {}
    for f, (title, layers) in PACKS.items():
        part = [r for r in rules if r["meta"].get("layer") in layers]
        out["packs/" + f] = HEAD.format(title=title, n=len(part)) + "\n".join(r["body"] for r in part)
    tests = {}
    p = os.path.join(ROOT, "tests.json")
    if os.path.exists(p):
        tests = json.load(open(p, encoding="utf-8"))["rules"]
    out["index.json"] = json.dumps({"license": LICENSE, "license_url": "https://github.com/SigmaHQ/Detection-Rule-License",
                                    "count": len(rules),
                                    "rules": [dict({"name": r["name"], "file": r["file"]}, **r["meta"],
                                                   test=tests.get(r["name"])) for r in rules]},
                                   indent=1, ensure_ascii=False) + "\n"
    return out


def main():
    rules, errors = load()
    errors += compile_all(rules) if rules else ["no rules found"]
    write = "--write" in sys.argv
    if not errors:
        for f, text in outputs(rules).items():
            p = os.path.join(ROOT, f)
            old = open(p, encoding="utf-8").read() if os.path.exists(p) else None
            if write and old != text:
                os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
                open(p, "w", encoding="utf-8").write(text)
            elif old != text:
                errors.append("%s is out of date: run python3 tools/check.py --write" % f)
    for e in errors:
        print("ERROR", e)
    print("%d rules, %d errors" % (len(rules), len(errors)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
