# Send a rule

Rules from other analysts are welcome. Your name stays in the `author` field, and the license requires everybody to keep it.

1. Put the rule in `rules/<family>/<family>.yar`.
2. Fill every field of the example below. Make a new `id` with `python3 -c "import uuid; print(uuid.uuid4())"`.
3. Run `python3 tools/check.py --write` and commit the result.
4. Open a pull request. Say which samples the rule matches (SHA-256) and what you tested it against.

```yara
rule Family_part_dex
{
    meta:
        id = "00000000-0000-0000-0000-000000000000"
        family = "Family"
        kind = "RAT"
        layer = "unpacked"
        description = "One sentence: what it finds"
        author = "Your name"
        date = "2026-12-29"
        reference = "https://link.to/a/public/report"
        hash = "sha256 of one matching sample"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a1 = "a string that only this family has" ascii
    condition:
        $dex at 0 and all of them
}
```

`layer` says what to scan:

| Value | Meaning |
|---|---|
| `apk` | the APK file itself |
| `inside` | files inside the APK, after unzipping: `classes.dex`, libraries, HTML pages |
| `unpacked` | decrypted code or memory |

What we do not accept: samples in any form, rules that match on a package name, a hash or a server address alone, rules copied from a
source that does not allow it, and rules built on code of common libraries.

By sending a rule you agree to publish it under the Detection Rule License 1.1.
