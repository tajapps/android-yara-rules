rule TgToxic_dex
{
    meta:
        id = "19e7c6e6-4faa-50de-a78b-f61f58ef7743"
        family = "TgToxic"
        kind = "banking trojan"
        layer = "inside"
        description = "TgToxic banking trojan: names of its remote control commands. First described by Trend Micro"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/tgtoxic.html"
        hash = "fde931224d2e558e67ac8c9c0c1d0aac4f7562622a67870d6c3024bdeb851676"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x09ask_relay\x00" ascii
        $s2 = "\x0cscreen_relay\x00" ascii
        $s3 = "\x0fbusketmonmaster\x00" ascii
        $s4 = "\x14lg_gesture_lock_dots\x00" ascii
        $s5 = "\x16no_permission_read_sms\x00" ascii
        $s6 = "\x0fno_sms_in_phone\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}
