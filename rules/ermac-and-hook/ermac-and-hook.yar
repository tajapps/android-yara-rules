rule ERMAC_Hook_dex
{
    meta:
        id = "2a38e46b-a9f5-5d0a-a151-6692479b3bc3"
        family = "ERMAC and Hook"
        kind = "banking trojan"
        layer = "inside"
        description = "ERMAC and Hook banking trojans, which share code: names of their bot commands. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/ermac.html"
        hash = "4f181b3a42657a4c18a898d84108f7500baf243a2ac710adec1c5938cf0adb57"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x09start_vnc\x00" ascii
        $s2 = "\x08stop_vnc\x00" ascii
        $s3 = "\x0etakescreenshot\x00" ascii
        $s4 = "\x0copenwhatsapp\x00" ascii
        $s5 = "\x0dsend_sms_many\x00" ascii
        $s6 = "\x13startauthenticator2\x00" ascii
        $s7 = "\x09startussd\x00" ascii
        $s8 = "\x0bstartinject\x00" ascii
        $s9 = "\x0blogaccounts\x00" ascii
        $s10 = "\x0egetinstallapps\x00" ascii
        $s11 = "\x17updateinjectandlistapps\x00" ascii
        $s12 = "\x0eonpointerevent\x00" ascii
        $s13 = "\x0bclickattext\x00" ascii
        $s14 = "\x11deleteapplication\x00" ascii
        $s15 = "\x0bforwardcall\x00" ascii
        $s16 = "\x06killme\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 8 of them
}
