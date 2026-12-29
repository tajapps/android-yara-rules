rule GodFather_dex
{
    meta:
        id = "15d2298e-977a-526d-a4d2-1657bc2cc571"
        family = "Godfather"
        kind = "banking trojan"
        layer = "inside"
        description = "GodFather banking trojan: names of its settings. First described by ThreatFabric and Group-IB"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/godfather.html"
        hash = "a6ed100ae42e4fdabfd1b4c992762152bc4a11cc8e521b647b444c75bb7a9782"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x11protect_back_list\x00" ascii
        $s2 = "\x12protect_click_list\x00" ascii
        $s3 = "\x13huawei_protect_list\x00" ascii
        $s4 = "\x0dprotect_allow\x00" ascii
        $s5 = "\x0cprotecttimer\x00" ascii
        $s6 = "\x09protect_s\x00" ascii
        $s7 = "\x12notification_timer\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}
