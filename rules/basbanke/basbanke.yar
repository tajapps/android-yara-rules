rule BasBanke_B4A_dex
{
    meta:
        id = "8c2ddf54-1be6-548e-afd2-2111f85054c5"
        family = "BasBanke"
        kind = "banking trojan"
        layer = "inside"
        description = "BasBanke (Coybot) banking trojan written in Basic (B4A): its own module names. First described by Kaspersky"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/basbanke.html"
        hash = "43dcc35fa9d100a643e1a214dc06ddc5acefc5528eb4b3df170daa8d293fbf82"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x14startactoverlay.java\x00" ascii
        $s2 = "\x14lockedoutactold.java\x00" ascii
        $s3 = "\x11clsgvcrddnew.java\x00" ascii
        $s4 = "\x14runussdcodefast.java\x00" ascii
        $s5 = "\x10trackggppss.java\x00" ascii
        $s6 = "\x15xiaomireqsmsperm.java\x00" ascii
        $s7 = "\x14startsmspermnew.java\x00" ascii
        $s8 = "\x14startactdevmang.java\x00" ascii
        $s9 = "\x1erequestdrawoverpermission.java\x00" ascii
        $s10 = "\x13takescreenshot.java\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}
