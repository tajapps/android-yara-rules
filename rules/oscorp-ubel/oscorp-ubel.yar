rule Oscorp_UBEL_dex
{
    meta:
        id = "631c01fc-27d1-5cac-b406-59c7ffbe588f"
        family = "Oscorp (UBEL)"
        kind = "banking trojan"
        layer = "inside"
        description = "Oscorp (UBEL) banking trojan: server paths and messages. First described by CERT-AGID"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/oscorp.html"
        hash = "0960616a0aeb78083983043d46d7fb6283550f5ea6335a5e88a3194fed9afdf4"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "achillies/2FA.php" ascii
        $s2 = "uploads/injects/" ascii
        $s3 = "\x0dXX:NO APPS:XX\x00" ascii
        $s4 = "\x0fSCREEN TRND OFF\x00" ascii
        $s5 = "\x0fHIDDENfirstTime\x00" ascii
        $s6 = "\x0eapp/device/key\x00" ascii
        $s7 = "\x0cstream-swipe\x00" ascii
        $s8 = "Google Authenticator Updated Successfully" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}
