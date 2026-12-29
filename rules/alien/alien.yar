rule Alien_dex
{
    meta:
        id = "9dfdfde7-e9c4-543b-926d-c99e174e3ef4"
        family = "Alien"
        kind = "banking trojan"
        layer = "unpacked"
        description = "Alien banking trojan, a successor of Cerberus: log messages and commands. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/alien.html"
        hash = "39ccc5d7009aefac18891c70a16b857b98481d6f69800075e31900c4dc9ef000"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "SEND Keylogger" ascii
        $s2 = "ForwardCALL: " ascii
        $s3 = "\x10ErrorGetSavedSMS\x00" ascii
        $s4 = "\x0fSend_add_socks5\x00" ascii
        $s5 = "\x10run_admin_device\x00" ascii
        $s6 = "\x10send_mailing_sms\x00" ascii
        $s7 = "Send Saved SMS" ascii
        $s8 = "ERROR callForward" ascii
        $s9 = "Error: Start USSD" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}
