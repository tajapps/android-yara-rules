rule Albiriox_dex
{
    meta:
        id = "676ea793-0670-58c7-b282-52b82ab65b0a"
        family = "Albiriox"
        kind = "banking trojan"
        layer = "inside"
        description = "Albiriox banking trojan: names of its bot commands. First described by Cleafy"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/albiriox.html"
        hash = "8703ee8685a47d4085b737b29aaa0f6f7898985b41963bd15d7027c75a609a3e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x14clear_phone_password\x00" ascii
        $s2 = "\x12get_phone_password\x00" ascii
        $s3 = "\x11discover_accounts\x00" ascii
        $s4 = "\x17get_screenshot_keywords\x00" ascii
        $s5 = "\x12black_blank_screen\x00" ascii
        $s6 = "\x10realtime_overlay\x00" ascii
        $s7 = "\x10get_analyzed_sms\x00" ascii
        $s8 = "\x16request_sms_permission\x00" ascii
        $s9 = "\x0eget_sms_status\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}
