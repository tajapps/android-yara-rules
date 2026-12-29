rule Octo_Coper_dex
{
    meta:
        id = "5541ce70-8ace-52ca-b195-0052a0c998f8"
        family = "Coper (Octo)"
        kind = "banking trojan"
        layer = "inside"
        description = "Octo (Coper) banking trojan: names of its settings and commands. First described by Doctor Web"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/coper.html"
        hash = "841e432a41b9625040704fd636d4fc3814a6d4193fa315cd78cfed9aa3991c04"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x0abot_smarts\x00" ascii
        $s2 = "\x0ebot_smarts_ver\x00" ascii
        $s3 = "\x10panel_smarts_ver\x00" ascii
        $s4 = "\x11keylog_prefs_data\x00" ascii
        $s5 = "\x11injects_to_enable\x00" ascii
        $s6 = "\x12injects_to_disable\x00" ascii
        $s7 = "\x12devadmin_uninstall\x00" ascii
        $s8 = "\x08kill_bot\x00" ascii
        $s9 = "\x10got_acsb_cleanup\x00" ascii
        $s10 = "\x16close_activity_injects\x00" ascii
        $s11 = "\x17last_vnc_stream_attempt\x00" ascii
        $s12 = "\x0fblock_push_apps\x00" ascii
        $s13 = "\x10send_log_injects\x00" ascii
        $s14 = "\x10acsb_system_init\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 6 of them
}
