rule SURXRAT_dex
{
    meta:
        id = "ef53b4d9-da94-53b9-b8fd-83d5e9465895"
        family = "SURXRAT"
        kind = "RAT"
        layer = "inside"
        description = "SURXRAT remote access trojan with a file locker: its commands and server paths. First described by Cyble"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://cyble.com/blog/surxrat-downloads-large-llm-module-from-hugging-face/"
        hash = "10bb79310da8592fee743cd95b78f36dfac6753a43e223457f0060850dccd89e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "/commands/poll?device_id=" ascii
        $s2 = "/ransom/key?device_id=" ascii
        $s3 = "ransomware limited to app's own files" ascii
        $s4 = "\x13CMD_STOP_RANSOMWARE\x00" ascii
        $s5 = "\x19CMD_GET_WHATSAPP_MESSAGES\x00" ascii
        $s6 = "\x10CMD_SET_LOCK_PIN\x00" ascii
        $s7 = "\x14CMD_CHANGE_WALLPAPER\x00" ascii
        $s8 = "\x10CMD_OVERLAY_SHOW\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}
