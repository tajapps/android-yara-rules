rule Vultur_dex
{
    meta:
        id = "15e6b3ba-77fb-593e-9f5d-0f3d00d027a1"
        family = "Vultur"
        kind = "banking trojan"
        layer = "inside"
        description = "Vultur banking trojan: names of its screen streaming and keylogger settings. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://www.threatfabric.com/blogs/vultur-v-for-vnc"
        hash = "f4d7e9ec4eda034c29b8d73d479084658858f56e67909c2ffedf9223d7ca9bd2"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x14vnc_config_keylogger\x00" ascii
        $s2 = "\x0anstart_vnc\x00" ascii
        $s3 = "\x09nstop_vnc\x00" ascii
        $s4 = "\x0avnc_config\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}
