rule Gigabud_VFixed_dropper_apk
{
    meta:
        id = "f0ae3958-d155-5b61-9484-e12cf44985b3"
        family = "Gigabud"
        kind = "dropper"
        layer = "apk"
        description = "Gigabud dropper wave, December 2026: build marker plus decoy ZIP entry names (scan the APK)"
        author = "TAJ APPS"
        date = "2026-12-24"
        reference = "https://tajapps.com/research/gigabud.html"
        hash = "040aa114edb0380dc480867ccd81a762f9547270efa15315a3dba12e35e11a28"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $m = /assets\/20[0-9]{10}_V[A-Za-z]{3,10}[0-9]{1,3}/ ascii
        $x = "AndroidManifest.xml/..xml" ascii
        $y = "/AndroidManifest.xml///.xml" ascii
        $z = "resources.arsc////.png" ascii
    condition:
        uint32(0) == 0x04034b50 and $m and 2 of ($x, $y, $z)
}

rule Gigabud_JGAPKENC_dropper_dex
{
    meta:
        id = "4342acd8-2ab7-5558-b45e-84889764d1d4"
        family = "Gigabud"
        kind = "dropper"
        layer = "inside"
        description = "VPN-blocking dropper with the JGAPKENC container (scan classes.dex)"
        author = "TAJ APPS"
        date = "2026-12-24"
        reference = "https://tajapps.com/research/gigabud.html"
        hash = "040aa114edb0380dc480867ccd81a762f9547270efa15315a3dba12e35e11a28"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "JGAPKENC" ascii
        $b = "NetworkStressInstaller" ascii
        $c = "FirewallVpnReader" ascii
        $d = "FirewallVpnStartup" ascii
        $e = "installer_crash_report" ascii
        $f = "Payload package placeholder is missing" ascii
        $g = "__JG_" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}
