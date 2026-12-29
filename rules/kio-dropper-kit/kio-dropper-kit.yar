rule KIO_dropper_netshield_keylib
{
    meta:
        id = "3af5a1ce-4f7a-58bf-aaa7-53d439fdce3b"
        family = "KIO dropper kit"
        kind = "dropper"
        layer = "inside"
        description = "KIO dropper kit: its small native key library (libnsk.so)"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/kio001.html"
        hash = "034d02e9fdcb0ba58ed80440078155db48ebd931ce7c42c5b85c3cf708780439"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $jni = "Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey" ascii
        $so = "libnsk.so" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 100KB and all of them
}

rule KIO_dropper_fake_screens
{
    meta:
        id = "cb1cd0f8-7a88-5adc-a82c-f77ca3ea3abf"
        family = "KIO dropper kit"
        kind = "dropper"
        layer = "inside"
        description = "KIO dropper kit: its fake Google Play, VPN and accessibility screens (HTML)"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/kio001.html"
        hash = "2c07a4e1ffaaf7ae6596a6a3e47c8a56d38f3cd7f40b8d10442e3607a103d727"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $p1 = "Called by Kotlin via evaluateJavascript. Accepts pct (0..100), label, detail, indeterminate flag." ascii
        $p2 = "installing-detail" ascii
        $v1 = "if(window.Android&&Android.enableVpn)Android.enableVpn();return false;" ascii
        $v2 = "Activar VPN y ver partidos" ascii
        $t1 = "window.Android.finishInject()" ascii
        $t2 = "No se pudo acceder a la configuraci" ascii
    condition:
        filesize < 1MB and (all of ($p*) or all of ($v*) or all of ($t*))
}
