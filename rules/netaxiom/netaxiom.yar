rule NetAxiom_payload_dex
{
    meta:
        id = "e5a73cdc-4fd9-5229-a71c-c07f151ad505"
        family = "NetAxiom"
        kind = "RAT"
        layer = "unpacked"
        description = "NetAxiom Android RAT (calls itself Veltrix): main DEX of net.axiom.runtime"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/netaxiom.html"
        hash = "f470bcf951a8232ee0a84b060f288f9ce6e7513fe73e1fc606339f9cc92adb7c"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a1 = "VeltrixA11y" ascii
        $a2 = "veltrix_adb_key_v2" ascii
        $a3 = "VeltrixPanel" ascii
        $a4 = "veltrix_watchdog" ascii
        $b1 = "PinPadGrabber" ascii
        $b2 = "OVERLAY_DIGIT SKIP" ascii
        $b3 = "emitGrabberCredential SKIP" ascii
        $c1 = "inject_sync_templates" ascii
        $c2 = "set_touch_block" ascii
        $c3 = "get_skeleton" ascii
        $d1 = "wifi guard: re-enabled Wi-Fi switch in " ascii
        $d2 = "power menu guard: closing global actions (" ascii
    condition:
        $dex at 0 and ((2 of ($a*) and 1 of ($b*, $c*, $d*)) or (all of ($c*) and 1 of ($b*, $d*)) or (2 of ($b*) and 1 of ($d*)))
}

rule NetAxiom_payload_apk
{
    meta:
        id = "35e77bb2-d579-578c-b1e9-f08348794899"
        family = "NetAxiom"
        kind = "RAT"
        layer = "unpacked"
        description = "NetAxiom Android RAT (calls itself Veltrix): APK that carries the RAT's own server certificate"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/netaxiom.html"
        hash = "f470bcf951a8232ee0a84b060f288f9ce6e7513fe73e1fc606339f9cc92adb7c"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $f1 = "res/raw/veltrix_ca.crt" ascii
        $f2 = "libspake2.so" ascii
    condition:
        uint32(0) == 0x04034b50 and all of them
}

rule VPN_installer_nativejavademo_dex
{
    meta:
        id = "12ad9eff-2411-547c-b0eb-7b5ad66476d0"
        family = "NetAxiom"
        kind = "shared installer"
        layer = "unpacked"
        description = "Installer seen with NetAxiom: fake Google Play update page, VPN that cuts off Google Play. An installer, not a family"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/netaxiom.html"
        hash = "c7e8a3322bfafb474ecb4ee1103f73016ad9c1cae46b668b3f33ff24adffbda9"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c1 = "Lcom/example/nativejavademo/TunnelGuardService;" ascii
        $c2 = "Lcom/example/nativejavademo/SystemBootReceiver;" ascii
        $s1 = "TunnelGuard" ascii
        $s2 = "VpnReadLoop" ascii
        $s3 = "d_cfg.bin" ascii
        $s4 = "file:///android_asset/gp.html" ascii
        $s5 = "svpn_on" ascii
    condition:
        $dex at 0 and (all of ($c*) or 4 of ($s*))
}
