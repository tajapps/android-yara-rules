/*
  All rules
  28 rules, from https://github.com/alitajbakhsh/android-yara-rules
  License: Detection Rule License (DRL) 1.1. Keep the "author" of a rule when you share it and when you show its matches.
  This file is generated. Edit the files in rules/ instead.
*/

rule AccWatcher_loader_dex
{
    meta:
        id = "3868228a-c018-5d92-8c65-d80c6bde0a35"
        family = "AccWatcher"
        kind = "loader"
        layer = "inside"
        description = "Loader that opens AccWatcher's main code from a fake PNG (DXV1 marker)"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/accwatcher.html"
        hash = "3f9727afaea497e1e258124190b9184a20b42be03c5d477b37c8b7c5b117f9a5"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $l1 = "Lboo/BootFactory;" ascii
        $l2 = "Lboo/StubApp;" ascii
        $s1 = "stub app init failed: " ascii
        $s2 = "cannot install dex: " ascii
        $s3 = "payload not found" ascii
    condition:
        $dex at 0 and filesize < 200KB and 1 of ($l*) and 2 of ($s*)
}

rule AccWatcher_payload_dex
{
    meta:
        id = "49df7d5c-829f-5132-9ce4-c3dd0c758871"
        family = "AccWatcher"
        kind = "RAT"
        layer = "unpacked"
        description = "AccWatcher Android RAT: decrypted main DEX (code or memory)"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/accwatcher.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a1 = "Lcom/demo/acc/adb/AdbChannelManager" ascii
        $a2 = "Lcom/demo/acc/adb/AdbConnectionManager" ascii
        $a3 = "Lcom/androidx/a/aidl/IWebSocketChannel" ascii
        $a4 = "Lcom/androidx/a/aidl/IAdbChannelCallback" ascii
        $a5 = "Landroidx/daemon/WebSocketDaemon" ascii
        $a6 = "Landroidx/m/MaskHelper" ascii
    condition:
        $dex at 0 and 3 of ($a*)
}

rule AccWatcher_watcher
{
    meta:
        id = "50596dec-26ed-570e-b890-f7b7bd11bffe"
        family = "AccWatcher"
        kind = "helper"
        layer = "unpacked"
        description = "AccWatcher Android RAT: app-watcher.jar, the shell program that restarts the RAT"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/accwatcher.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c = "Lcom/watcher/" ascii
        $s1 = "/data/local/tmp/app-watcher.log" ascii
        $s2 = "SELFTEST_OK: DEX loaded, Main executed successfully" ascii
        $s3 = "Watcher starting: " ascii
        $s4 = "heartbeat_timeout" ascii
    condition:
        $dex at 0 and $c and 2 of ($s*)
}

rule ArcticRAT_payload_dex
{
    meta:
        id = "311ad242-d6e7-589b-a004-e77f6fde3b08"
        family = "ArcticRAT"
        kind = "RAT"
        layer = "unpacked"
        description = "ArcticRAT: unpacked main DEX, by its misspelled command names"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/arcticrat.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $s1 = "Attack_costom" ascii
        $s2 = "con_adb_systeam" ascii
        $s3 = "adb_black_hiden" ascii
        $s4 = "AI_ANALICESS_DATA" ascii
        $s5 = "Phsing_data_get" ascii
        $s6 = "ran_som_war_scope" ascii
        $s7 = "auto_cap_systeam_forc_off" ascii
        $s8 = "phisdata||" ascii
    condition:
        $dex at 0 and 4 of ($s*)
}

rule DossierTap_NFC_relay_reader_dex
{
    meta:
        id = "ceec1117-0cb3-552b-a760-b9730f4f8a7c"
        family = "DossierTap"
        kind = "NFC relay"
        layer = "inside"
        description = "DossierTap NFC relay reader app (fake BNS / Swiss National Bank build): JSON message names in classes.dex"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/dossiertap.html"
        hash = "14a99cdabda01faa916f4f6b09145da12a07a3ea8b5f05d60caefe7b96a7359b"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = { 64 65 78 0A }
        $m1 = "join_session" ascii
        $m2 = "apdu_cache" ascii
        $m3 = "nfc_lost" ascii
        $m4 = "apdu_response" ascii
        $m5 = "session_joined" ascii
        $m6 = "apdu_command" ascii
        $u1 = "saved_dossier" ascii
        $u2 = "historical_bytes" ascii
        $pkg = "Lcom/mynfcapp/" ascii
    condition:
        $dex at 0 and ( 5 of ($m*) or ( $pkg and 3 of ($m*, $u*) ) )
}

rule EXNACE_fake_trading_app
{
    meta:
        id = "d24bd7c2-07f9-51f1-af85-22c3b13c8a5c"
        family = "EXNACE"
        kind = "fake app"
        layer = "inside"
        description = "EXNACE fake crypto and NFT trading app: the com.exnace.notebook code"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/exnace.html"
        hash = "a3b0da477462f9db6c01e5cd618b64b44c52edbd04ed8db73de943bfd796dd23"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a = "Lcom/exnace/notebook/base/BaseActivity$WebAppBridge;" ascii
        $b = "Lcom/exnace/notebook/base/BaseActivity$MediaAccept;" ascii
        $c = "Lcom/exnace/notebook/UserHelperActivity;" ascii
        $d = "Lcom/exnace/notebook/MainActivity;" ascii
    condition:
        $dex at 0 and 2 of ($a, $b, $c, $d)
}

rule India_AryanAppStore_dropper_apk
{
    meta:
        id = "a8c9d4e7-d93a-5534-82aa-6d220c73743f"
        family = "Fake ICICI and Axis card apps"
        kind = "dropper"
        layer = "apk"
        description = "Original APK of the AryanAppStore dropper (fake Axis Bank app, India): encrypted payload, metadata file and library name in the ZIP"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/fake-icici-axis-card-apps.html"
        hash = "4be2e649fa3183be5a0ed6d942ed769d91d1daa90c7845e1df89fb8b12404586"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = "res/raw/encrypted_payload.bin" ascii
        $a2 = "res/raw/app_metadata.json" ascii
        $a3 = "/libappstore.so" ascii
    condition:
        uint16(0) == 0x4b50 and all of them
}

rule India_AryanAppStore_dropper_code
{
    meta:
        id = "3c76a151-f141-51c8-abc4-25834c5a88e8"
        family = "Fake ICICI and Axis card apps"
        kind = "dropper"
        layer = "inside"
        description = "Code of the AryanAppStore dropper (DEX or library)"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/fake-icici-axis-card-apps.html"
        hash = "4be2e649fa3183be5a0ed6d942ed769d91d1daa90c7845e1df89fb8b12404586"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dev = "AryanAppStore@" ascii
        $b1 = "nativeValidateBundledApk" ascii
        $b2 = "nativeHasBundledUpdate" ascii
        $b3 = "nativeIsEnvironmentClean" ascii
        $b4 = "BlackHoleVPN" ascii
        $b5 = "dummy_vpn_channel" ascii
    condition:
        (uint32(0) == 0x0a786564 or uint32(0) == 0x464c457f) and ($dev or 3 of ($b*))
}

rule India_Infotech_stealer_dex
{
    meta:
        id = "2abaa723-baf0-5530-ba03-441de62a81f4"
        family = "Fake ICICI and Axis card apps"
        kind = "card stealer"
        layer = "unpacked"
        description = "Card, UPI PIN, SMS and photo stealer delivered by the AryanAppStore dropper (com.google.android.apps.infotech), DEX"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/fake-icici-axis-card-apps.html"
        hash = "b4cd1f0db45f29f7d619931db6a7b63b57dbd323d9a326374ca39320a2cdb09b"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "Devices_Details" ascii
        $s2 = "call_forwarding_status" ascii
        $s3 = "sent_sms_logs" ascii
        $s4 = "global_admin" ascii
        $s5 = "SafetyServiceChannel" ascii
        $s6 = "mother_name" ascii
        $s7 = "upi_pin" ascii
        $s8 = "trigger_permission" ascii
    condition:
        uint32(0) == 0x0a786564 and 6 of them
}

rule India_RBL_user_stealer_dex
{
    meta:
        id = "38e05790-3f7a-5554-aca0-e114d1093999"
        family = "Fake ICICI and Axis card apps"
        kind = "card stealer"
        layer = "unpacked"
        description = "Card, SMS and photo stealer com.rbl.user (fake ICICI credit card app): three replaceable Firebase databases, unpacked DEX"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/fake-icici-axis-card-apps.html"
        hash = "de3d1dc0ddcf90bbf4b1a72db4d005836c832aef907806bfecd38d6de0ba7083"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "def_db_url" ascii
        $s2 = "msg_db_url" ascii
        $s3 = "img_db_url" ascii
        $s4 = "uploaded_sms_ids" ascii
        $s5 = "uploaded_img_ids" ascii
        $s6 = "Scanning all images for thumbnails" ascii
        $s7 = "Error: msg_db node not found in database" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}

rule FoxRemote_payload_dex
{
    meta:
        id = "fc9481df-062d-5d08-b285-cdee6720798a"
        family = "FoxRemote"
        kind = "RAT"
        layer = "unpacked"
        description = "FoxRemote payload (Portuguese-language Android RAT): WebSocket C2 service, reverse SSH tunnel to ADB, WebView keylogger"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/foxremote.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $c1 = "/nucleo/ServicoComandoControle;" ascii
        $c2 = "/assistencia/PonteAssistenciaUI;" ascii
        $c3 = "/servicos/GerenciadorTunelSSH;" ascii
        $s1 = "TunelFoxRemote" ascii
        $s2 = "__foxKeylogInstalled" ascii
        $s3 = "MobileControlPanel/2.0" ascii
        $s4 = "fox_live_projection" ascii
        $s5 = "tunnelsvc" ascii
        $s6 = "preset_blocklist.txt" ascii
        $s7 = "studio_config.json" ascii
    condition:
        uint32(0) == 0x0a786564 and 2 of ($c*) and 3 of ($s*)
}

rule FoxRemote_dropper_dex
{
    meta:
        id = "86bbec99-50d7-5fde-b7bd-1b38d4a599c4"
        family = "FoxRemote"
        kind = "dropper"
        layer = "inside"
        description = "FoxRemote dropper: decrypts assets/cdb989c9 (AES-GCM) and installs it behind a VPN that cuts Google Play off"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/foxremote.html"
        hash = "bb9563eee83304743a6cc4ac18a64d192c7e0a4c73b8219ae001889ceaa70d3d"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $v1 = "/VpnKillService;" ascii
        $v2 = "/DropperVpnService;" ascii
        $a1 = "cdb989c9" ascii
        $a2 = "playstore_ui.html" ascii
        $a3 = "Install Guard ativo" ascii
        $a4 = "dropper_blocklist.txt" ascii
        $a5 = "de_egito_prefs" ascii
        $a6 = "cdb9Decrypt" ascii
    condition:
        uint32(0) == 0x0a786564 and $v1 and $v2 and 3 of ($a*)
}

rule GhostBat_Chatee_stealer_dex
{
    meta:
        id = "7bbfff01-cd19-5184-897f-2d3d7505f462"
        family = "GhostBat RAT"
        kind = "RAT"
        layer = "unpacked"
        description = "GhostBat RAT, Sketchware build with StringFog key UTF-8 (last stage of the fake mParivahan droppers)"
        author = "TAJ APPS"
        date = "2026-12-27"
        reference = "https://tajapps.com/research/ghostbat-mparivahan.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $c1 = "callForwardingUtility;" ascii
        $c2 = "TelegramBotUtils;" ascii
        $c3 = "SMSRetriever;" ascii
        $c4 = "MultiEventReceiver;" ascii
        $s1 = "eiMjT1A6Oy1oTjA6MgI=" ascii   // /webhookEvent/ (StringFog)
        $s2 = "PCcVQEsTOzRaWScw" ascii       // isSmsForward
        $s3 = "f350HBI=" ascii               // **21*
    condition:
        uint32(0) == 0x0a786564 and 2 of ($c*) and 1 of ($s*)
}

rule Fake_mParivahan_dropper_loader_dex
{
    meta:
        id = "91817e3c-75d0-5c8b-9c4a-ee0ed74681c3"
        family = "GhostBat RAT"
        kind = "dropper"
        layer = "unpacked"
        description = "First-layer loader of the fake mParivahan droppers (com.mobile.core): installs the hidden app behind a VPN"
        author = "TAJ APPS"
        date = "2026-12-27"
        reference = "https://tajapps.com/research/ghostbat-mparivahan.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "Lcom/mobile/core/service/" ascii
        $b = "PRE-WARM: VPN not ready, retry " ascii
        $c = "VPN required to install." ascii
        $d = "BLL scanning in background" ascii
    condition:
        uint32(0) == 0x0a786564 and $a and 2 of ($b, $c, $d)
}

rule MobileCore_installer_dex
{
    meta:
        id = "61e6d0a8-4eef-5ae7-84f4-eba711e5fc6d"
        family = "GhostBat RAT"
        kind = "shared installer"
        layer = "inside"
        description = "com.mobile.core installer: opens the hidden app after the install. Mostly GhostBat RAT behind fake mParivahan and e-Challan apps, also other lures. It does not prove a family"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/ghostbat-mparivahan.html"
        hash = "02d99714641989695fb9888627f4a2b284dd6c22cbe8443ec8e78339c4491c95"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = "Lqo/kw/AutoOpen;" ascii
        $a2 = "activity started (alarm backup scheduled)" ascii
        $a3 = "launched via getLaunchIntentForPackage" ascii
        $a4 = "AutoOpenPoller" ascii
        $a5 = "register FAILED: " ascii
        $a6 = "com.mobile.core.service." ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}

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

rule Packer_assets_i_loader_dex
{
    meta:
        id = "36418c18-e329-533c-82d0-0e20fe13cd0c"
        family = "RatHat"
        kind = "shared packer"
        layer = "inside"
        description = "Packer stub that unpacks code from random asset names through an assets_i folder. Shared: seen on RatHat, ArcticRAT and BTMOB RAT. It does not prove a family"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/rathat.html"
        hash = "04c96f9c8b293a412b43cd397f5e279eb033ac0363a338ee2990b623c687143f"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = ".assets_i.backup" ascii
        $a2 = ".assets_i.ready.tmp" ascii
        $a3 = ".assets_i.stage" ascii
        $a4 = ".assets_i.lock" ascii
        $b = "Ldalvik/system/InMemoryDexClassLoader;" ascii
    condition:
        uint32(0) == 0x0a786564 and filesize < 300KB and all of them
}

rule RatHat_ShellAccWatcher_installer_dex
{
    meta:
        id = "8945178a-dbbd-5a7a-9e3f-3f00a66a69d7"
        family = "RatHat"
        kind = "installer"
        layer = "inside"
        description = "Installer used by RatHat: shell service that waits until the victim turns accessibility on and reports it"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/rathat.html"
        hash = "0d745d5b0b638d8da2456de2ef4a3527e4c12111a7c013f70139bdffb268cf92"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = "ShellAccWatcher" ascii
        $a2 = "shell_acc_watcher" ascii
        $a3 = "AccWatcher.onWake error" ascii
        $a4 = "accessibility_enabled reported successfully for " ascii
        $a5 = "accessibility_enabled queued into shell_stats_outbox for " ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}

rule Remo_GoldFactory_Android_2026_dex
{
    meta:
        id = "26dc6299-21d5-5ca0-9ae9-e944f5637a4e"
        family = "Remo"
        kind = "RAT"
        layer = "inside"
        description = "Remo (GoldFactory) Android banking RAT, 2026 builds: inner DEX after dpt-shell unpacking; config and API strings are stored as bitwise-NOT UTF-16 (U+FFxx) constants"
        author = "TAJ APPS"
        date = "2026-12-21"
        reference = "https://tajapps.com/research/remo.html"
        hash = "2ed58052ecdba417e28aa400b1326b64f2d1a2096134db7e39a7fd7a3c3f1be4"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
    $ns1 = "Landroidx/core/remo/" ascii
    $ns2 = "Lcom/anydesk/adcontrol/ControlService;" ascii
    $ns3 = "Lcom/igg/andr/" ascii
    $api_add = { EF BF 90 EF BE 9B EF BE 9A EF BE 89 EF BE 96 EF BE 9C EF BE 9A EF BF 90 EF BE 9E EF BE 9B EF BE 9B EF BE B0 EF BE 8D EF BE AA EF BE 8F EF BE 9B EF BE 9E EF BE 8B EF BE 9A EF BE BB EF BE 9A EF BE 89 EF BE 96 EF BE 9C EF BE 9A }  // ~"/device/addOrUpdateDevice"
    $api_kbd = { EF BF 90 EF BE 9B EF BE 9A EF BE 89 EF BE 96 EF BE 9C EF BE 9A EF BF 90 EF BE 8C EF BE 9E EF BE 89 EF BE 9A EF BE B4 EF BE 9A EF BE 86 EF BE 9D EF BE 90 EF BE 9E EF BE 8D EF BE 9B EF BE BA EF BE 89 EF BE 9A EF BE 91 EF BE 8B }  // ~"/device/saveKeyboardEvent"
    $api_txt = { EF BF 90 EF BE 9B EF BE 9A EF BE 89 EF BE 96 EF BE 9C EF BE 9A EF BF 90 EF BE 8C EF BE 9E EF BE 89 EF BE 9A EF BE AC EF BE 9C EF BE 8D EF BE 9A EF BE 9A EF BE 91 EF BE AB EF BE 9A EF BE 87 EF BE 8B }  // ~"/device/saveScreenText"
    $cfg_push = { EF BE 8C EF BE 9C EF BE 8D EF BE 9A EF BE 9A EF BE 91 EF BE AF EF BE 8A EF BE 8C EF BE 97 EF BE B2 EF BE 90 EF BE 9B EF BE 9A }  // ~"screenPushMode"
    $cfg_janus = { EF BE 95 EF BE 9E EF BE 91 EF BE 8A EF BE 8C EF BE A8 EF BE 8C EF BE AA EF BE 8D EF BE 93 }  // ~"janusWsUrl"
    $ovl_pattern = { EF BE 8A EF BE 91 EF BE 93 EF BE 90 EF BE 9C EF BE 94 EF BE A0 EF BE 8F EF BE 9E EF BE 8B EF BE 8B EF BE 9A EF BE 8D EF BE 91 }  // ~"unlock_pattern"
    $ovl_face = { EF BE 99 EF BE 9E EF BE 9C EF BE 9A EF BE A0 EF BE 8D EF BE 9A EF BE 9C EF BE 90 EF BE 98 EF BE 91 EF BE 96 EF BE 8B EF BE 96 EF BE 90 EF BE 91 }  // ~"face_recognition"
  condition:
    uint32(0) == 0x0A786564 and $ns1 and 1 of ($ns2, $ns3) and 3 of ($api_*, $cfg_*, $ovl_*)
}

rule TwinGuard_RAT_dex
{
    meta:
        id = "f38a96c1-b402-5018-9f0c-8640a9d22086"
        family = "TwinGuard"
        kind = "RAT"
        layer = "inside"
        description = "TwinGuard Android RAT: makes a second app device owner through the phone's own ADB"
        author = "TAJ APPS"
        date = "2026-12-27"
        reference = "https://tajapps.com/research/twinguard.html"
        hash = "a21623c10e493c3afb3ddfaab6d9a935c2dd8f6874ab725c0719979bee78e044"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $p1 = "com.android.safe.guard" ascii
        $p2 = "BDeviceOwnerProvisioningReceiver" ascii
        $p3 = "IAutomationUserService" ascii
        $e1 = "MDM_ACCOUNT_HOST_FREEZE_FAILED" ascii
        $e2 = "ADB_NOTIFICATION_SNOOZE_FAILED" ascii
        $e3 = "wireless-uiautomation-callbacks" ascii
        $u1 = "/api/device-clients/activate-b" ascii
        $u2 = "/ws/remote/control" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}

rule Ykauyu_RAT_payload_dex
{
    meta:
        id = "ddfac3ba-0643-5d87-9926-e25ca439db31"
        family = "Ykauyu RAT"
        kind = "RAT"
        layer = "inside"
        description = "Ykauyu RAT payload (com.yk.manager code base): Socket.IO events, UPI PIN capture, lock-screen credential theft"
        author = "TAJ APPS"
        date = "2026-12-21"
        reference = "https://tajapps.com/research/ykauyu-rat.html"
        hash = "b86fe935a1a28b8d6f55f9be3538cf6b353518d9c0bdb55a52f2c536cc289477"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $pkg   = "Lcom/yk/manager/" ascii
        $a11y  = "YKAccessibilityService" ascii
        $ime   = "YKInputMethodService" ascii
        $ev1   = "device:capturedLockPassword" ascii
        $ev2   = "device:npciConfig" ascii
        $ev3   = "command:setupAdbPairing" ascii
        $npci  = "[JL11-NPCI]" ascii
        $vpn   = "G08VpnSinkholeService" ascii
        $api1  = "/api/web-payment-pin" ascii
        $api2  = "/api/version?adminCode=" ascii
    condition:
        uint32(0) == 0x0a786564 and $pkg and 5 of ($a11y, $ime, $ev1, $ev2, $ev3, $npci, $vpn, $api1, $api2)
}

rule Ykauyu_RAT_dropper_dex
{
    meta:
        id = "9660d686-a0df-5df0-a836-4b11fe7f5675"
        family = "Ykauyu RAT"
        kind = "dropper"
        layer = "inside"
        description = "Ykauyu RAT dropper (com.app.shell): installs assets/raw.apk via PackageInstaller behind a Play services VPN sinkhole"
        author = "TAJ APPS"
        date = "2026-12-21"
        reference = "https://tajapps.com/research/ykauyu-rat.html"
        hash = "b86fe935a1a28b8d6f55f9be3538cf6b353518d9c0bdb55a52f2c536cc289477"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $cls1 = "Lcom/app/shell/Yv2kVpnService;" ascii
        $cls2 = "Lcom/app/shell/BroadcastHub" ascii
        $raw  = "raw.apk" ascii
        $pi   = "setInstallReason" ascii
        $ui   = ".ui.LoadingActivity" ascii
        $pg   = /update_page_[a-z]{2}(_[A-Z]{2})?\.html/ ascii
    condition:
        uint32(0) == 0x0a786564 and $cls1 and $raw and $pi and 2 of ($cls2, $ui, $pg)
}
