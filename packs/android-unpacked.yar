/*
  Rules for unpacked code: decrypted DEX files and memory
  16 rules, from https://github.com/tajapps/android-yara-rules
  License: Detection Rule License (DRL) 1.1. Keep the "author" of a rule when you share it and when you show its matches.
  This file is generated. Edit the files in rules/ instead.
*/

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

rule Fake_imToken_seed_stealer_plugin_dex
{
    meta:
        id = "1be6ac28-92cb-51ad-bab5-4bc03235d855"
        family = "Fake crypto wallet (imToken)"
        kind = "wallet stealer"
        layer = "unpacked"
        description = "Plug-in (Xposed module) inside a repacked imToken wallet that copies the recovery phrase and the private key; classes.dex of com.sys.cleanhelper.tool"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/fake-imtoken-npatch.html"
        hash = "bbfe24d8b7d6294200d4982083ea59c9e139e3606dd19bff4011478b336a0446"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c1 = "Lcom/phone/plugin/hook/plugin/TestHookPlugin$SecretSession;" ascii
        $m1 = "syncBackupMnemonic" ascii fullword
        $m2 = "syncImportSecret" ascii fullword
        $m3 = "mMnemonicSession" ascii fullword
        $m4 = "mPrivateKeySession" ascii fullword
        $m5 = "mBackupMaskSeen" ascii fullword
        $m6 = "onImportWatcherText" ascii fullword
        $m7 = "TXT_VIEW_MNEMONIC" ascii fullword
        $m8 = "startSecretSession" ascii fullword
    condition:
        $dex at 0 and ($c1 or 4 of ($m*))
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

rule GhostBat_2026_sms_sync_dex
{
    meta:
        id = "1f1fd7e3-f466-546e-9c10-813ddc0fd7c9"
        family = "GhostBat RAT"
        kind = "RAT"
        layer = "unpacked"
        description = "GhostBat RAT, 2026 line: SMS sync with a panel, in the app that the dropper installs"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/ghostbat.html"
        hash = "50d963691b9d29ed74478e507d8799a1f0ce08c70622aa4530831c73e766ceb0"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $n1 = "Lcom/veltrix/documents/" ascii
        $n2 = "Lcom/vault/document/" ascii
        $a1 = "SmsBatchReq" ascii
        $a2 = "PanelApi" ascii
        $a3 = "smsSyncRunning" ascii
        $a4 = "triggerSmsSync" ascii
    condition:
        uint32(0) == 0x0a786564 and 1 of ($n*) and 2 of ($a*)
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

rule RatHat_app_dex
{
    meta:
        id = "e13bf956-a6e1-5272-b78f-01ca7d2d3723"
        family = "RatHat"
        kind = "RAT"
        layer = "unpacked"
        description = "RatHat RAT: the app talks to its own local agent through these private paths"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/rathat.html"
        hash = "d3a3ce7902cad343956d626fe0b9027f61cbc9f8700dc8212d0609222cc35f11"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = "/injectionWatcher/addTask" ascii
        $a2 = "/injectionWatcher/syncTasks" ascii
        $a3 = "/injectionWatcher/removeTask" ascii
        $a4 = "/data/local/tmp/acc_paused" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}

rule RootRemote_agent_elf
{
    meta:
        id = "6de17edc-a04d-599a-a4fd-e37ea99e6b0c"
        family = "RootRemote"
        kind = "RAT"
        layer = "unpacked"
        description = "RootRemote: the Go remote-control agent (rr-agent-arm64)"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "rootremote/internal/device" ascii
        $b = "/api/agent/wallet-secrets" ascii
        $c = "/api/agent/input-sessions" ascii
        $d = "SealWalletBundle" ascii
        $e = "wallet-harvest.dex" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}
