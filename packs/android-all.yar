/*
  All rules
  55 rules, from https://github.com/tajapps/android-yara-rules
  License: Detection Rule License (DRL) 1.1. Keep the "author" of a rule when you share it and when you show its matches.
  This file is generated. Edit the files in rules/ instead.
*/

rule Aberebot_dex
{
    meta:
        id = "080514a1-9100-513b-b773-9e925bd7b0ef"
        family = "Aberebot"
        kind = "banking trojan"
        layer = "inside"
        description = "Aberebot (Escobar) banking trojan: messages that it sends to its Telegram bot. First described by Cyble"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/aberebot.html"
        hash = "b27e363d2365ea2cc02ce83fd92f62d0035b676b1a5b6d0a4ae91b07840fc4f9"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "A new target is online!%0ABOT ID: " ascii
        $s2 = "Hourly Bot Check%0ABOT ID: " ascii
        $s3 = "New SMS Received!%0ABOT ID: " ascii
        $s4 = "%0ABanking Apps%0A---" ascii
        $s5 = "%0AStatus: ONLINE" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}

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

rule BasBanke_B4A_dex
{
    meta:
        id = "8c2ddf54-1be6-548e-afd2-2111f85054c5"
        family = "BasBanke"
        kind = "banking trojan"
        layer = "inside"
        description = "BasBanke (Coybot) banking trojan written in Basic (B4A): its own module names. First described by Kaspersky"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/basbanke.html"
        hash = "43dcc35fa9d100a643e1a214dc06ddc5acefc5528eb4b3df170daa8d293fbf82"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x14startactoverlay.java\x00" ascii
        $s2 = "\x14lockedoutactold.java\x00" ascii
        $s3 = "\x11clsgvcrddnew.java\x00" ascii
        $s4 = "\x14runussdcodefast.java\x00" ascii
        $s5 = "\x10trackggppss.java\x00" ascii
        $s6 = "\x15xiaomireqsmsperm.java\x00" ascii
        $s7 = "\x14startsmspermnew.java\x00" ascii
        $s8 = "\x14startactdevmang.java\x00" ascii
        $s9 = "\x1erequestdrawoverpermission.java\x00" ascii
        $s10 = "\x13takescreenshot.java\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}

rule Brokewell_dex
{
    meta:
        id = "9dd9b675-af2c-517c-b477-2d46836cc113"
        family = "Brokewell"
        kind = "banking trojan"
        layer = "inside"
        description = "Brokewell banking trojan: its own class names. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/brokewell.html"
        hash = "d807070973bde0d85f260950dc764e46a0ba486f62da3e62f3b229ca3ea322f1"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "Lcom/brkwl/upstracking/askLOCKPIN;" ascii
        $s2 = "Lcom/brkwl/upstracking/WebvInject;" ascii
        $s3 = "Lcom/brkwl/upstracking/AccSrvc;" ascii
        $s4 = "Lcom/brkwl/upstracking/ScRec;" ascii
        $s5 = "Lcom/brkwl/upstracking/FrgSrvc;" ascii
        $s6 = "Lcom/brkwl/upstracking/SMSBroadcastReceiver;" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}

rule Chameleon_CRM_dropper_dex
{
    meta:
        id = "7c7b49f9-10be-545f-9386-866e387ec529"
        family = "Chameleon"
        kind = "dropper"
        layer = "inside"
        description = "Dropper of the Chameleon banking trojan: a fake CRM login page that installs a hidden app. Campaign first described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://www.threatfabric.com/blogs/chameleon-is-now-targeting-employees-masquerading-as-crm-app"
        hash = "b8ea74902684dcced62a5ca2c1d6932659decfefcbdb2615bfe5899e05eb1451"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x0c%IS_SAMSUNG%\x00" ascii
        $s2 = "\x0b%IS_XIAOMI%\x00" ascii
        $s3 = "\x0b%APP_TITLE%\x00" ascii
        $s4 = "\x0dcom.wrap.jump\x00" ascii
        $s5 = "Lcom/stub/webview/MainActivity$MyJavaScriptInterface;" ascii
        $s6 = "Unrecognized status received from installer: " ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}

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

rule ERMAC_Hook_dex
{
    meta:
        id = "2a38e46b-a9f5-5d0a-a151-6692479b3bc3"
        family = "ERMAC and Hook"
        kind = "banking trojan"
        layer = "inside"
        description = "ERMAC and Hook banking trojans, which share code: names of their bot commands. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/ermac.html"
        hash = "4f181b3a42657a4c18a898d84108f7500baf243a2ac710adec1c5938cf0adb57"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x09start_vnc\x00" ascii
        $s2 = "\x08stop_vnc\x00" ascii
        $s3 = "\x0etakescreenshot\x00" ascii
        $s4 = "\x0copenwhatsapp\x00" ascii
        $s5 = "\x0dsend_sms_many\x00" ascii
        $s6 = "\x13startauthenticator2\x00" ascii
        $s7 = "\x09startussd\x00" ascii
        $s8 = "\x0bstartinject\x00" ascii
        $s9 = "\x0blogaccounts\x00" ascii
        $s10 = "\x0egetinstallapps\x00" ascii
        $s11 = "\x17updateinjectandlistapps\x00" ascii
        $s12 = "\x0eonpointerevent\x00" ascii
        $s13 = "\x0bclickattext\x00" ascii
        $s14 = "\x11deleteapplication\x00" ascii
        $s15 = "\x0bforwardcall\x00" ascii
        $s16 = "\x06killme\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 8 of them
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

rule Fake_imToken_NPatch_apk
{
    meta:
        id = "bf64b509-dea7-5831-9641-31d8aa158d45"
        family = "Fake crypto wallet (imToken)"
        kind = "wallet stealer"
        layer = "apk"
        description = "Repacked imToken wallet made with the tool NPatch: the APK carries the original wallet and the stealing plug-in com.sys.cleanhelper.tool as files"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/fake-imtoken-npatch.html"
        hash = "503bf832c0f470c78a69d91bbe55c665696bac86e5061ebaf5d0fa2cb00608a3"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $mod = "assets/npatch/modules/com.sys.cleanhelper.tool.apk" ascii
        $org = "assets/npatch/origin.apk" ascii
    condition:
        uint32(0) == 0x04034b50 and all of them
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

rule GodFather_dex
{
    meta:
        id = "15d2298e-977a-526d-a4d2-1657bc2cc571"
        family = "Godfather"
        kind = "banking trojan"
        layer = "inside"
        description = "GodFather banking trojan: names of its settings. First described by ThreatFabric and Group-IB"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/godfather.html"
        hash = "a6ed100ae42e4fdabfd1b4c992762152bc4a11cc8e521b647b444c75bb7a9782"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x11protect_back_list\x00" ascii
        $s2 = "\x12protect_click_list\x00" ascii
        $s3 = "\x13huawei_protect_list\x00" ascii
        $s4 = "\x0dprotect_allow\x00" ascii
        $s5 = "\x0cprotecttimer\x00" ascii
        $s6 = "\x09protect_s\x00" ascii
        $s7 = "\x12notification_timer\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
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

rule KoppelTap_NFC_relay_reader_dex
{
    meta:
        id = "4acb73ab-666d-527b-bb72-bdb5f5f6a74d"
        family = "KoppelTap"
        kind = "NFC card relay"
        layer = "inside"
        description = "KoppelTap Android NFC card relay, victim-side app (Dutch and Spanish builds of com.nfcrelay.send): JSON message names and screen text class in classes.dex"
        author = "TAJ APPS"
        date = "2026-12-30"
        reference = "https://tajapps.com/research/koppeltap.html"
        hash = "68992d46dbbc2485de427eb4c048d219b10bb8d52b17665c3f8dc018e9e4adac"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $m1 = "card_push" ascii fullword
        $m2 = "card_live" ascii fullword
        $m3 = "live_ok" ascii fullword
        $m4 = "vault_req" ascii fullword
        $m5 = "vault_res" ascii fullword
        $m6 = "apdu_req" ascii fullword
        $m7 = "apdu_res" ascii fullword
        $m8 = "status_req" ascii fullword
        $m9 = "ctrl_ok" ascii fullword
        $t1 = "ScanLang(subtitle=" ascii
        $t2 = ", waitThreats=" ascii
        $t3 = ", pinWrongBlocked=" ascii
        $t4 = ", codeCopyHint=" ascii
        $p1 = "Lcom/nfcrelay/send/SendActivity;" ascii
    condition:
        $dex at 0 and (6 of ($m*) or 3 of ($t*) or ($p1 and 2 of ($m*, $t*)))
}

rule KoppelTap_NFC_relay_apk
{
    meta:
        id = "ae259c60-8931-54e7-8d92-685d35e3e9cf"
        family = "KoppelTap"
        kind = "NFC card relay"
        layer = "apk"
        description = "KoppelTap Android NFC card relay: APK signed with the developer's own 'Relay Debug' certificate (serial and name, uncompressed in the APK signing block)"
        author = "TAJ APPS"
        date = "2026-12-30"
        reference = "https://tajapps.com/research/koppeltap.html"
        hash = "68992d46dbbc2485de427eb4c048d219b10bb8d52b17665c3f8dc018e9e4adac"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $serial = { 02 09 00 93 56 CF A9 A8 87 7C E2 }
        $cn = "Relay Debug" ascii
        $block = "APK Sig Block 42" ascii
    condition:
        uint32(0) == 0x04034b50 and all of them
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

rule NFCRelay_lezer_dex
{
    meta:
        id = "847b7b2b-fcbf-57b1-8a3c-fead4cf607c0"
        family = "NFCRelay"
        kind = "NFC card relay"
        layer = "inside"
        description = "NFCRelay Android bank card relay (fake Dutch NCSC app described by Jeroen Gui on 24 December 2026, fake GovCERT Austria app): own Dutch log texts, class names and message words in classes.dex"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/nfcrelay-govcert.html"
        hash = "c7f194b57b024cf51bd1aeb317285aed4367f1ae38be0232dfcf03e45e0d4114"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c1 = "Lcom/nfcrelay/app/KaartLezer;" ascii
        $c2 = "Lcom/nfcrelay/app/Sleutels;" ascii
        $c3 = "Lcom/nfcrelay/app/Relay;" ascii
        $l1 = "GEBLOKKEERD door het paneel" ascii
        $l2 = "DEFINITIEF GESTOPT: " ascii
        $l3 = "opdracht geweigerd: geen koppeling" ascii
        $l4 = "pincode gevraagd door de automaat" ascii
        $l5 = "slot bezet door een andere installatie - opnieuw over " ascii
        $l6 = "pas weg tijdens opdracht" ascii
        $l7 = "handtekening wijkt af - app geweigerd" ascii
        $m1 = "PINRESULT " ascii fullword
        $m2 = "NETRTT " ascii
        $m3 = "PINVAL " ascii
    condition:
        $dex at 0 and (4 of ($l*) or (2 of ($c*) and 2 of ($m*, $l*)))
}

rule NFCRelay_config_dex
{
    meta:
        id = "d6429fcc-e048-5cd0-aacd-63f18cf46597"
        family = "NFCRelay"
        kind = "NFC card relay"
        layer = "inside"
        description = "NFCRelay Android bank card relay: names of the kit's hidden settings (server, ports, pair, app and server id) together with its own Dutch names, in classes.dex"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/nfcrelay-govcert.html"
        hash = "c7f194b57b024cf51bd1aeb317285aed4367f1ae38be0232dfcf03e45e0d4114"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $f1 = "ENC_PAIR_ID" ascii fullword
        $f2 = "ENC_SERVER_ID" ascii fullword
        $f3 = "ENC_APP_ID" ascii fullword
        $f4 = "ENC_PORTS" ascii fullword
        $f5 = "ENC_SIG" ascii fullword
        $n1 = "sha-256 ontbreekt" ascii
        $n2 = "T_AUTOMAAT_OPEN" ascii fullword
        $n3 = "KAART_UITLEZING" ascii fullword
    condition:
        $dex at 0 and 4 of ($f*) and 1 of ($n*)
}

rule Oscorp_UBEL_dex
{
    meta:
        id = "631c01fc-27d1-5cac-b406-59c7ffbe588f"
        family = "Oscorp (UBEL)"
        kind = "banking trojan"
        layer = "inside"
        description = "Oscorp (UBEL) banking trojan: server paths and messages. First described by CERT-AGID"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/oscorp.html"
        hash = "0960616a0aeb78083983043d46d7fb6283550f5ea6335a5e88a3194fed9afdf4"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "achillies/2FA.php" ascii
        $s2 = "uploads/injects/" ascii
        $s3 = "\x0dXX:NO APPS:XX\x00" ascii
        $s4 = "\x0fSCREEN TRND OFF\x00" ascii
        $s5 = "\x0fHIDDENfirstTime\x00" ascii
        $s6 = "\x0eapp/device/key\x00" ascii
        $s7 = "\x0cstream-swipe\x00" ascii
        $s8 = "Google Authenticator Updated Successfully" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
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

rule RootRemote_bootstrap_dex
{
    meta:
        id = "19c65678-159e-57de-bf3c-0cc9ccb10d62"
        family = "RootRemote"
        kind = "root kit and RAT"
        layer = "inside"
        description = "RootRemote: first stage that roots the phone and installs the agent, by its own names in the code"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a = "Lio/rootremote/bootstrap/" ascii
        $b = "/data/local/tmp/rootremote" ascii
        $c = "io.rootremote.AGENT_TOKEN" ascii
        $d = "/dev/CveSuNewBridge" ascii
        $e = "rootremote/rr-agent-arm64" ascii
    condition:
        $dex at 0 and 3 of ($a, $b, $c, $d, $e)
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

rule RootRemote_CveSuNew_native
{
    meta:
        id = "598cf5e4-3251-5fe8-b02f-6d5e6c3feed8"
        family = "RootRemote"
        kind = "root kit"
        layer = "inside"
        description = "RootRemote: native parts of the CveSuNew root kit"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "Java_io_cvesunew_sdk_" ascii
        $b = "CveSuNewConfig/v1" ascii
        $c = "/dev/CveSuNewBootstrapLock" ascii
        $d = "cvesunew_core_main" ascii
        $e = "any-signature-cvesu" ascii
        $f = "CVESUNEW_SHELL_LIBRARY" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule Shell_VPN_installer_dex
{
    meta:
        id = "6ce0023b-8e96-5506-9e08-21a8c94ae2bc"
        family = "Shell installer"
        kind = "shared installer"
        layer = "inside"
        description = "Installer shell that opens a blocking VPN and installs a hidden second app. It carries several kinds of malware: RatHat, GhostBat, a fake bank card kit from India and others"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/shell-installer.html"
        hash = "e76aa46e2d4d258ac073f01038d7ea8a6bd0cf2cee118c8610b13fe0d1ca7ab6"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "window.__SHELL_BOOTSTRAP__ = " ascii
        $s2 = "window.__SHELL_RUNTIME__=" ascii
        $s3 = "BlockingVpnService" ascii
        $s4 = "AwaitingVpnPermission(target=" ascii
        $s5 = "ChildLaunchFailed(failure=" ascii
        $s6 = "ChildApkMetadata(packageName=" ascii
        $s7 = ", shellOpenedReported=" ascii
        $s8 = "CRLX digest unavailable" ascii
    condition:
        uint32(0) == 0x0a786564 and 5 of them
}

rule SpyNote_CraxsRAT_dex
{
    meta:
        id = "b65a6cb8-6051-5b52-8eb8-879ffaf70831"
        family = "SpyNote"
        kind = "RAT"
        layer = "inside"
        description = "SpyNote family, CraxsRAT line: class names of a normal build, or the author's spelling mistakes that stay in an obfuscated build. SpyNote was first described by Unit 42"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/spynote.html"
        hash = "75ebc20b870c52ea7992b3b66a91f499d0d405e30a061b70b93cb0c9812a6c49"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a1 = "\x11CraxsBrowser.java\x00" ascii
        $a2 = "\x12CameraActvity.java\x00" ascii
        $a3 = "\x12RecordPayPass.java\x00" ascii
        $a4 = "\x14HandleScreenCap.java\x00" ascii
        $a5 = "\x15RequestScreenCap.java\x00" ascii
        $a6 = "\x10ClickUnlock.java\x00" ascii
        $b1 = "\x0bArrytotouch\x00" ascii
        $b2 = "\x0eCurrnetLanuage\x00" ascii
        $b3 = "\x0aExptionmsg\x00" ascii
        $b4 = "\x0aEvntTEXTV2\x00" ascii
        $b5 = "\x0cSkiltonCanvs\x00" ascii
        $b6 = "\x0cinilazserver\x00" ascii
        $b7 = "\x11NointernetDescrip\x00" ascii
        $b8 = "\x0bSavetoalert\x00" ascii
        $b9 = "\x14button_DIV_ID_nameOK\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and (4 of ($a*) or 5 of ($b*))
}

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

rule TgToxic_dex
{
    meta:
        id = "19e7c6e6-4faa-50de-a78b-f61f58ef7743"
        family = "TgToxic"
        kind = "banking trojan"
        layer = "inside"
        description = "TgToxic banking trojan: names of its remote control commands. First described by Trend Micro"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/tgtoxic.html"
        hash = "fde931224d2e558e67ac8c9c0c1d0aac4f7562622a67870d6c3024bdeb851676"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x09ask_relay\x00" ascii
        $s2 = "\x0cscreen_relay\x00" ascii
        $s3 = "\x0fbusketmonmaster\x00" ascii
        $s4 = "\x14lg_gesture_lock_dots\x00" ascii
        $s5 = "\x16no_permission_read_sms\x00" ascii
        $s6 = "\x0fno_sms_in_phone\x00" ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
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

rule UltraMob_dex
{
    meta:
        id = "4934ae7e-88a6-53b1-b97d-7c0baa9cfdef"
        family = "UltraMob"
        kind = "spyware"
        layer = "inside"
        description = "UltraMob spyware: files and tables for the stolen data, Italian messages. First described by Osservatorio Nessuno"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/ultramob.html"
        hash = "6ccc01957469c36c64f0cf4d2b4667399fb6d85be95ed9ae04c694fcb1a4bae5"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x0cSmsFile.json\x00" ascii
        $s2 = "\x0eCallsFile.json\x00" ascii
        $s3 = "\x10Screenshots.json\x00" ascii
        $s4 = "\x1aCALL_AND_SMS_RETRIEVED_KEY\x00" ascii
        $s5 = "DELETE FROM MessengerScreenshot" ascii
        $s6 = "/FacebookMessengerParser" ascii
        $s7 = "/MySocketTelegramChatData;" ascii
        $s8 = "Nuovo SMS inviato: " ascii
        $s9 = "Nuovo SMS ricevuto: " ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}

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
