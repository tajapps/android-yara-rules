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
