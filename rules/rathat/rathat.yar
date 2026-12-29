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
