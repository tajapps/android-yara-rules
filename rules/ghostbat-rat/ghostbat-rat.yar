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
