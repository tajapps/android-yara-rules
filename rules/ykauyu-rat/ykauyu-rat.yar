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
