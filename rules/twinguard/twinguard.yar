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
