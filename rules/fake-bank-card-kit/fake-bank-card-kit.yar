rule Shell_VPN_installer_dex
{
    meta:
        id = "6ce0023b-8e96-5506-9e08-21a8c94ae2bc"
        family = "Fake bank card kit"
        kind = "shared installer"
        layer = "inside"
        description = "Installer shell that opens a blocking VPN and installs a hidden second app. Several malware families use it: RatHat, a fake bank card kit from India, fake mParivahan apps"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/fake-bank-card-kit.html"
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
