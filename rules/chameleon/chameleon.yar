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
