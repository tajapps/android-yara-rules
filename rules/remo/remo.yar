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
