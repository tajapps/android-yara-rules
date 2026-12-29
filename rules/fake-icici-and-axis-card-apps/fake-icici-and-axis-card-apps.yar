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
