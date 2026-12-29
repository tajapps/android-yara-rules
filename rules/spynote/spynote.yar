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
