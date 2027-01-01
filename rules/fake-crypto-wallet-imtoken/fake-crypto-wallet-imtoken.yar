rule Fake_imToken_seed_stealer_plugin_dex
{
    meta:
        id = "1be6ac28-92cb-51ad-bab5-4bc03235d855"
        family = "Fake crypto wallet (imToken)"
        kind = "wallet stealer"
        layer = "unpacked"
        description = "Plug-in (Xposed module) inside a repacked imToken wallet that copies the recovery phrase and the private key; classes.dex of com.sys.cleanhelper.tool"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/fake-imtoken-npatch.html"
        hash = "bbfe24d8b7d6294200d4982083ea59c9e139e3606dd19bff4011478b336a0446"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c1 = "Lcom/phone/plugin/hook/plugin/TestHookPlugin$SecretSession;" ascii
        $m1 = "syncBackupMnemonic" ascii fullword
        $m2 = "syncImportSecret" ascii fullword
        $m3 = "mMnemonicSession" ascii fullword
        $m4 = "mPrivateKeySession" ascii fullword
        $m5 = "mBackupMaskSeen" ascii fullword
        $m6 = "onImportWatcherText" ascii fullword
        $m7 = "TXT_VIEW_MNEMONIC" ascii fullword
        $m8 = "startSecretSession" ascii fullword
    condition:
        $dex at 0 and ($c1 or 4 of ($m*))
}

rule Fake_imToken_NPatch_apk
{
    meta:
        id = "bf64b509-dea7-5831-9641-31d8aa158d45"
        family = "Fake crypto wallet (imToken)"
        kind = "wallet stealer"
        layer = "apk"
        description = "Repacked imToken wallet made with the tool NPatch: the APK carries the original wallet and the stealing plug-in com.sys.cleanhelper.tool as files"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/fake-imtoken-npatch.html"
        hash = "503bf832c0f470c78a69d91bbe55c665696bac86e5061ebaf5d0fa2cb00608a3"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $mod = "assets/npatch/modules/com.sys.cleanhelper.tool.apk" ascii
        $org = "assets/npatch/origin.apk" ascii
    condition:
        uint32(0) == 0x04034b50 and all of them
}
