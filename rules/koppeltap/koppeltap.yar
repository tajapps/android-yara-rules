rule KoppelTap_NFC_relay_reader_dex
{
    meta:
        id = "4acb73ab-666d-527b-bb72-bdb5f5f6a74d"
        family = "KoppelTap"
        kind = "NFC card relay"
        layer = "inside"
        description = "KoppelTap Android NFC card relay, victim-side app (Dutch and Spanish builds of com.nfcrelay.send): JSON message names and screen text class in classes.dex"
        author = "TAJ APPS"
        date = "2026-12-30"
        reference = "https://tajapps.com/research/koppeltap.html"
        hash = "68992d46dbbc2485de427eb4c048d219b10bb8d52b17665c3f8dc018e9e4adac"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $m1 = "card_push" ascii fullword
        $m2 = "card_live" ascii fullword
        $m3 = "live_ok" ascii fullword
        $m4 = "vault_req" ascii fullword
        $m5 = "vault_res" ascii fullword
        $m6 = "apdu_req" ascii fullword
        $m7 = "apdu_res" ascii fullword
        $m8 = "status_req" ascii fullword
        $m9 = "ctrl_ok" ascii fullword
        $t1 = "ScanLang(subtitle=" ascii
        $t2 = ", waitThreats=" ascii
        $t3 = ", pinWrongBlocked=" ascii
        $t4 = ", codeCopyHint=" ascii
        $p1 = "Lcom/nfcrelay/send/SendActivity;" ascii
    condition:
        $dex at 0 and (6 of ($m*) or 3 of ($t*) or ($p1 and 2 of ($m*, $t*)))
}

rule KoppelTap_NFC_relay_apk
{
    meta:
        id = "ae259c60-8931-54e7-8d92-685d35e3e9cf"
        family = "KoppelTap"
        kind = "NFC card relay"
        layer = "apk"
        description = "KoppelTap Android NFC card relay: APK signed with the developer's own 'Relay Debug' certificate (serial and name, uncompressed in the APK signing block)"
        author = "TAJ APPS"
        date = "2026-12-30"
        reference = "https://tajapps.com/research/koppeltap.html"
        hash = "68992d46dbbc2485de427eb4c048d219b10bb8d52b17665c3f8dc018e9e4adac"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $serial = { 02 09 00 93 56 CF A9 A8 87 7C E2 }
        $cn = "Relay Debug" ascii
        $block = "APK Sig Block 42" ascii
    condition:
        uint32(0) == 0x04034b50 and all of them
}
