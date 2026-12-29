rule DossierTap_NFC_relay_reader_dex
{
    meta:
        id = "ceec1117-0cb3-552b-a760-b9730f4f8a7c"
        family = "DossierTap"
        kind = "NFC relay"
        layer = "inside"
        description = "DossierTap NFC relay reader app (fake BNS / Swiss National Bank build): JSON message names in classes.dex"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/dossiertap.html"
        hash = "14a99cdabda01faa916f4f6b09145da12a07a3ea8b5f05d60caefe7b96a7359b"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = { 64 65 78 0A }
        $m1 = "join_session" ascii
        $m2 = "apdu_cache" ascii
        $m3 = "nfc_lost" ascii
        $m4 = "apdu_response" ascii
        $m5 = "session_joined" ascii
        $m6 = "apdu_command" ascii
        $u1 = "saved_dossier" ascii
        $u2 = "historical_bytes" ascii
        $pkg = "Lcom/mynfcapp/" ascii
    condition:
        $dex at 0 and ( 5 of ($m*) or ( $pkg and 3 of ($m*, $u*) ) )
}
