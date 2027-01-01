rule NFCRelay_lezer_dex
{
    meta:
        id = "847b7b2b-fcbf-57b1-8a3c-fead4cf607c0"
        family = "NFCRelay"
        kind = "NFC card relay"
        layer = "inside"
        description = "NFCRelay Android bank card relay (fake Dutch NCSC app described by Jeroen Gui on 24 December 2026, fake GovCERT Austria app): own Dutch log texts, class names and message words in classes.dex"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/nfcrelay-govcert.html"
        hash = "c7f194b57b024cf51bd1aeb317285aed4367f1ae38be0232dfcf03e45e0d4114"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $c1 = "Lcom/nfcrelay/app/KaartLezer;" ascii
        $c2 = "Lcom/nfcrelay/app/Sleutels;" ascii
        $c3 = "Lcom/nfcrelay/app/Relay;" ascii
        $l1 = "GEBLOKKEERD door het paneel" ascii
        $l2 = "DEFINITIEF GESTOPT: " ascii
        $l3 = "opdracht geweigerd: geen koppeling" ascii
        $l4 = "pincode gevraagd door de automaat" ascii
        $l5 = "slot bezet door een andere installatie - opnieuw over " ascii
        $l6 = "pas weg tijdens opdracht" ascii
        $l7 = "handtekening wijkt af - app geweigerd" ascii
        $m1 = "PINRESULT " ascii fullword
        $m2 = "NETRTT " ascii
        $m3 = "PINVAL " ascii
    condition:
        $dex at 0 and (4 of ($l*) or (2 of ($c*) and 2 of ($m*, $l*)))
}

rule NFCRelay_config_dex
{
    meta:
        id = "d6429fcc-e048-5cd0-aacd-63f18cf46597"
        family = "NFCRelay"
        kind = "NFC card relay"
        layer = "inside"
        description = "NFCRelay Android bank card relay: names of the kit's hidden settings (server, ports, pair, app and server id) together with its own Dutch names, in classes.dex"
        author = "TAJ APPS"
        date = "2027-01-01"
        reference = "https://tajapps.com/research/nfcrelay-govcert.html"
        hash = "c7f194b57b024cf51bd1aeb317285aed4367f1ae38be0232dfcf03e45e0d4114"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $f1 = "ENC_PAIR_ID" ascii fullword
        $f2 = "ENC_SERVER_ID" ascii fullword
        $f3 = "ENC_APP_ID" ascii fullword
        $f4 = "ENC_PORTS" ascii fullword
        $f5 = "ENC_SIG" ascii fullword
        $n1 = "sha-256 ontbreekt" ascii
        $n2 = "T_AUTOMAAT_OPEN" ascii fullword
        $n3 = "KAART_UITLEZING" ascii fullword
    condition:
        $dex at 0 and 4 of ($f*) and 1 of ($n*)
}
