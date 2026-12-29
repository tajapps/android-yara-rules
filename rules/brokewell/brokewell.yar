rule Brokewell_dex
{
    meta:
        id = "9dd9b675-af2c-517c-b477-2d46836cc113"
        family = "Brokewell"
        kind = "banking trojan"
        layer = "inside"
        description = "Brokewell banking trojan: its own class names. First described by ThreatFabric"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/brokewell.html"
        hash = "d807070973bde0d85f260950dc764e46a0ba486f62da3e62f3b229ca3ea322f1"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "Lcom/brkwl/upstracking/askLOCKPIN;" ascii
        $s2 = "Lcom/brkwl/upstracking/WebvInject;" ascii
        $s3 = "Lcom/brkwl/upstracking/AccSrvc;" ascii
        $s4 = "Lcom/brkwl/upstracking/ScRec;" ascii
        $s5 = "Lcom/brkwl/upstracking/FrgSrvc;" ascii
        $s6 = "Lcom/brkwl/upstracking/SMSBroadcastReceiver;" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}
