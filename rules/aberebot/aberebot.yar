rule Aberebot_dex
{
    meta:
        id = "080514a1-9100-513b-b773-9e925bd7b0ef"
        family = "Aberebot"
        kind = "banking trojan"
        layer = "inside"
        description = "Aberebot (Escobar) banking trojan: messages that it sends to its Telegram bot. First described by Cyble"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/aberebot.html"
        hash = "b27e363d2365ea2cc02ce83fd92f62d0035b676b1a5b6d0a4ae91b07840fc4f9"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "A new target is online!%0ABOT ID: " ascii
        $s2 = "Hourly Bot Check%0ABOT ID: " ascii
        $s3 = "New SMS Received!%0ABOT ID: " ascii
        $s4 = "%0ABanking Apps%0A---" ascii
        $s5 = "%0AStatus: ONLINE" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them
}
