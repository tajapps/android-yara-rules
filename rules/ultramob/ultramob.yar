rule UltraMob_dex
{
    meta:
        id = "4934ae7e-88a6-53b1-b97d-7c0baa9cfdef"
        family = "UltraMob"
        kind = "spyware"
        layer = "inside"
        description = "UltraMob spyware: files and tables for the stolen data, Italian messages. First described by Osservatorio Nessuno"
        author = "TAJ APPS"
        date = "2026-12-29"
        reference = "https://tajapps.com/research/ultramob.html"
        hash = "6ccc01957469c36c64f0cf4d2b4667399fb6d85be95ed9ae04c694fcb1a4bae5"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $s1 = "\x0cSmsFile.json\x00" ascii
        $s2 = "\x0eCallsFile.json\x00" ascii
        $s3 = "\x10Screenshots.json\x00" ascii
        $s4 = "\x1aCALL_AND_SMS_RETRIEVED_KEY\x00" ascii
        $s5 = "DELETE FROM MessengerScreenshot" ascii
        $s6 = "/FacebookMessengerParser" ascii
        $s7 = "/MySocketTelegramChatData;" ascii
        $s8 = "Nuovo SMS inviato: " ascii
        $s9 = "Nuovo SMS ricevuto: " ascii
    condition:
        uint32(0) == 0x0a786564 and 4 of them
}
