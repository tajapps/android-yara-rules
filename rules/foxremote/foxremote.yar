rule FoxRemote_payload_dex
{
    meta:
        id = "fc9481df-062d-5d08-b285-cdee6720798a"
        family = "FoxRemote"
        kind = "RAT"
        layer = "unpacked"
        description = "FoxRemote payload (Portuguese-language Android RAT): WebSocket C2 service, reverse SSH tunnel to ADB, WebView keylogger"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/foxremote.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $c1 = "/nucleo/ServicoComandoControle;" ascii
        $c2 = "/assistencia/PonteAssistenciaUI;" ascii
        $c3 = "/servicos/GerenciadorTunelSSH;" ascii
        $s1 = "TunelFoxRemote" ascii
        $s2 = "__foxKeylogInstalled" ascii
        $s3 = "MobileControlPanel/2.0" ascii
        $s4 = "fox_live_projection" ascii
        $s5 = "tunnelsvc" ascii
        $s6 = "preset_blocklist.txt" ascii
        $s7 = "studio_config.json" ascii
    condition:
        uint32(0) == 0x0a786564 and 2 of ($c*) and 3 of ($s*)
}

rule FoxRemote_dropper_dex
{
    meta:
        id = "86bbec99-50d7-5fde-b7bd-1b38d4a599c4"
        family = "FoxRemote"
        kind = "dropper"
        layer = "inside"
        description = "FoxRemote dropper: decrypts assets/cdb989c9 (AES-GCM) and installs it behind a VPN that cuts Google Play off"
        author = "TAJ APPS"
        date = "2026-12-23"
        reference = "https://tajapps.com/research/foxremote.html"
        hash = "bb9563eee83304743a6cc4ac18a64d192c7e0a4c73b8219ae001889ceaa70d3d"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $v1 = "/VpnKillService;" ascii
        $v2 = "/DropperVpnService;" ascii
        $a1 = "cdb989c9" ascii
        $a2 = "playstore_ui.html" ascii
        $a3 = "Install Guard ativo" ascii
        $a4 = "dropper_blocklist.txt" ascii
        $a5 = "de_egito_prefs" ascii
        $a6 = "cdb9Decrypt" ascii
    condition:
        uint32(0) == 0x0a786564 and $v1 and $v2 and 3 of ($a*)
}
