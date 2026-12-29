rule EXNACE_fake_trading_app
{
    meta:
        id = "d24bd7c2-07f9-51f1-af85-22c3b13c8a5c"
        family = "EXNACE"
        kind = "fake app"
        layer = "inside"
        description = "EXNACE fake crypto and NFT trading app: the com.exnace.notebook code"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/exnace.html"
        hash = "a3b0da477462f9db6c01e5cd618b64b44c52edbd04ed8db73de943bfd796dd23"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a = "Lcom/exnace/notebook/base/BaseActivity$WebAppBridge;" ascii
        $b = "Lcom/exnace/notebook/base/BaseActivity$MediaAccept;" ascii
        $c = "Lcom/exnace/notebook/UserHelperActivity;" ascii
        $d = "Lcom/exnace/notebook/MainActivity;" ascii
    condition:
        $dex at 0 and 2 of ($a, $b, $c, $d)
}
