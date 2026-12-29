rule ArcticRAT_payload_dex
{
    meta:
        id = "311ad242-d6e7-589b-a004-e77f6fde3b08"
        family = "ArcticRAT"
        kind = "RAT"
        layer = "unpacked"
        description = "ArcticRAT: unpacked main DEX, by its misspelled command names"
        author = "TAJ APPS"
        date = "2026-12-28"
        reference = "https://tajapps.com/research/arcticrat.html"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $s1 = "Attack_costom" ascii
        $s2 = "con_adb_systeam" ascii
        $s3 = "adb_black_hiden" ascii
        $s4 = "AI_ANALICESS_DATA" ascii
        $s5 = "Phsing_data_get" ascii
        $s6 = "ran_som_war_scope" ascii
        $s7 = "auto_cap_systeam_forc_off" ascii
        $s8 = "phisdata||" ascii
    condition:
        $dex at 0 and 4 of ($s*)
}
