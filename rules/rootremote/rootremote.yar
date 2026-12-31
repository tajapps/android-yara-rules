rule RootRemote_bootstrap_dex
{
    meta:
        id = "19c65678-159e-57de-bf3c-0cc9ccb10d62"
        family = "RootRemote"
        kind = "root kit and RAT"
        layer = "inside"
        description = "RootRemote: first stage that roots the phone and installs the agent, by its own names in the code"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $dex = "dex\n"
        $a = "Lio/rootremote/bootstrap/" ascii
        $b = "/data/local/tmp/rootremote" ascii
        $c = "io.rootremote.AGENT_TOKEN" ascii
        $d = "/dev/CveSuNewBridge" ascii
        $e = "rootremote/rr-agent-arm64" ascii
    condition:
        $dex at 0 and 3 of ($a, $b, $c, $d, $e)
}

rule RootRemote_agent_elf
{
    meta:
        id = "6de17edc-a04d-599a-a4fd-e37ea99e6b0c"
        family = "RootRemote"
        kind = "RAT"
        layer = "unpacked"
        description = "RootRemote: the Go remote-control agent (rr-agent-arm64)"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "rootremote/internal/device" ascii
        $b = "/api/agent/wallet-secrets" ascii
        $c = "/api/agent/input-sessions" ascii
        $d = "SealWalletBundle" ascii
        $e = "wallet-harvest.dex" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule RootRemote_CveSuNew_native
{
    meta:
        id = "598cf5e4-3251-5fe8-b02f-6d5e6c3feed8"
        family = "RootRemote"
        kind = "root kit"
        layer = "inside"
        description = "RootRemote: native parts of the CveSuNew root kit"
        author = "TAJ APPS"
        date = "2026-12-31"
        reference = "https://tajapps.com/research/rootremote.html"
        hash = "483df5d5411401e5a48e2d1615b6ab65520d72ffa27858b81b584a6cb6fc042e"
        license = "DRL 1.1"
        license_url = "https://github.com/SigmaHQ/Detection-Rule-License"
    strings:
        $a = "Java_io_cvesunew_sdk_" ascii
        $b = "CveSuNewConfig/v1" ascii
        $c = "/dev/CveSuNewBootstrapLock" ascii
        $d = "cvesunew_core_main" ascii
        $e = "any-signature-cvesu" ascii
        $f = "CVESUNEW_SHELL_LIBRARY" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}
