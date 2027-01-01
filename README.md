# Android YARA rules

Free, open source YARA rules for Android malware. 55 rules for 34 families and kits, written by hand from the code of real samples.

```console
$ python3 tools/scan_apk.py b86fe935.apk
b86fe935.apk
  MATCH Ykauyu_RAT_dropper_dex  (author: TAJ APPS)
        in b86fe935.apk > classes.dex
        https://tajapps.com/research/ykauyu-rat.html
  MATCH Ykauyu_RAT_payload_dex  (author: TAJ APPS)
        in b86fe935.apk > assets/raw.apk > classes.dex
        https://tajapps.com/research/ykauyu-rat.html
```

This is real output for a [sample of the Ykauyu RAT](https://bazaar.abuse.ch/sample/b86fe935a1a28b8d6f55f9be3538cf6b353518d9c0bdb55a52f2c536cc289477/). The malware hides a second app inside the first. One command found both. Plain YARA with the same rules finds nothing in this APK, because the code inside is compressed.

- **Tested.** Every rule ran against 2,817 different Android apps and 1,630 unpacked code files. No rule matched any of the 407 harmless apps among them. The table below shows what each rule matched.
- **Clear about what to scan.** YARA sees an APK as one compressed file, so many rules find nothing when you scan the APK directly. Each rule says which layer it needs.
- **Explained.** Every rule links to a public analysis of the malware. Many families were discovered by other companies: the rules name who described them first, where we know it.

Also on the web, with search: https://tajapps.com/research/yara/

## Use it

```bash
git clone https://github.com/tajapps/android-yara-rules
cd android-yara-rules
pip install yara-python
python3 tools/scan_apk.py suspicious.apk
```

`scan_apk.py` scans the APK and every code file, library, web page and archive inside it, in memory. It runs nothing and writes nothing.

`tools/open_vault.py` opens the installer that [several malware groups share](https://tajapps.com/research/shell-installer.html): it prints the settings and the hash of the hidden app, and runs nothing.

With plain YARA, choose the pack for what you have:

| Pack | For |
|---|---|
| [`packs/android-all.yar`](https://raw.githubusercontent.com/tajapps/android-yara-rules/main/packs/android-all.yar) | everything |
| [`packs/android-apk.yar`](https://raw.githubusercontent.com/tajapps/android-yara-rules/main/packs/android-apk.yar) | a normal APK: scan the file **and** the files inside it after unzipping |
| [`packs/android-unpacked.yar`](https://raw.githubusercontent.com/tajapps/android-yara-rules/main/packs/android-unpacked.yar) | decrypted DEX files and memory dumps |

`index.json` holds the same data for tools: name, family, layer, author, reference, sample hash and test result.

## The rules

"Matched in our test" counts different files in our test on 2026-12-29. It shows that a rule works, not how common the malware is.

| Family | Rule | Scan | Kind | Matched in our test |
|---|---|---|---|---|
| [Aberebot](rules/aberebot/aberebot.yar) | `Aberebot_dex` | files inside the APK | banking trojan | 1 app and 1 unpacked code file |
| [AccWatcher](rules/accwatcher/accwatcher.yar) | `AccWatcher_loader_dex` | files inside the APK | loader | 3 apps and 1 unpacked code file |
| [AccWatcher](rules/accwatcher/accwatcher.yar) | `AccWatcher_payload_dex` | unpacked code | RAT | 1 file that we unpacked by hand |
| [AccWatcher](rules/accwatcher/accwatcher.yar) | `AccWatcher_watcher` | unpacked code | helper | 1 file that we unpacked by hand |
| [Albiriox](rules/albiriox/albiriox.yar) | `Albiriox_dex` | files inside the APK | banking trojan | 1 app |
| [Alien](rules/alien/alien.yar) | `Alien_dex` | unpacked code | banking trojan | 1 unpacked code file |
| [ArcticRAT](rules/arcticrat/arcticrat.yar) | `ArcticRAT_payload_dex` | unpacked code | RAT | 1 app and 1 unpacked code file |
| [BasBanke](rules/basbanke/basbanke.yar) | `BasBanke_B4A_dex` | files inside the APK | banking trojan | 1 app |
| [Brokewell](rules/brokewell/brokewell.yar) | `Brokewell_dex` | files inside the APK | banking trojan | 1 app |
| [Chameleon](rules/chameleon/chameleon.yar) | `Chameleon_CRM_dropper_dex` | files inside the APK | dropper | 1 app |
| [Coper (Octo)](rules/coper-octo/coper-octo.yar) | `Octo_Coper_dex` | files inside the APK | banking trojan | 1 app and 1 unpacked code file |
| [DossierTap](rules/dossiertap/dossiertap.yar) | `DossierTap_NFC_relay_reader_dex` | files inside the APK | NFC relay | 1 app and 1 unpacked code file |
| [ERMAC and Hook](rules/ermac-and-hook/ermac-and-hook.yar) | `ERMAC_Hook_dex` | files inside the APK | banking trojan | 1 app |
| [EXNACE](rules/exnace/exnace.yar) | `EXNACE_fake_trading_app` | files inside the APK | fake app | 1 app |
| [Fake crypto wallet (imToken)](rules/fake-crypto-wallet-imtoken/fake-crypto-wallet-imtoken.yar) | `Fake_imToken_seed_stealer_plugin_dex` | unpacked code | wallet stealer | 14 apps |
| [Fake crypto wallet (imToken)](rules/fake-crypto-wallet-imtoken/fake-crypto-wallet-imtoken.yar) | `Fake_imToken_NPatch_apk` | APK file | wallet stealer | 14 apps |
| [Fake ICICI and Axis card apps](rules/fake-icici-and-axis-card-apps/fake-icici-and-axis-card-apps.yar) | `India_AryanAppStore_dropper_apk` | APK file | dropper | 1 app |
| [Fake ICICI and Axis card apps](rules/fake-icici-and-axis-card-apps/fake-icici-and-axis-card-apps.yar) | `India_AryanAppStore_dropper_code` | files inside the APK | dropper | 1 app |
| [Fake ICICI and Axis card apps](rules/fake-icici-and-axis-card-apps/fake-icici-and-axis-card-apps.yar) | `India_Infotech_stealer_dex` | unpacked code | card stealer | 1 file that we unpacked by hand |
| [Fake ICICI and Axis card apps](rules/fake-icici-and-axis-card-apps/fake-icici-and-axis-card-apps.yar) | `India_RBL_user_stealer_dex` | unpacked code | card stealer | 1 unpacked code file |
| [FoxRemote](rules/foxremote/foxremote.yar) | `FoxRemote_payload_dex` | unpacked code | RAT | 2 files that we unpacked by hand |
| [FoxRemote](rules/foxremote/foxremote.yar) | `FoxRemote_dropper_dex` | files inside the APK | dropper | 2 apps |
| [GhostBat RAT](rules/ghostbat-rat/ghostbat-rat.yar) | `GhostBat_Chatee_stealer_dex` | unpacked code | RAT | 1 file that we unpacked by hand |
| [GhostBat RAT](rules/ghostbat-rat/ghostbat-rat.yar) | `Fake_mParivahan_dropper_loader_dex` | unpacked code | dropper | 7 unpacked code files |
| [GhostBat RAT](rules/ghostbat-rat/ghostbat-rat.yar) | `GhostBat_2026_sms_sync_dex` | unpacked code | RAT | 3 apps and 28 unpacked code files |
| [GhostBat RAT](rules/ghostbat-rat/ghostbat-rat.yar) | `MobileCore_installer_dex` | files inside the APK | shared installer | 1,018 apps and 396 unpacked code files |
| [Gigabud](rules/gigabud/gigabud.yar) | `Gigabud_VFixed_dropper_apk` | APK file | dropper | 29 apps |
| [Gigabud](rules/gigabud/gigabud.yar) | `Gigabud_JGAPKENC_dropper_dex` | files inside the APK | dropper | 29 apps and 26 unpacked code files |
| [Godfather](rules/godfather/godfather.yar) | `GodFather_dex` | files inside the APK | banking trojan | 2 apps |
| [KIO dropper kit](rules/kio-dropper-kit/kio-dropper-kit.yar) | `KIO_dropper_netshield_keylib` | files inside the APK | dropper | 177 apps |
| [KIO dropper kit](rules/kio-dropper-kit/kio-dropper-kit.yar) | `KIO_dropper_fake_screens` | files inside the APK | dropper | 189 apps |
| [KoppelTap](rules/koppeltap/koppeltap.yar) | `KoppelTap_NFC_relay_reader_dex` | files inside the APK | NFC card relay | 2 apps and 1 unpacked code file |
| [KoppelTap](rules/koppeltap/koppeltap.yar) | `KoppelTap_NFC_relay_apk` | APK file | NFC card relay | 2 apps |
| [NetAxiom](rules/netaxiom/netaxiom.yar) | `NetAxiom_payload_dex` | unpacked code | RAT | 1 file that we unpacked by hand |
| [NetAxiom](rules/netaxiom/netaxiom.yar) | `NetAxiom_payload_apk` | unpacked code | RAT | 1 file that we unpacked by hand |
| [NetAxiom](rules/netaxiom/netaxiom.yar) | `VPN_installer_nativejavademo_dex` | unpacked code | shared installer | 1 unpacked code file |
| [NFCRelay](rules/nfcrelay/nfcrelay.yar) | `NFCRelay_lezer_dex` | files inside the APK | NFC card relay | 1 app and 1 unpacked code file |
| [NFCRelay](rules/nfcrelay/nfcrelay.yar) | `NFCRelay_config_dex` | files inside the APK | NFC card relay | 1 app and 1 unpacked code file |
| [Oscorp (UBEL)](rules/oscorp-ubel/oscorp-ubel.yar) | `Oscorp_UBEL_dex` | files inside the APK | banking trojan | 1 app |
| [RatHat](rules/rathat/rathat.yar) | `Packer_assets_i_loader_dex` | files inside the APK | shared packer | 455 apps and 151 unpacked code files |
| [RatHat](rules/rathat/rathat.yar) | `RatHat_ShellAccWatcher_installer_dex` | files inside the APK | installer | 82 apps |
| [RatHat](rules/rathat/rathat.yar) | `RatHat_app_dex` | unpacked code | RAT | 1 app and 17 unpacked code files |
| [Remo](rules/remo/remo.yar) | `Remo_GoldFactory_Android_2026_dex` | files inside the APK | RAT | 8 apps |
| [RootRemote](rules/rootremote/rootremote.yar) | `RootRemote_bootstrap_dex` | files inside the APK | root kit and RAT | 7 apps and 8 unpacked code files |
| [RootRemote](rules/rootremote/rootremote.yar) | `RootRemote_agent_elf` | unpacked code | RAT | 7 files that we unpacked by hand |
| [RootRemote](rules/rootremote/rootremote.yar) | `RootRemote_CveSuNew_native` | files inside the APK | root kit | 7 apps |
| [Shell installer](rules/shell-installer/shell-installer.yar) | `Shell_VPN_installer_dex` | files inside the APK | shared installer | 109 apps and 1 unpacked code file |
| [SpyNote](rules/spynote/spynote.yar) | `SpyNote_CraxsRAT_dex` | files inside the APK | RAT | 1 app and 2 unpacked code files |
| [SURXRAT](rules/surxrat/surxrat.yar) | `SURXRAT_dex` | files inside the APK | RAT | 1 app |
| [TgToxic](rules/tgtoxic/tgtoxic.yar) | `TgToxic_dex` | files inside the APK | banking trojan | 7 apps |
| [TwinGuard](rules/twinguard/twinguard.yar) | `TwinGuard_RAT_dex` | files inside the APK | RAT | 1 app and 1 unpacked code file |
| [UltraMob](rules/ultramob/ultramob.yar) | `UltraMob_dex` | files inside the APK | spyware | 4 apps |
| [Vultur](rules/vultur/vultur.yar) | `Vultur_dex` | files inside the APK | banking trojan | 1 app |
| [Ykauyu RAT](rules/ykauyu-rat/ykauyu-rat.yar) | `Ykauyu_RAT_payload_dex` | files inside the APK | RAT | 2 apps |
| [Ykauyu RAT](rules/ykauyu-rat/ykauyu-rat.yar) | `Ykauyu_RAT_dropper_dex` | files inside the APK | dropper | 2 apps |

**False matches:** None. No rule matched any of the 407 harmless apps in the test: 350 random apps from F-Droid and 57 that we checked ourselves. If you find a wrong match, please tell us.

Rules of the kind "shared installer" or "shared packer" find a tool that several malware families use. They do not prove a family.

## License: free, with credit

[Detection Rule License (DRL) 1.1](LICENSE). You may use, change and share the rules, also in commercial products. In return:

- keep the `author` field when you share a rule, and link to this repository;
- **show the author when you show a match**, for example `NetAxiom_payload_dex (TAJ APPS)`.

A line you can copy: `YARA rules by TAJ APPS, https://github.com/tajapps/android-yara-rules, DRL 1.1`

## Help

- A wrong match or a missed sample: open an issue. Please send hashes, never files.
- Your own rule: see [CONTRIBUTING.md](CONTRIBUTING.md). Your name stays on it.

## Other good Android rules

We do not copy rules from other people. These sources are worth using next to ours (checked on 29 December 2026):

- [APKiD](https://github.com/rednaga/APKiD): finds packers, protectors, obfuscators and anti-emulator checks in APK, DEX and ELF files. Use it first: it tells you whether you must unpack the app.
- [gemesa/threat-detection-rules](https://github.com/gemesa/threat-detection-rules): rules for the Android versions of XLoader (MoqHao) and for a fake Chrome updater.
- [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/): Android family pages with references, and rules for some of them, for example Anatsa, FluBot and FinFisher.
- [Koodous](https://koodous.com/rulesets): a community for Android malware with many public rule sets.
- [YARAhub](https://yaraify.abuse.ch/yarahub/): community rules by abuse.ch, for all platforms.
- [Yara-Rules/rules](https://github.com/Yara-Rules/rules/tree/master/deprecated/Android): old Android rules, marked as deprecated by the project. Useful for old families; most need the Androguard module of YARA.

Do you know a good source that is missing? Please open an issue.

## Limits

A rule finds what it was written for. New builds can escape it, and no match does not mean that an app is clean. This repository contains no malware.
