# Changelog

## 2027-01-01, second release
- New family: a repacked imToken wallet with a hidden plug-in that reads the recovery phrase from the screen. 2 new rules, now 55 rules for 34 families and kits. They match all 14 copies we have and nothing else in our tests.

## 2027-01-01
- New family: NFCRelay, an NFC bank card relay that poses as GovCERT Austria and, in a version first described by [Jeroen Gui](https://jeroengui.be/blog/fake-ncsc-app-nfc-bank-card-relay/), as the Dutch NCSC. 2 new rules, now 53 rules for 33 families and kits.

## 2026-12-31
- New: RootRemote, 3 rules: the first stage, the remote-control agent, and the CveSuNew root kit (CVE-2026-43284). Now 51 rules for 32 families and kits. They match all seven known apps and nothing else in our tests.

## 2026-12-30
- New family: KoppelTap, an NFC card relay against bank customers in the Netherlands and Spain. 2 new rules, now 48 rules for 31 families and kits.

## 2026-12-29, third release
- New: `tools/open_vault.py` opens the shared "Shell" installer and shows the hidden app.
- `Shell_VPN_installer_dex` has its own family entry and links to its report. The detection did not change.

## 2026-12-29, second release
- 18 new rules, now 46 rules for 30 families and kits.
- New families: Aberebot, Albiriox, Alien, BasBanke, Brokewell, Chameleon, Coper (Octo), ERMAC and Hook, Godfather, Oscorp (UBEL), SpyNote (CraxsRAT), SURXRAT, TgToxic, UltraMob, Vultur.
- GhostBat RAT: the 2026 line. RatHat: the app itself, not only its installer.
- `Shell_VPN_installer_dex`: an installer that several malware families share.
- README: an example of `scan_apk.py`, and a list of other good Android rules.

## 2026-12-29
- First release: 28 rules for 14 families and kits.
