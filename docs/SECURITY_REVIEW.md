# Security review

Netra was reviewed at the end of each stage of its development and before the
release. The reviewers were AI agents that had not written the code and began
without knowledge of its history. **No human security auditor has examined
Netra.** Each confirmed defect in the code was reproduced by a failing test
where a test can show it, then fixed.

## Before the release

Two reviews of commit `6594b6f` on 30 December 2026: one of all trust
boundaries, one of requirements, documentation and packaging. Neither found a
critical defect.

| Severity | Finding | Outcome |
|---|---|---|
| High | A default report could quote page titles, redirect targets and certificate prefixes in findings about a baseline. | Fixed. Reports that hide something now keep only text known to be harmless. `TestDefaultReportOfRealScansNamesNothing` |
| Medium | A digest that a finding referred to could be tried against all private addresses if the change itself was not in the report. | Fixed: such references are left out. `TestIdentifiersCannotBeReversed` |
| Medium | Made-up host names followed the order of addresses; in a whole /24, `host-57` was `.57`. | Fixed: random order for names and rows, and no times of single observations. |
| Medium | A server that insists on encryption but refused Netra's handshake was called "Web page without encryption". | Fixed. `TestRefusedHandshakeIsNotPlainHTTP`, `TestRefusedPlainRequestIsNoPage` |
| Medium | A schedule was accepted whose approval ends before its first scan. | Fixed: refused, with the reason. `TestScheduleOutlivesNoApproval` |
| Medium | The documentation said that monitoring ends at logout. On most systems it does not. | Corrected in the documentation, command line and dashboard. |
| Medium | Networks could not be named, and settings could not be changed from the program. | Added. `TestNetworksHaveNames`, `TestSave`, `TestSettingsAndNetworksThroughAPI` |
| Low | Host names in server headers stayed in reports; a replaced address could look like another one. | Fixed. `TestReplacedAddressIsNotAnother` |
| Low | Self-signed certificates without authority rights were described as issued by someone else. | Fixed. `TestSelfSignedWithoutAuthority` |
| Low | Implausible times of imported files were accepted; imported HTTPS was shown as HTTP. | Fixed. `TestImportedTimesAndEncryption` |
| Low | `netra stop` could stop a Netra started meanwhile. | Fixed: it waits for the process it asked. |
| Low | Failed attempts were missing in the coverage of reports; findings for several host names looked the same; some texts misled. | Fixed. |
| Low | No secret scan, fuzzing or packaging in the automatic checks. | Added. |

A third reviewer then checked the corrections in commit `688c633`. It found no
critical or high defect, but some in the corrections themselves:

| Severity | Finding | Outcome |
|---|---|---|
| Medium | Very short host names, such as `pc`, and interface names with unusual characters stayed in reports. | Fixed. `TestNamesOfEveryFormAreHidden` |
| Medium | Names that are ordinary words, also from certificates, were replaced everywhere, so that a report could say `name-1` instead of `web`. | Fixed: fields are replaced exactly, and texts by Netra stay, apart from the reason why a run ended. `TestNamesDoNotRewriteTheReport` |
| Medium | The job that publishes a release needed a file that did not exist. | Added, and checked before publishing. |
| Low | Reports with addresses but without names showed paths of redirects and descriptive certificate subjects; imported service names and exact certificate times stayed. | Fixed. `TestAddressesWithoutNamesHideWhatPagesSay`, `TestOnlyKnownServicesKeepTheirNames`, `TestCertificateTimesAreDates` |
| Low | A server that declined the handshake and said nothing else was not recognised as speaking TLS. | Fixed. `TestRefusedHandshakeAlone` |
| Low | Settings saved at the same moment could undo each other; two networks could get the same name; names outlived their network. | Fixed. `TestSaveTogether`, `TestNetworkNamesAreUnique`, `TestNetworkNamesEndWithTheirRuns` |
| Low | A database from an earlier development version lacked a table. | Fixed. `TestOlderDatabaseIsMigrated` |
| Low | A settings file with an error can only be corrected by hand. | Accepted; the message names the file and the error. |

A fourth reviewer checked these corrections and all boundaries once more in the
release candidate, commit `44ede9d`. There was no critical or high defect:

| Severity | Finding | Outcome |
|---|---|---|
| Medium | The finding about an interrupted scan named the network interface in default reports. The corrections above had introduced this. | Fixed. `TestInterruptedScanHidesTheInterface` |
| Medium | GitHub would have built the release with an older Go 1.27 than the one tested. | Fixed: the version is given exactly. |
| Medium | A report with names listed applications of another network with the same addresses. | Fixed. `TestReportLeavesOutOtherNetworks` |
| Low | Databases of some development builds could not be opened. | Fixed. `TestDatabaseOfADevelopmentBuildOpens` |
| Low | A program could give a profile a name that default reports showed. | Fixed. |
| Low | The publishing job did not check that the tag is on the main branch. | Fixed. |
| Low | Only the default gateway is recognised by its hardware address; some limits of reports were not described. | Described in [LIMITATIONS](LIMITATIONS.md). |

The corrections of this last round were tested, but not reviewed independently.

## Earlier stages

| Stage | Result |
|---|---|
| Scope, routes and limits | Defects in the watch over network changes and in what counts as an incomplete scan were fixed, among others: a change during the last attempt went unnoticed (`TestChangeDuringLastAttempt`). |
| Storage, inventory and command line | Among others: a prepared backup could bring its own approvals (`TestRestoreForgedAuthority`); a revocation from another process did not reach a scan in progress (`TestRevokeFromAnotherProcess`); one hostile certificate could make a whole scan unstorable (`TestOneHostileCertificateCostsNothing`). |
| Dashboard and launcher | No critical or high finding. Six medium ones, among others: identifiers in reports, scans that failed without a word, and an installer that replaced files it had not written. All fixed. |

## Known and accepted

These are described in [LIMITATIONS](LIMITATIONS.md):

- the moment between the check of a route and the connection
- another user of the computer listening on the port while Netra is stopped
- programs of the same user can read Netra's data
- unusual secrets that no rule recognises
- a route that changes only after the last attempt of a scan is not noticed

## Automatic checks

| Check | What it covers |
|---|---|
| `make vuln`, `npm audit` | known vulnerabilities in the Go and web packages: none on 30 December 2026 |
| `make secrets` | credentials in the whole history: none |
| `make race` | data races: none |
| `make fuzz` | see [THREAT_MODEL_VERIFICATION](THREAT_MODEL_VERIFICATION.md#fuzzing) |
| `internal/archtest` | which packages can open connections and start programs |
