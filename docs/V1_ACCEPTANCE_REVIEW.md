# Version 1 acceptance

What version 1 had to do, and what shows that it does. "Pass" means that the
named checks passed on this computer, on the commit that is released. Checks on
GitHub are recorded there. The threats are treated one by one in
[THREAT_MODEL_VERIFICATION](THREAT_MODEL_VERIFICATION.md).

## Requirements

| Requirement | Result | Evidence |
|---|---|---|
| Finds devices, services and web applications without root and without another scanner | Pass | `TestLabScan`, `make smoke`, browser test "find a web service on an unusual port" |
| Directly connected networks; networks behind a gateway only if the user allows them | Pass | `TestRFC1918Only`, `TestRoutedExplicitOnly`, `TestRejectPublicIPv6VPN` |
| Preview, approve, start, watch and cancel a scan | Pass | `TestPreviewZeroConnections`, `TestCLIRequiresApproval`, `TestScanCancelledPartial`, browser tests |
| Devices, services and endpoints with confidence and coverage | Pass | `TestReachableVsUntested`, `TestAmbiguousOrMalformedUnknown`, `TestStateFollowsCoverage` |
| Compare runs; baseline | Pass | `TestNewObservedService`, `TestBaseline`, `TestReportHasBaselineDeviations` |
| Monitoring on request, independent of the browser, stopped by one command | Pass | `TestMonitorRunsAndStops`, `TestStopCancelsAllJobs`, browser test "a schedule survives closing the page" |
| Reports as HTML, CSV and JSON | Pass | `TestReportCoverageConfidence`, `TestDefaultReportOfRealScansNamesNothing`, `TestNamesDoNotRewriteTheReport` |
| Settings from the command line and the dashboard | Pass | `TestSave`, `TestSettingsCommand`, `TestSettingsAndNetworksThroughAPI` |
| Results of an external scanner, or a clear statement why not | Pass | `TestImportedProvenance`, `TestMissingToolImportOnly`; see [ADAPTERS](ADAPTERS.md) |
| Unknown never becomes "absent" or "vulnerable" | Pass | `TestUnknownNotAbsent`, `TestPortNotVulnerability` |
| Dashboard works with the keyboard and on narrow windows, in light and dark | Pass | browser tests with axe at 360, 768 and 1280 pixels |
| Launcher for one user; nothing runs at login | Pass | browser tests of the installer, `make smoke` |
| Reproducible archive with checksum | Pass | `make release` builds twice at different paths and compares |

## Six points decided in the design review

| Point | Result | How it was met |
|---|---|---|
| The preview shows the exact work before any traffic, and one budget covers everything | Pass | `TestPlanLowerBound`, `TestBudgetPreviewWarns`, `TestSimultaneousJobsShareBudget`, `TestRetryCounts` |
| Applications, environments and owners stay apart from observations | Pass, differently | An environment is part of each link, and owner and team are texts of the application, instead of records of their own. `TestAppMoveUserConfirmed`, `TestAnnotationsNotObserved` |
| Approvals bind network, route, methods, limits and time, checked before each connection | Pass, differently | Netra asks no DNS server; the user gives a name with its address. `TestApprovalBindsAllFields`, `TestRouteRechecked`, `TestLabRouteChange` |
| An external scanner runs only if it can be held to the same limits; otherwise import only | Pass | It cannot, so Netra only imports. `TestUnverifiedAdapterDisabled` |
| No page bodies, cookies or credentials are stored; secrets are removed first | Pass | `TestNoSyntheticSecretAtRest`, `TestNoRawGreetingStored`, `TestSyntheticSecretAllFormats` |
| Reachable, silent, untested and unknown are different things | Pass | `TestPartialNeverRemoved`, `TestDifferentScopeUnknown`, `TestNoResponseNotDisconnected` |

## Not verified

- Real networks, Wi-Fi, suspend, and a real change of network
- A schedule that comes due in real time; the tests move the clock
- A real desktop session, logout, and other distributions
- Firefox, screen readers, and browsers installed as a snap or flatpak
- Kernels other than 7.1; the documentation of Linux names 5.7 as the minimum

No human has audited the security of this version.
