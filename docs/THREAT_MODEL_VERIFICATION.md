# Threat model verification

For each threat considered in the design: whether the protection was verified,
by which tests, and which risk remains. All named tests run in `make check`,
except the fuzz targets (`make fuzz`). Names in quotation marks are tests of the
dashboard.

"Verified" means that these tests passed on the release commit. It does not
mean that no defect is left.

| | Threat | Status | Evidence | What remains |
|---|---|---|---|---|
| T01 | A scan without permission, or of the wrong targets | VERIFIED | `TestPreviewZeroConnections`, `TestExactDedupExclusions`, `TestNoWorkBeforeApproval`, `TestCLIRequiresApproval` | Netra cannot know whether permission was really given. |
| T02 | DNS, redirects or a proxy lead traffic elsewhere | VERIFIED | `TestDNSPinnedAndRejectUnapproved`, `TestRebindingRefused`, `TestProxyEnvironmentIgnored`, `TestNoRedirectFollow`, `TestLabScan` | Netra makes no DNS queries; host names are the user's statements. |
| T03 | The network or route changes after approval | VERIFIED | `TestNetworkIdentityChanged`, `TestRouteChangedBeforeDial`, `TestRouteWatchedInFlight`, `TestLabRouteChange`, `TestLabBindFailsClosed`, `TestExpiryAndRouteChangePause`, `TestExpiredApproval`, `TestNetworkChangeStopsRun` | The kernel can change a route between the check and the connection; the socket stays bound to the interface. |
| T04 | A scope that is larger than meant | VERIFIED | `TestRFC1918Only`, `TestRejectPublicIPv6VPN`, `TestPlanLowerBound`, `TestBudgetPreviewWarns`, `FuzzTargets` | Limited profiles miss services. |
| T05 | Too much load on network or computer | VERIFIED | `TestGlobal32Concurrent`, `TestGlobal20AttemptsPerSecond`, `TestPerTargetLimit`, `TestRunDeadline`, `TestSimultaneousJobsShareBudget`, `TestOneScannerPerStateDirectory` | Two data directories mean two sets of limits. |
| T06 | Malformed answers from the network | VERIFIED | `TestGreetingSizeTimeout`, `Test64KiBCapAndDecompression`, `TestEndlessResponsesAreCut`, `TestCertificateNamesAreBounded`, `FuzzClassifyGreeting`, `FuzzReadPage` | Unknown defects in parsers of the Go library. |
| T07 | A web request has an effect on the server | VERIFIED | `TestRootOnlyAndNoCookies`, `TestNoCredentialOrCommandWrite` | A server can be built so that even `GET /` changes something. |
| T08 | Secrets in what services say about themselves | VERIFIED | `TestSensitiveMetadata`, `TestHostileTitleAndSecret`, `TestNoRawGreetingStored`, `TestNoSyntheticSecretAtRest`, `TestSyntheticSecretAllFormats`, `FuzzText` | Recognition by name and shape misses unusual secrets. |
| T09 | An unsafe command for an external scanner | NOT APPLICABLE | `TestImportBoundaries`, `TestUnverifiedAdapterDisabled` | Netra starts no scanner. Only the packages that open the browser and the background process may start programs. |
| T10 | An external scanner leaves the approved scope | NOT APPLICABLE | `TestUnverifiedAdapterDisabled`, `TestMissingToolImportOnly` | Running one is switched off, because it could not be held to the checks. |
| T11 | A hostile file to import | VERIFIED | `TestOversizeMalformedAndDeepXML`, `TestInvalidRecords`, `TestOutOfScopeImportNotLive`, `TestImportStaysSeparate`, `FuzzImport` | An imported file can state anything; it stays marked as an import. |
| T12 | A device mistaken for another | VERIFIED | `TestSameIPNewDeviceUncertain`, `TestMACRandomization`, `TestDifferentNetworkNoMerge`, `TestAnotherDeviceInheritsNothing` | Hardware addresses can be changed or copied. |
| T13 | A service or weakness that is not there | VERIFIED | `TestAmbiguousOrMalformedUnknown`, `TestPortNotVulnerability`, `TestUnavailableEvidence` | Greetings and titles can be false. |
| T14 | "Gone" or "changed" without grounds | VERIFIED | `TestPartialNeverRemoved`, `TestDifferentScopeUnknown`, `TestNoResponseNotDisconnected`, `TestUnknownNotAbsent`, `TestHostStatementsNeedTheRightPorts` | Changes that reverse themselves between two scans are missed. |
| T15 | A web endpoint credited to the wrong application | VERIFIED | `TestDifferentVhostsSameIP`, `TestAppMoveUserConfirmed`, `TestApplicationsAndLinks`, `TestAnnotationsNotObserved`, `TestSuggestLinks` | The user can be wrong; such statements are marked as the user's. |
| T16 | Scans continue that nobody wants | VERIFIED | `TestStartupNoImplicitMonitoring`, `TestStopCancelsAllJobs`, `TestMinimum15Minutes`, `TestNoOverlap`, `TestRevokeStopsRunningScan`, `TestCancelDoesNotStopBackgroundMonitoring`, "a schedule survives closing the page" | Monitoring goes on after the page is closed, as the page says. |
| T17 | Another website uses the local API | VERIFIED | `TestLoopbackOnly`, `TestHostOriginAndCSRF`, `TestCookieAloneRejected`, `TestHeaders` | A compromised browser is out of reach. |
| T18 | A session or launch link is stolen or used again | VERIFIED | `TestAtomicTokenReplay`, `TestTokenExpires`, `TestExpiredRestartRevoked`, `TestStreamDoesNotKeepSessionAlive`, `TestSSEAuthNoQuerySecret`, `TestDownloadRequiresAuth`, `TestOpenKeepsTokenOffCommandLines` | Programs of the same user can read session data. While Netra is stopped, another user can listen on its port. |
| T19 | The local API is flooded | VERIFIED | `TestRequestLimits`, `TestBounded`, `TestBoundedRequests`, `TestGlobalBudgetOverlappingJobs`, `TestCancellationReleases` | Other local programs can use up the computer. |
| T20 | Injection into a page, terminal or spreadsheet | VERIFIED | `TestHostileHTMLInert`, `TestCSVFormulaNeutralization`, `TestTerminalControlAndCSV`, `TestNoExternalResources`, "hostile titles are text" | Unusual spreadsheet programs may read text differently. |
| T21 | An unsafe link in the dashboard | VERIFIED | `TestLinkScheme`, "unsafe addresses never become links", "hostile titles are text" | What the opened site does is outside Netra. |
| T22 | The database is read, damaged or redirected | VERIFIED | `TestPrivatePathsAndSymlink`, `TestTransactionRollback`, `TestMigrationBackupRestores`, `TestRestoreForgedAuthority`, `TestRestoreOverDamagedDatabase` | The same user can change the data; it is not tamper-proof. |
| T23 | The disk fills up | VERIFIED | `TestDBLimitAndCleanupAtLimit`, `TestWALBounds`, `TestConcurrentAccess`, `TestDisableWhenFull` | Netra limits its own files, not those of others. |
| T24 | A shared report tells too much | VERIFIED | `TestReportCoverageConfidence`, `TestFieldsAndHostPrivacy`, `TestApprovedHostnamesAreMinimized`, `TestIdentifiersCannotBeReversed`, `TestIssuerCannotNameTheHost`, `TestDefaultReportOfRealScansNamesNothing`, `TestNamesOfEveryFormAreHidden`, `TestNoOverwrite` | A reader who knows the network can recognise it by its ports and services. |
| T25 | A tampered dependency, build or release | PARTLY VERIFIED | `make vuln`, `npm audit`, `make licenses-check`, two identical builds in `make release`, secret scan | Releases are not signed. What runs on GitHub is recorded there, not here. |
| T26 | Claims that the tests do not support | VERIFIED | uncached tests, no skipped mandatory test, tests of the test boundaries (`TestCheckDetectsViolations`), independent AI reviews | AI reviews and tests do not prove the absence of defects. |

## Fuzzing

15 minutes for each target on 30 December 2026: `FuzzImport` on commit `688c633`,
the others on `8a13589`. The code they test is the same in the release. No
failure was found.

| Target | Input | Executions |
|---|---|---|
| `FuzzImport` | Nmap XML | 68,365,121 |
| `FuzzTargets` | addresses and networks of a scope | 20,726,347 |
| `FuzzClassifyGreeting` | service greetings | 8,213,551 |
| `FuzzReadPage` | HTTP responses and pages | 9,526,744 |
| `FuzzText` | removal of secrets from text | 334,578 |

`FuzzText` checks five fields per execution, each with every rule for secrets,
and is therefore slower.

## Not verified

- Firefox and other browsers, and browsers installed as a snap or flatpak
- A second user account on the same computer
- Kernels other than the one the tests ran on
- Wireless networks and real network hardware
