# Verifying the Go v2 release

The baseline is v1.3.11. Both builds use the same Go toolchain, Linux
architecture and private network. The checks exercise the existing CLI and
HTTP interface. No throughput or latency comparison was run.

## What the release includes

The seven master fixes remain in place. The release keeps half-close
through a connection limit (#319), checks for unread server bytes (#322),
retains all appended header values (#323), validates CONNECT ports (#324),
logs direct dial error types (#325), ends bodiless responses at the header
section (#335) and logs provider close failures (#355). It keeps the master
workflows, including the PR title check (#343).

No module version changed. The DNS fixtures in `dial_test.go` and
`kdc_dns_test.go` import `golang.org/x/net/dns/dnsmessage`. That makes
`x/net` a direct test dependency. The Unix tunnel code and tests use
`golang.org/x/sys/unix`. The Go toolchain includes its own vendored text
packages. The proxy adds no external `golang.org/x/text` package.

## Comparison with v1.3.11 on contract v2.3.3

I built both binaries with Go 1.27.5 on Linux amd64 and CGO disabled.
I ran the same v2.3.3 wire cases with the same options against each.
Each run used fresh local fixtures. The v1.3.11 total combines the 465
unchanged cases with a separate run of the four new cases. The new
cases check two upstream CONNECT responses, a delayed request with
`-read-timeout 0` and a delayed TLS handshake with `-dial-timeout 0`.
Only the last of these four passed on v1.3.11. The [upgrade guide](upgrading-to-v2.md)
explains the changes and how to adjust a deployment.

| Result | v1.3.11 | v2 |
| --- | ---: | ---: |
| Rules passed | 101 | 234 |
| Rules failed | 133 | 0 |
| Cases passed | 222 | 469 |
| Cases failed | 246 | 0 |
| Cases without a measurement | 1 | 0 |

Of the 246 failures, 35 reported at least one unknown flag. Those cases
show a CLI difference and cannot establish how v1.3.11 would handle the
subsequent request. One FEAT-ERRORS-1 case saw no error head before its
observation limit. All 25 existing flags kept their names and declared
defaults. The new options are `-response-timeout`, `-tunnel-setup-timeout`,
`-password-tries` and `-password-pause`.

### Rules whose result changed

Each row gives the common prefix and every affected suffix. A single
change can account for several rows. For example, a fixture checking
Via can stop before it checks the next request on the same connection.
A pass in both versions establishes agreement with the assertions in
that case. It does not imply identical bytes.

| Prefix | Suffixes | What to check |
| --- | --- | --- |
| STD- | A1, A1.2, A2, A3, B1.2, B3.2 | Via and loop handling, error reuse, hop fields and 407 |
| STD- | C6, C8, C10, E1, E2, E5, E6, E10, E11, I5, M1, M2 | Request syntax, Host, Date, response parsing and framing |
| STD- | D1, D4.2, D7, K4 | CONNECT admission, port policy, refusals and routing on reuse |
| STD- | F2, F2.3, F2.5, G1, G1.2, H3, H4, J1 | Interim responses, TRACE, forwarding and HTTP versions |
| STD- | L1, L1.2, L2.wire | Failed dials and malformed answers on persistent connections |
| FEAT-CLI- | 5–9, 11, 12 | Durations, zero read timeout, empty port lists and listener warnings |
| FEAT-LOG- | 4–6 | Framing warnings, breaker and password events |
| FEAT-AUTH- | 2.wire, 4, 6, 7.wire | Refusals, password size and rejection handling |
| FEAT-BREAKER- | 1.wire, 2.wire, 3.wire | Shared attempts, failures and recovery |
| FEAT-NOPROXY- | 1.wire, 3–7 | Direct requests, Via, forwarding and error responses |
| FEAT-TUNNEL- | 2.wire, 4 | TLS shutdown and opening a fresh tunnel |
| FEAT-KEEPALIVE- | 2–4, 7 | Authentication, request timeouts and HTTP/1.0 |
| FEAT-TLS- | 1, 2, 3.wire | TLS errors and half-close |
| FEAT-ERRORS- | 1–3, 5–7, 9–12, 14, 16 | Local errors, retries, closure and route changes |
| FEAT-FORWARDED- | 1, 3–6 | Forwarding options, User-Agent, repeated fields and whitespace |
| FEAT-LIMITS- | 2, 4 | Request size and response timeout |
| FEAT-RULE- | 1–6, 9, 18–21, 23, 40–45, 47, 48 | CONNECT, TLS close, time limits, shutdown, capacity and logs |
| FEAT-RULE- | 10–17, 30–32, 34–36 | Ticket acquisition, password policy, breaker recovery and 407 |
| FEAT-RULE- | 24–29, 37–39, 50, 51, 53–56 | TLS and dial errors, trust, KDC selection, request types, time and realm |

## Linux checks on contract v2.3.4

- The wire run passed 101 P0, 115 P1 and 20 P2 rules. All 510 cases
  passed, including 47 library cases in FEAT-RULE-50 to FEAT-RULE-59.
  The comparison above retains the earlier suite common to both versions.
- All 17 applicable native checks passed, including KDC discovery
  (FEAT-RULE-49). FEAT-AUTH-10 requires macOS.
- `go mod tidy -diff`, `gofmt`, `go vet ./...` and golangci-lint 2.9.0
  passed. The linter used Go 1.26.0.
- `go test -count=1 -run '^Fuzz' ./...` passed 178 seed cases across
  ten fuzz targets. All ten have ClusterFuzzLite entries. A separate
  one-minute run of the offline KDC reply target passed.
- The six unmodified state machine models passed. All eleven negative
  controls produced the expected counterexamples. The edits to the models are comments only. These checks cover the abstract transitions described in each
  model, including the assumptions in its header.
- `go test -race -count=1 ./...` passed both packages in a fresh network
  namespace with only loopback enabled. I stopped an earlier host run
  after three tests waiting for connection refusal timed out. They were
  `TestHTTP14PipelinedReuseAfterDialFailure`,
  `TestL1_RFC9112_BadGatewayOnConnectionRefused` and
  `TestJ1_RFC9112_HTTP11AdvertisedInProxyGeneratedResponses`.
  The isolated run included all three. On the host a dial to a closed
  loopback port timed out instead of returning a refusal. The same delay
  affected `TestBreakerTripsOnConnectionRefusedWithDueTGTAndMissingPassword`.
  All four passed in isolation and on Linux CI.
- One comparison run of `TestLingerIsLimited/shutdown_before_D` exceeded
  the six-second test wait. Three isolated race runs finished in 5.03,
  5.01 and 5.01 seconds. The cause of the first timeout is unknown.
  The release race run took 5.02 seconds. Neither the test wait nor the
  five-second drain limit changed.
- One comparison run of `TestTunnelBulkStalledReader` exceeded its
  6.3-second wait. Three instrumented repeats took 5.557–5.560 seconds
  from the last client read. The final drains took 5.004–5.006 seconds.
  The earlier release race run took 5.59 seconds. The original cause is
  unknown. Socket buffers can still accept data after the last client read.
  The test now checks the idle interval and drain separately, with one
  second of slack each and an 8.3-second overall wait. The proxy limits
  are unchanged.
- One run of `TestTunnelTLS12EndWithBlockedUploadReachesClient` exceeded
  the original six-second wait. In six timed race runs, setup and waiting
  for the upload to block took 225–298 ms before the shutdown check.
  The tunnel finished 5.001–5.005 seconds after the cut. Pausing the test
  process across the deadline reproduced the failure. The original run
  had no scheduling trace. The test now allows seven seconds for teardown.
  The one-second client EOF check and five-second proxy limit are unchanged.
- Two fresh seeds each produced 314 tunnel scenarios and 116 breaker
  scenarios. All 860 were accepted, with no rejections, undecided results
  or tool errors. Both runs excluded previously known examples.

## Release preview

With git-cliff 2.14.2, `git cliff --bumped-version` gives `v2.0.0`.
The branch preview lists nine breaking changes. The previous release
sections are unchanged. A local trial squash with the proposed `feat!:`
title gives the same version and one breaking entry. Keep the migration
guide available to readers of the release notes.

## macOS checks to verify on the pull request

The existing GitHub workflow builds both Darwin architectures with CGO
and runs the unit and integration tests on arm64. Check the verbose
output for the subprocess results. A parent test can pass when its child
reports a skip.

- Check that `TestPasswordPipeBetweenWrites` completes both reads of
  one login and `TestPasswordPipeDiscardsIncompleteRead` drops a partial value.
- Check that `TestTunnelBulkStalledReader` measures the idle interval
  from the last transport progress and the final drain from the cut.
  `TestTunnelWriteDeadlineAfterBufferedBytes` must receive all bytes in
  both directions before the peers close.
- Check that `TestTunnelResetConsumedBeforeEOF`, `TestTunnelSocketFINIsNotReset`,
  `TestTunnelSocketResetBehindData` and `TestTunnelShutdownBeforeCommit`
  run and pass on arm64. These tests now cover Darwin as well as Linux.
- For FEAT-AUTH-10 check service name selection, token creation with the
  runner's temporary KDC and forwarding through the native GSS provider.
  The removed-cache test checks the credential error and both recovery
  hints. The native provider currently treats an indeterminate cache
  error as temporary (503). This does not establish the 500 response for
  a positively identified empty cache in BREAKER-13 row 2.
- `TestGSSAttemptDeadline` pauses the fixture KDC. Check both the time
  until the caller returns and whether the native lookup remains active
  at the 30-second deadline. A native return before the deadline leaves
  this question open. A caller timeout alone cannot prove cancellation
  of the underlying call.

## Changes to existing tests

Compared with v1.3.11, four tests have new names and expectations.
The other entries retain their names. Some changes only adapt the fixture
to a new API. The rule in each row identifies the behaviour under test.

| Contract rule | Tests in v1.3.11 | Change |
| --- | --- | --- |
| HTTP-9, STD-A1 | `TestA1_RFC9110_ViaAppendedOnForwardedRequest`, `TestA1_RFC9110_ViaAppendedOnResponse`, `TestA1_RFC9110_ViaPreservesExistingEntries`, `TestA2_RFC9110_DifferentPseudonymNotDetectedAsLoop`, `TestAppendedHeadersKeepEveryFieldLine`, `TestCloseWriteCalledOnForwardCompletion`, `TestGSSProxyChainWithEphemeralKDC`, `TestHandleClientAddsViaToConnectResponse`, `TestHandleClientAppendsToExistingResponseVia`, `TestHandleClientForwardsBufferedData`, `TestHandleClientKeepAlive`, `TestHandleClientKeepAliveForwardsSecondRequest`, `TestInjectVia_AppendsToExisting`, `TestInjectVia_EmptyHeader`, `TestProxyChainWithRealToken`, `TestResponseViaKeepsEveryFieldLine`, `TestShutdownDrainsInFlightConnections` | Use the received HTTP version in short form in Via. For a successful upstream CONNECT, check each received Via line separately, followed by the proxy entry (TUNNEL-4). |
| HTTP-12 | `TestXForwardedHostNotOverwritten`, `TestXForwardedProtoNotOverwritten` | Renamed to `TestXForwardedHostReplaced` and `TestXForwardedProtoReplaced`. Each field gets one proxy-generated value when forwarding is enabled. |
| HTTP-3, STD-E1 | `TestE1_RFC9112_TEAndCLConflictRemovesCL` | Renamed to `TestE1_RFC9112_TEAndCLRequestRefused`. Reject a request with both framing fields. Response filtering has its own test. |
| HTTP-8, STD-K4 | `TestHandleDirectHTTPRejectsSmuggledConnect` | Renamed to `TestDirectConnectAfterGet`. A valid direct CONNECT after a GET opens a fresh connection and leaves the first connection in HTTP mode. |
| HTTP-5 | `TestHandleClientReadTimeout` | Close a silent connection without a response. Only a partial request gets 408. |
| HTTP-13, STD-G1 | `TestG1_MaxForwards_Table` | Check the screened TRACE echo. OPTIONS still has an empty body. |
| STD-J2, STD-F2 | `FuzzReadThroughInterim` | Reject an unsolicited 101. Keep the interim response checks. |
| STD-C6, STD-I5 | `FuzzUpstreamResponseFraming` | Compare with the standard parser where the policies agree. Dedicated tests check whitespace and HTTP/1.0 transfer coding. |
| STD-E6, STD-F2 | `TestD3_InterimResponseHeaderBytesValidated` | Exercise the actual reader and keep the malformed-header error assertion. |
| HTTP-6, HTTP-7, HTTP-14 | `TestA3_RFC9209_ProxyStatusOnConnectionTerminated`, `TestD3_ExpectRaceDoesNotReuseConnection`, `TestDirectDialErrorLogHasErrorType`, `TestJ1_RFC9112_HTTP11AdvertisedInProxyGeneratedResponses`, `TestL1_RFC9112_BadGatewayOnConnectionRefused`, `TestL2_RFC9110_GatewayTimeoutOnDialTimeout` | Update the reader and error writer calls. Use an expired deadline to test dial timeout independently of host routing. Keep refusal and log checks. |
| STD-N2 | `TestN2_EarlyData_ForwardedToUpstream` | Also check that Early-Data stays absent if the client omits it. |
| TUNNEL-1, TUNNEL-3 | `FuzzConnectPortChain` | Compare allowed ports by decimal value. Syntax, range and allowlist checks still apply. |
| STD-D6 | `TestD6_ClientPayloadNotSentBeforeUpstream2xx` | Check the socket as well as buffered data before the 2xx. Verify the entire payload afterwards before closing the peer. |
| FEAT-CLI-9 | `TestConnectTunnelIdleTimeout` | Fail if the client's read deadline expires before the tunnel closes. |
| TUNNEL-8, TUNNEL-9 | `TestD7_UpstreamNon2xxRelayedToClient` | Check closure and the received status on upstream refusals. |
| TUNNEL-14 to TUNNEL-17 | `TestConnectTunnelStalledReaderCloses`, `TestEnableKeepAlive`, `TestForwardTunnelEOFAllowsReverseReply`, `TestForwardTunnelStalledReaderClosesBothDirections`, `TestForwardTunnelTLSHalfCloseTimeoutClosesBothDirections` | Cover TCP keep-alive and TLS half-close. Allow for the final drain before checking a stalled reader closes. |
| TUNNEL-17, HTTP-14 | `TestReadRequestDropsRequestParsedAfterShutdown`, `TestRequestAdmissionDropsBufferedRequestAfterCancellation`, `TestSessionBusyResponseObservesCancellationWithoutWatcher`, `TestWriteResponseObservesCancellation` | Pass the new session reader and response connection through the same shutdown tests. |
| HTTP-2, HTTP-10, TUNNEL-6, BREAKER-15 | `TestParseFlagsDefaults`, `TestParseFlagsOverrides`, `TestValidateFlagsAcceptsBoundaryValues`, `TestValidateFlagsRejectsCircuitBreakerValues` | Check new flag defaults, overrides, ranges and invalid startup values. |
| FEAT-AUTH-4 | `TestGetPasswordEnforcesSizeLimit` | Refuse a password file above 4096 bytes. Keep the boundary checks. |
| BREAKER-1, BREAKER-2, BREAKER-8 | `TestCircuitBreakerSerialisesConcurrentCallersWhileClosed`, `TestGokrb5TokenProviderBurstStopsAtThreshold`, `TestGokrb5TokenProviderLogsInOnlyInsideGetToken` | A concurrent burst joins one attempt. Count failures per attempt in the active provider and check the temporary status. |
| BREAKER-5, BREAKER-13, BREAKER-14 | `TestGokrb5TokenProviderPeriodicRejectionWarnings`, `TestGokrb5TokenProviderReadFailureLogsExcludeCredentialPath`, `TestIsPasswordRejection` | Use typed KDC rejections. Give a marked password precedence over the open breaker and keep credential paths out of logs. |
| BREAKER-6, BREAKER-8, LIBRARY-6 | `TestGokrb5TokenProviderDoesNotReloginDuringAcquisition` | A delayed reply with an expired service ticket now fails just like an expired TGT. Count one failed attempt without a second login. |
| BREAKER-13, FEAT-AUTH-10 | `TestA3_RFC9209_ProxyStatusOnProxyInternalError`, `TestGSSTokenProviderMissingCache` | Check the refusal class, the native credential error type and both recovery hints. |
