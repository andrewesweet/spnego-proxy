# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [2.0.5] - 2026-12-31


### Fixed
- Keep the deadline of a cut tunnel when a write sets its own

## [2.0.4] - 2026-12-31


### Fixed
- End an idle tunnel in time when the client reads the CONNECT answer late

## [2.0.3] - 2026-12-30


### Changed
- Hold less memory for slow clients, so servers wait longer for them

## [2.0.2] - 2026-12-30


### Changed
- Derive the key of the password once for each login

## [2.0.1] - 2026-12-29


### Fixed
- Refuse a response head above 1 MiB
- Follow a system clock that is set back
- Name a missing password while logins are paused
- Relay an answer that comes before the end of an upload
- Pass path and query on as received
- End a tunnel in time after a TLS 1.2 close
- Refuse a ticket with an unusable session key
- Name the setup limit only if it ends before the dial limit
- Keep the ticket after a 407 to a request without a token
- Let only tunnel bytes set the idle clock back over TLS
- End the exchange when a client leaves a stuck upload
- Refuse a response head as soon as it is above 1 MiB
- Log a reset by the upstream proxy as a reset

## [2.0.0] - 2026-12-29

### Breaking
- Reject oversized password files before login
- Validate HTTP messages and bound waits for responses
- Share Kerberos attempts and pause unconfirmed password logins
- Refuse excess connections and bound tunnel shutdown
- Validate HTTP heads and apply CONNECT and connection reuse rules
- Classify ticket failures and honour Kerberos discovery and validity limits
- Disable the request deadline at a zero read timeout
- Retain end-to-end fields on successful CONNECT responses
- Add a missing Date to successful upstream CONNECT responses


### Changed
- Reuse buffers for plain HTTP and relay tunnel bytes on Linux
- Reuse service ticket data when creating fresh authenticators

### Fixed
- Handle shutdown signals before opening the listener
- Stagger address families within the remaining dial budget
- Apply keepalive and shutdown deadlines to both ends of a tunnel
- Omit user information from local TRACE responses
- Screen request targets in logs and local TRACE responses
- Report request parse failures without quoting input
- Survive a malformed reply from the KDC
- Reject HTTP/1.0 requests with transfer coding
- Keep password file reads within the login deadline
- Stop polling idle tunnel sockets
- Distinguish a TCP reset from a half-close on macOS
- Allow tunnel uploads while the CONNECT response is blocked
- Report a Kerberos configuration parser failure at startup
- Identify the CONNECT setup step and timeout flag
- Omit user information from malformed CONNECT diagnostics
- Preserve time for service tickets during slow password reads
- Resume password reads after replacing an unattended pipe
- Wait for password pipe writers between login reads
- Reject incomplete request targets before forwarding or echoing
- Bound password checks during a login pause
- Blame the limit that ended the attempt

## [1.3.13] - 2026-12-28


### Fixed
- Reject empty Kerberos encryption type lists before reading credentials
- Check the time of each Kerberos service ticket before use
- Try the other address family within short dial timeouts
- Keep user information out of the log
- Survive a malformed reply from the KDC

## [1.3.12] - 2026-12-28


### Fixed
- Do not add a User-Agent to forwarded requests (#326)
- Remove hop-by-hop fields from responses (#327)
- Explain an upstream 407 with a 502 (#329)
- Refuse a password file of more than 4096 bytes (#348)
- Drain when a signal comes during the start (#359)

### Security
- Reject requests that cannot be forwarded unchanged (#328)

## [1.3.11] - 2026-12-27


### Fixed
- End tunnels when a connection limit is set (#319)
- Keep every Via and forwarding header line (#323)
- Log the error type of a failed direct dial (#325)
- Log an error of closing the token provider at shutdown (#355)
- Reject a CONNECT target without a valid port (#324)
- End bodiless responses at the header section (#335)

## [1.3.10] - 2026-12-26


### Security
- Do not reuse a server connection with unread bytes (#322)

## [1.3.9] - 2026-11-08


### Fixed
- Make macOS test failures fail the build and repair the ephemeral KDC (#308)

## [1.3.8] - 2026-11-06


### Fixed
- Enforce CONNECT timeouts using shared transport activity (#304)
- Prevent Kerberos retries from driving account lockout (#303)
- Restore safe keep-alive routing and shutdown (#301)

### No-mistakes
- Document atomic releases and superseded-run handling
- Report accurate auto-tag skip reasons
- Fix: report auto-tag failures without assuming push rejection

## [1.3.7] - 2026-11-05


### Fixed
- Back off on accept errors and validate circuit-breaker flags (#299)
- Handle interim HTTP responses before final responses (#302)

## [1.3.6] - 2026-08-17


### Fixed
- Scope auto-tag app token

## [1.3.5] - 2026-05-30


### Fixed
- Gate FuzzSameHost differential on well-formed hosts

## [1.3.4] - 2026-05-29


### Fixed
- Use compile_native_go_fuzzer_v2 so CFL coverage reports non-zero (#256)

## [1.3.3] - 2026-05-17


### Fixed
- Advertise PATCH in Allow header for OPTIONS Max-Forwards:0 responses (#235)

## [1.3.2] - 2026-05-17


### Security
- Close on upstream drain failure; fix shutdown race (#232)

## [1.3.1] - 2026-05-16


### Fixed
- Match IPv6 no-proxy rules for bracketed portless hosts

## [1.3.0] - 2026-05-15


### Added
- Enforce RFC framing conformance on upstream responses

## [1.2.6] - 2026-05-15


### Security
- Resolve zizmor findings across all workflows
- Add Dependabot cooldown to satisfy zizmor

## [1.2.5] - 2026-05-14


### Security
- Re-validate pipelined requests to prevent smuggling

## [1.2.4] - 2026-04-02


### Fixed
- Invoke homebrew update via workflow_call from release pipeline

## [1.2.3] - 2026-04-01


### Fixed
- Downgrade expected close errors from ERROR to DEBUG
- Downgrade expected close errors in noproxy and request-read paths
- Use errors.Is for syscall error checks in isExpectedCloseError

## [1.2.2] - 2026-04-01


### Fixed
- Use KRB5 OID for pre-flight credential check on macOS
- Correct clang-format alignment in krb5_oid_desc

## [1.2.1] - 2026-03-29


### Fixed
- Write raw CONNECT 2xx responses to avoid Content-Length: 0
- Preserve upstream rejection body in CONNECT non-2xx responses

## [1.2.0] - 2026-03-29


### Added
- Show version string in usage output

## [1.1.3] - 2026-03-12


### Fixed
- Filter release artifact download to exclude Docker build cache

## [1.1.2] - 2026-03-12


### Fixed
- Correct docker/build-push-action pinned SHA

## [1.1.1] - 2026-03-12


### Fixed
- Use cross-compilation for linux/arm64 release build

## [1.1.0] - 2026-03-11


### Added
- Add Dockerfile for minimal container image

## [1.0.0] - 2026-03-10


### Added
- Add logging for TE/CL conflict resolution and configurable circuit breaker
- Add idle timeout for CONNECT tunnels
- Add optional IP allowlist for client access control
- Add optional TLS support for upstream proxy connection
- Add -version flag with build-time version embedding
- Add NoProxyMatcher and resolveNoProxy for bypass pattern matching
- Add noproxy bypass in handleClient with direct HTTP and CONNECT paths
- Support bare * wildcard in noproxy patterns
- Add NoProxyMatcher and resolveNoProxy for bypass pattern matching
- Add noproxy bypass in handleClient with direct HTTP and CONNECT paths
- Support bare * wildcard in noproxy patterns

### Fixed
- Add dial and read timeouts to prevent goroutine/FD leaks
- Satisfy errcheck linter in main_test.go
- Address issues #28-35 and #38 — eight bug fixes and improvements
- Address lint issues from CI
- Address gofmt and revive lint issues
- Handle v-prefix in auto-tag version computation (#179)
- Allow path-filtered CI workflows to be absent in auto-tag (#180)
- Fetch tags in auto-tag checkout and improve diagnostics (#181)
- Explicitly fetch tags in auto-tag workflow (#182)
- Unset --no-tags config before fetching tags in auto-tag workflow (#183)
- Use explicit tag refspec to fetch tags in auto-tag workflow (#184)
- Add diagnostics for tag fetch failure in auto-tag workflow (#185)
- Diagnose tag visibility with ls-remote and token variants (#186)
- Upload empty SARIF stub when c-cpp analysis is skipped on PRs (#188)
- Skip forwarding headers on noproxy bypass
- Skip forwarding headers on noproxy bypass
- Set initial_tag in cliff.toml so git-cliff bumps from v1.0.0

### Security
- Fatal exit on crypto/rand failure instead of timestamp fallback
- Default -connect-ports to 443 instead of allowing all ports
- Return 502 instead of raw relay when upstream response is unparseable
- Zero password bytes after Kerberos client initialization
[2.0.5]: https://github.com/andrewesweet/spnego-proxy/compare/v2.0.4...v2.0.5
[2.0.4]: https://github.com/andrewesweet/spnego-proxy/compare/v2.0.3...v2.0.4
[2.0.3]: https://github.com/andrewesweet/spnego-proxy/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/andrewesweet/spnego-proxy/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/andrewesweet/spnego-proxy/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.13...v2.0.0
[1.3.13]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.12...v1.3.13
[1.3.12]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.11...v1.3.12
[1.3.11]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.10...v1.3.11
[1.3.10]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.9...v1.3.10
[1.3.9]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.8...v1.3.9
[1.3.8]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.7...v1.3.8
[1.3.7]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.6...v1.3.7
[1.3.6]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.5...v1.3.6
[1.3.5]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.4...v1.3.5
[1.3.4]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.3...v1.3.4
[1.3.3]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/andrewesweet/spnego-proxy/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.6...v1.3.0
[1.2.6]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.5...v1.2.6
[1.2.5]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.4...v1.2.5
[1.2.4]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/andrewesweet/spnego-proxy/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/andrewesweet/spnego-proxy/compare/v1.1.3...v1.2.0
[1.1.3]: https://github.com/andrewesweet/spnego-proxy/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/andrewesweet/spnego-proxy/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/andrewesweet/spnego-proxy/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/andrewesweet/spnego-proxy/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/andrewesweet/spnego-proxy/releases/tag/v1.0.0

