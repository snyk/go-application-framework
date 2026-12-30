# EE-4315 findings — Windows UDS + WSL spike

SPIKE only. Package: `internal/spike/udshttp/`. Tracking: [EE-4315](https://linear.app/snyk/issue/EE-4315).

Pitch open questions answered below. Status values: **works** / **doesn't** / **partially** / **unverified**.

## CI evidence

| Item | Link / value |
| --- | --- |
| Draft PR | https://github.com/snyk/go-application-framework/pull/1011 |
| CircleCI workflow | https://app.circleci.com/workflow/af67d2d2-fc95-4b49-b266-2e1dedb796a3 |
| Unit tests (Windows) | https://circleci.com/gh/snyk/go-application-framework/31061 (**success**) |
| Spike verbose step | same job, step `EE-4315 UDS/HTTP spike (verbose)` (**PASS**) |
| Executor | `win/server-2022` (`circleci/windows@5.0`) |
| Windows version (logged) | `Microsoft Windows [Version 10.0.20348.5761]` (Server 2022) |
| Min Windows for AF_UNIX | Windows 10 build 17063+ (1803+); Server 2022 OK |

## Recommended default socket paths

| OS | Path |
| --- | --- |
| Windows | `%ProgramData%\Snyk\daemon.v1.sock` |
| Linux | `/run/snyk/daemon.v1.sock` |
| macOS | `/var/run/snyk/daemon.v1.sock` |

Keep paths under **107 bytes** (sockaddr_un `sun_path` is 108 including NUL). `%ProgramData%\Snyk\daemon.v1.sock` fits.

## Question answers

### 1. Windows: does UDS + HTTP/1.1 work as the pitch expects?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Listen + dial (`net.Listen`/`Dial("unix")`) | **works** | Job [31061](https://circleci.com/gh/snyk/go-application-framework/31061) — `TestListenDial_HTTPRoundTrip` PASS |
| HTTP round trip (both pitch GET routes + `x-snyk-daemon-version`) | **works** | Same — client + assertion subtests PASS; header present (canonicalized as `X-Snyk-Daemon-Version` on the wire) |
| Long socket path | **doesn't** bind at ≥108 bytes (by design) | `TestListen_LongSocketPath` → `bind: invalid argument` (path len 292 on the runner) |
| Default under `%ProgramData%` | **works** | `TestDefaultPathUnderProgramData_WindowsShape`, `TestListen_UnderProgramDataEnv` PASS |
| Stale socket file cleanup on restart | **works** | `TestListen_RemovesStaleSocketFile` PASS; live peer refused: `TestListen_RefusesWhenAnotherDaemonListens` PASS |
| Client from a different OS user | **unverified** in CI (single `circleci` user) | Same-user raw HTTP connection: `TestSameUserDifferentProcess_HTTPRoundTrip` PASS |
| Access control on the socket file | **partially** | `TestSocketACL_IcaclsCanRestrictAndRestore`: `icacls` applies NTFS ACLs; after `Everyone:(DENY)(RD,WD)` the **owner still dials successfully**. `os.Chmod` is not a real control. Production needs an explicit DACL (SYSTEM/Administrators + allowed principals), not Unix mode bits. |
| Minimum Windows version | **works** on Server 2022 | Logged `10.0.20348.5761`; AF_UNIX since Win10 1803 / build 17063 |

**Verdict (Windows transport):** **works** for the pitch’s local HTTP/1.1-over-UDS contract on CircleCI’s Server 2022 runners, with path-length and ACL differences from Unix.

### 2. WSL: can a Linux binary reach a Windows-side daemon (and reverse)?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Documented WSL2 ↔ Windows AF_UNIX interop | **doesn't** (by design) | Microsoft: [WSL#8321](https://github.com/microsoft/WSL/issues/8321) (closed bydesign); [WSL#5961](https://github.com/microsoft/WSL/issues/5961) |
| Documented WSL1 ↔ Windows AF_UNIX interop | **works** (documented; not measured here) | Same Microsoft guidance — WSL1 only |
| CircleCI `win/server-2022` WSL | **unverified / unavailable** | `wsl.exe` is present but only prints install usage; `wsl -l -v` fails with the same help text. **No WSL1 or WSL2 distro is installed.** Guest dial was not attempted. See verbose step log in job 31061. |
| Reverse (Windows → Linux socket in WSL2) | **unverified** in CI; expected same isolation for WSL2 | Research only |

**Verdict (WSL):** Do **not** rely on a Windows-side UDS from WSL2. CircleCI Windows did not provide any WSL version to probe. Treat WSL as needing a **second transport** (below).

## Second-transport options (same HTTP contract)

| Option | Idea | Security trade-offs |
| --- | --- | --- |
| A. Daemon inside WSL | Run the signing daemon in the WSL distro on a Linux UDS | Strong Linux semantics; duplicate enrolment/key unless shared carefully; ops burden per distro |
| B. Localhost TCP (+ mirrored networking) | HTTP to `127.0.0.1` on Windows; WSL2 mirrored mode reaches Windows localhost | Wider local attack surface; bind localhost only; trust/auth (e.g. mTLS) more important; port conflicts |
| C. Named pipe + thin relay | Windows daemon on a named pipe; small WSL relay exposes UDS/TCP to the Linux client | Pipe ACLs are Windows-native; relay is extra trusted code |
| D. WSL1 only | Document WSL1 AF_UNIX interop as supported | WSL1 is uncommon; not a general answer |

**WSL recommendation:** Keep the Windows daemon on UDS for native Win32 clients. For WSL2, choose **A** (daemon in WSL) or **B/C** (one Windows SYSTEM daemon serving both) with an explicit trust layer — the pitch already separates channel vs trust. Do not assume `/mnt/c/...sock` works on WSL2.

## Follow-ups for the pitch

1. Record Windows ACL design (SDDL / allowed group) instead of Unix `0666` + peer-uid checks.
2. Decide WSL strategy (A vs B/C) with ProdSec; update open questions.
3. Enforce socket path length ≤107 when resolving config overrides on Windows.
4. Cross-user Windows test on a self-hosted image with two accounts (CI gap).
5. Optional: self-hosted nested-virt runner for a real WSL2 negative test and WSL1 positive test.
6. Align installer Windows Service work ([EE-4313](https://linear.app/snyk/issue/EE-4313)).
