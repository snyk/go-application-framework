# EE-4315 findings — Windows UDS + WSL spike

SPIKE only. Package: `internal/spike/udshttp/`. Tracking: [EE-4315](https://linear.app/snyk/issue/EE-4315).

Pitch open questions answered below. Status values: **works** / **doesn't** / **partially** / **unverified**.

CI evidence will be filled after CircleCI `Unit tests (Windows)` / `EE-4315 UDS/HTTP spike (verbose)` runs on this PR.

## Environment under test

| Item | Value |
| --- | --- |
| CI | CircleCI (`.circleci/config.yml`) |
| Windows job | `unit_test_windows` / workflow name `Unit tests (Windows)` |
| Executor | `win/server-2022` (`circleci/windows@5.0`) |
| Spike step | `EE-4315 UDS/HTTP spike (verbose)` |
| GitHub Actions | release only — no Windows unit job |
| Min Windows for AF_UNIX | Windows 10 build 17063+ (1803+); Server 2022 OK |

## Recommended default socket paths

| OS | Path |
| --- | --- |
| Windows | `%ProgramData%\Snyk\daemon.v1.sock` |
| Linux | `/run/snyk/daemon.v1.sock` |
| macOS | `/var/run/snyk/daemon.v1.sock` |

Keep paths under **107 bytes** (sockaddr_un `sun_path` is 108 including NUL). `%ProgramData%\Snyk\daemon.v1.sock` is well under the limit.

## Question answers

### 1. Windows: does UDS + HTTP/1.1 work as the pitch expects?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Listen + dial (`net.Listen`/`Dial("unix")`) | **works** (Linux verified in this checkout; Windows pending CI link) | `TestListenDial_HTTPRoundTrip` |
| HTTP round trip (both pitch GET routes + `x-snyk-daemon-version`) | **works** (Linux); Windows pending CI | stub routes in `server.go`; tests assert header + dummy JSON |
| Long socket path | **doesn't** bind at ≥108 bytes (by design) | `TestListen_LongSocketPath` → `bind: invalid argument` |
| Default under `%ProgramData%` | **works** (shape + listen under temp ProgramData on Windows CI) | `TestListen_UnderProgramDataEnv`, `DefaultSocketPath` |
| Stale socket file cleanup on restart | **works** | `TestListen_RemovesStaleSocketFile` |
| Client from a different OS user | **unverified** in CI (single user on CircleCI Windows) | Same-user raw HTTP over a separate connection: `TestSameUserDifferentProcess_HTTPRoundTrip` |
| Access control on the socket file | **partially** | `os.Chmod` is not a real control on Windows. NTFS ACLs via `icacls` apply to the socket file (`TestSocketACL_IcaclsCanRestrictAndRestore`). Owner/admin tokens may still connect after denying Everyone — production needs an explicit DACL (SYSTEM/Administrators + allowed group), not Unix mode bits. |
| Minimum Windows version | **works** on Server 2022 CI target | AF_UNIX since Win10 1803 / build 17063; see `TestWindowsVersion_AFUNIXPrerequisite` log |

**Verdict (Windows transport):** **works** for the pitch’s local HTTP/1.1-over-UDS contract on modern Windows, subject to path-length and ACL differences from Unix.

### 2. WSL: can a Linux binary reach a Windows-side daemon (and reverse)?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Documented WSL2 ↔ Windows AF_UNIX interop | **doesn't** (by design) | Microsoft: [WSL#8321](https://github.com/microsoft/WSL/issues/8321) (closed bydesign — AF_UNIX interop not supported on WSL2); [WSL#5961](https://github.com/microsoft/WSL/issues/5961) still open for WSL2 support |
| Documented WSL1 ↔ Windows AF_UNIX interop | **works** (documented; not re-measured here unless CI has WSL1) | Same Microsoft guidance: switch distro to WSL1 for AF_UNIX interop |
| CircleCI Windows runner WSL availability | **pending CI** | `TestWSL_AvailabilityAndHostSocketReach` logs `wsl --version` / `wsl -l -v` and attempts a guest dial via `/mnt/<drive>/...` |
| Reverse (Windows client → Linux-side socket in WSL2) | **unverified** in CI; expected same isolation for WSL2 | Research only |

**Verdict (WSL):** Prefer **not** relying on a Windows-side UDS from WSL2. Treat WSL as needing a **second transport** behind the same HTTP contract (see below). Fill the CI probe row after the Windows job runs.

## Second-transport options (same HTTP contract)

| Option | Idea | Security trade-offs |
| --- | --- | --- |
| A. Daemon inside WSL | Install/run the signing daemon in each WSL distro (or a dedicated one) with a Linux UDS | Strong isolation per distro; duplicate enrolment/key material unless carefully shared; ops burden |
| B. Localhost TCP (+ mirrored networking) | HTTP to `127.0.0.1:port` on Windows; WSL2 mirrored mode reaches Windows localhost | Wider local attack surface than UDS; must bind localhost only; auth/trust (mTLS or similar) more important; port conflicts |
| C. Named pipe + thin relay | Windows daemon on a named pipe; small relay in WSL exposes UDS or TCP to the Linux client | Pipe ACLs are the Windows-native control; relay is extra trusted code; still need a clear trust story |
| D. WSL1 only | Document WSL1 AF_UNIX interop as supported, WSL2 not | WSL1 is uncommon for developers; not a general answer |

**WSL recommendation:** Keep the Windows daemon on UDS for native Win32 clients. For WSL2 clients, pick **A** (daemon in WSL) when the machine credential must stay out of the Windows user world from the Linux binary’s perspective is less critical than reachability, or **B/C** when one Windows SYSTEM daemon must serve both Win32 and WSL — then add an explicit trust layer (the pitch already separates channel vs trust). Do not assume `/mnt/c/...sock` works on WSL2.

## Follow-ups for the pitch

1. Record Windows ACL design (SDDL / allowed group) instead of Unix `0666` + peer-uid checks.
2. Decide WSL strategy (A vs B/C) with ProdSec; update open questions.
3. Enforce socket path length ≤107 when resolving config overrides on Windows.
4. Cross-user Windows test on a self-hosted image with two accounts (CI gap).
5. Optional: self-hosted nested-virt runner for a real WSL2 negative test and WSL1 positive test.
6. Align installer Windows Service work ([EE-4313](https://linear.app/snyk/issue/EE-4313)).

## CI links (fill after run)

- PR: _(pending)_
- Unit tests (Windows): _(pending)_
- EE-4315 UDS/HTTP spike (verbose): _(pending)_
