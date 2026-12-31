# EE-4315 findings — Windows UDS + WSL spike

SPIKE only. Package: `internal/spike/udshttp/`. Tracking: [EE-4315](https://linear.app/snyk/issue/EE-4315).

Pitch open questions answered below. Status values: **works** / **doesn't** / **partially** / **unverified**.

Legend for evidence: **V** = verified in this spike (CI or WSL2 host); **R** = documentation / research only.

## CI evidence

| Item | Link / value |
| --- | --- |
| Draft PR | https://github.com/snyk/go-application-framework/pull/1011 |
| CircleCI workflow (UDS) | https://app.circleci.com/workflow/af67d2d2-fc95-4b49-b266-2e1dedb796a3 |
| Unit tests (Windows) | https://circleci.com/gh/snyk/go-application-framework/31061 (**success**) |
| Spike verbose step | same job, step `EE-4315 UDS/HTTP spike (verbose)` (**PASS**) |
| Executor | `win/server-2022` (`circleci/windows@5.0`) |
| Windows version (logged) | `Microsoft Windows [Version 10.0.20348.5761]` (Server 2022) |
| Min Windows for AF_UNIX | Windows 10 build 17063+ (1803+); Server 2022 OK |
| WSL2 bridge host | See [WSL2 bridge follow-up](#wsl2-bridge-follow-up-owned-windows-helper); CircleCI has **no** WSL distro |

## Recommended default socket paths

| OS | Path |
| --- | --- |
| Windows | `%ProgramData%\Snyk\daemon.v1.sock` |
| Linux | `/run/snyk/daemon.v1.sock` |
| macOS | `/var/run/snyk/daemon.v1.sock` |

Keep paths under **107 bytes** (sockaddr_un `sun_path` is 108 including NUL). `%ProgramData%\Snyk\daemon.v1.sock` fits.

Windows helper (spike): ship next to the installer layout, e.g. `%ProgramFiles%\Snyk\spike-uds-bridge.exe` (product name TBD). WSL locates it via config / `SNYK_SPIKE_UDS_BRIDGE_EXE` / well-known path under `/mnt/c/...`.

## Question answers

### 1. Windows: does UDS + HTTP/1.1 work as the pitch expects?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Listen + dial (`net.Listen`/`Dial("unix")`) | **works** **V** | Job [31061](https://circleci.com/gh/snyk/go-application-framework/31061) — `TestListenDial_HTTPRoundTrip` PASS |
| HTTP round trip (both pitch GET routes + `x-snyk-daemon-version`) | **works** **V** | Same — client + assertion subtests PASS |
| Long socket path | **doesn't** bind at ≥108 bytes **V** | `TestListen_LongSocketPath` → `bind: invalid argument` |
| Default under `%ProgramData%` | **works** **V** | `TestListen_UnderProgramDataEnv` PASS |
| Stale socket file cleanup on restart | **works** **V** | `TestListen_RemovesStaleSocketFile` PASS |
| Client from a different OS user | **unverified** | Single `circleci` user on the runner |
| Access control on the socket file | **partially** **V** | `icacls` applies; owner still dials after Deny Everyone — need an explicit DACL |
| Minimum Windows version | **works** on Server 2022 **V** | `10.0.20348.5761` |

**Verdict (Windows transport):** **works** for the pitch’s local HTTP/1.1-over-UDS contract on CircleCI Server 2022, with path-length and ACL differences from Unix.

### 2. WSL: can a Linux binary reach a Windows-side daemon (and reverse)?

| Sub-question | Status | Evidence |
| --- | --- | --- |
| Documented WSL2 ↔ Windows AF_UNIX interop | **doesn't** **R** | Microsoft: [WSL#8321](https://github.com/microsoft/WSL/issues/8321) (bydesign); [WSL#5961](https://github.com/microsoft/WSL/issues/5961) |
| Documented WSL1 ↔ Windows AF_UNIX interop | **works** **R** | Same Microsoft guidance — WSL1 only |
| CircleCI `win/server-2022` WSL | **unavailable** **V** | `wsl.exe` install stub only; no distro ([31061](https://circleci.com/gh/snyk/go-application-framework/31061) verbose step) |
| Reverse (Windows → Linux socket in WSL2) | **unverified** **R** | Expected same isolation |

**Verdict (direct UDS):** Do **not** rely on a Windows-side UDS from WSL2.

## WSL2 bridge follow-up (owned Windows helper)

Goal: keep one Windows daemon; WSL never sees the private key; no localhost TCP ([EE-4220](https://linear.app/snyk/issue/EE-4220) ProdSec concern). Pattern: Linux in WSL launches a **Snyk-owned Windows helper** via WSL interop (`binfmt` / `.exe`); helper calls the daemon over UDS using the pitch HTTP contract; prints `{access_token, expiry, api_url}` JSON on stdout.

Spike artifacts:

| Piece | Path |
| --- | --- |
| Stub daemon | `cmd/spike-uds-daemon` |
| Windows helper | `cmd/spike-uds-bridge` |
| Linux launcher | `internal/spike/udshttp/wslbridge` |
| Host runner (ADS-style) | `internal/spike/udshttp/scripts/run-wsl2-bridge.ps1` |

ADS WSL2 e2e reference (how real WSL2 is obtained): not CircleCI — **Cursor Windows Cloud Agent with nested virt**, config [`.cursor/environment.wsl.json`](https://github.com/snyk/ads-distribution-service/blob/main/.cursor/environment.wsl.json) (`platform: windows`, `virtualization: nested`), suite `test/wsl-e2e/` ([PR #1024](https://github.com/snyk/ads-distribution-service/pull/1024), README). Current ADS `token` inside WSL reads the host identity file via `/mnt/c` ([`wsl_client_linux.go`](https://github.com/snyk/ads-distribution-service/blob/main/internal/installer/auth/native/wsl_client_linux.go)) — that **does** expose the key to the distro; the bridge is meant to replace that class of approach for the daemon pitch.

### Bridge verification matrix

| Point | Status | Evidence |
| --- | --- | --- |
| 1. WSL interop launches Windows helper; stdout readable; how `.exe` is found | **pending WSL2 host** / unit **V** on Linux | `wslbridge` resolve/env tests PASS on Linux CI; e2e needs nested Windows (script `run-wsl2-bridge.ps1`) |
| 2. Windows identity of interop-launched helper; DACL admit/deny | **partially** **V** (ACL on CircleCI); identity **pending WSL2** | CircleCI ACL: owner still connects after Deny Everyone; helper `-whoami` designed to log user/SID once WSL2 runs |
| 3. E2E WSL → helper → daemon → token/expiry/api_url + latency | **pending WSL2 host** | Helper returns `latency_ms` in JSON when run |
| 4. Failure modes: interop off, daemon down, helper missing, version mismatch | **partially** coded; **pending WSL2** for interop-off | Script checks version mismatch, helper missing, daemon down; interop-disabled needs editing `/etc/wsl.conf` on a real distro |
| 5. Token cache on WSL side | **research recommendation** **R** | See below |

**Token cache (recommendation, R):** Cache `{access_token, expiry, api_url}` in the WSL user’s credential dir (mode `0600`), same idea as ADS `host-token.json`. Refresh when expiry is near (pitch M9 margin) or when the helper reports a new daemon enrolment. Do **not** cache assertions. Invalidate on helper/daemon version errors. No world-readable paths; no Windows-side cache required for WSL users beyond the daemon’s own key store.

**WSL2 host blocker (if still open):** CircleCI Windows has no WSL. A Cursor agent with only `platform: windows` (no `virtualization: nested`) may also lack WSL2. ADS’s proven path is nested virt. Fill CI links here when a nested Windows run completes.

## Second-transport options (same HTTP contract)

| Option | Idea | Security trade-offs |
| --- | --- | --- |
| **Bridge (this spike)** | WSL interop → Windows helper → Windows UDS daemon | No key in WSL; depends on interop + helper allowlisting; trust = helper authenticity + daemon DACL |
| A. Daemon inside WSL | Signing daemon per distro (Linux UDS) | Key material per distro or shared carefully; heavy ops; best Linux semantics |
| B. Localhost TCP (+ mirrored networking) | HTTP to `127.0.0.1` on Windows | ProdSec concern (EE-4220); wider local attack surface; port conflicts |
| C. Named pipe + thin relay | Daemon on named pipe; WSL-side relay | Native Windows ACLs; extra relay code; still need a WSL-visible endpoint |
| D. WSL1 only | AF_UNIX interop | Uncommon for developers; not a fleet answer |

**WSL recommendation (updated):** Prefer the **owned Windows helper bridge** over reading the key via `/mnt/c` and over localhost TCP. Keep native Win32 clients on UDS. Daemon-inside-WSL remains a fallback if interop is widely disabled in a customer segment. Named-pipe relay is the closest alternative if `.exe` interop is blocked but pipes are allowed.

## Deployment complexity (enterprise fleets)

Evaluates customer-managed Windows + WSL fleets (Intune/SCCM/GPO), not only CI. Marked **V** / **R**.

### Bridge (owned Windows helper) — primary

| Topic | Assessment | V/R |
| --- | --- | --- |
| **What is installed where** | **Windows (once, admin/SYSTEM):** (1) signing daemon as a Windows Service ([EE-4313](https://linear.app/snyk/issue/EE-4313)); (2) helper `.exe` in a machine-wide dir (e.g. under Program Files); (3) daemon config + socket under `%ProgramData%\Snyk\` with a tight DACL. **Per WSL distro / per user:** Linux Snyk binary (or ADS component) that knows how to find/launch the helper; optional user-scoped token cache (`0600`) in the distro home. **No private key in the distro.** | **R** (layout); daemon UDS path **V** on Windows CI |
| **Who installs** | MDM (Intune/SCCM/GPO) or Snyk/ADS Windows installer for daemon+helper+service. Linux side: existing distro package / host-driven ADS install. | **R** (ADS host-driven pattern **V** in ADS suite design, not re-run here) |
| **Zero per-user / per-distro admin steps?** | **Almost, with caveats.** Machine-wide daemon+helper can be one admin/MDM deployment. Each distro still needs a Snyk client that is configured to use the bridge (path or discovery). New distros do not get a Linux daemon, but they **do** need the client binary and a way to resolve the helper (well-known `/mnt/c/Program Files/...` path avoids per-distro config if automount is on). | **R** |
| **New / reset / imported distros; multi-user** | New distro: no enrolment of a second key if bridge works; first Snyk run uses helper. Distro reset: lose only the **token cache**, not the machine key. Multiple Windows users: daemon DACL must allow each interactive user’s helper process (or a common group); helper runs as the Windows user that WSL interop maps to (typically the user who started the distro). Multiple distros for one Windows user: share one helper+daemon; separate Linux caches. | **R**; helper identity **pending V** on WSL2 |
| **Interop & mounts** | Requires WSL interop (`[interop] enabled=true`, binfmt `WSLInterop`) to run `.exe`. Helper path discovery uses `/mnt/c/...` or a Windows path passed through interop — needs **DrvFs automount** (or an equivalent explicit path). `appendWindowsPath` is optional if the client uses an absolute path. | **R** ([Microsoft WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)) |
| **Enterprise policy impact** | **Interop disabled** (user `wsl.conf` or enterprise lockdown): bridge **fails closed** — must fall back (daemon-in-WSL or refuse). **AppLocker/WDAC:** helper `.exe` must be allowlisted (publisher / path rule); unsigned spike binaries will be blocked on locked fleets — **code signing required** for production. **EDR:** may quarantine new helpers; need vendor allowlist. Intune can manage WSL availability broadly; treat “interop off” as a supported failure mode with a clear error. | **R** |
| **Required allowlisting** | (1) Windows Service binary; (2) helper `.exe` (publisher allow); (3) socket dir under ProgramData; (4) optional: network to token/API from the **daemon** only, not from WSL, if the helper only returns short-lived tokens minted by the daemon path. | **R** |
| **Upgrades / version skew** | Daemon sends `x-snyk-daemon-version`; helper and Linux client must check it (**V** header behaviour on Windows CI; mismatch fail path coded in helper). Upgrade order: daemon first (KeepAlive/service), then helper (MDM), then Linux clients when convenient — old clients should fail with a clear incompatibility error, never fall back to a weaker credential (pitch M5). | **V**/**R** |
| **Uninstall / unenroll** | Stop/remove service; remove helper; remove socket+config; revoke/clear machine credential. WSL: delete token caches and any host-credential pointer files (ADS already has ForgetHost-style cleanup). Admin health check: service running; `helper -whoami`; helper against daemon; Linux client one-shot token. Logs: Windows Event Log / daemon stderr; helper stderr on failure. | **R** |
| **Complexity** | **Medium–high.** One machine-wide privileged component (good) but **interop + signing + DACL + per-distro client discovery** are real fleet costs. Main risks: interop disabled at scale; AppLocker blocking helper; automount off breaking path discovery; version skew during rollout. | **R** |

### Named-pipe relay — brief

| Topic | Assessment | Complexity |
| --- | --- | --- |
| Install | Windows daemon on a named pipe (ACLs); small relay in each distro (or one machine-wide relay exposed somehow). WSL still needs *some* local endpoint (UDS/TCP inside distro) unless every client speaks pipes via interop. | **High** — two transports + relay trust |
| Policies | Pipes are Windows-native; may fare better than `.exe` interop under some WDAC policies, worse under others. | Risks: relay privilege; pipe ACL mistakes |
| vs bridge | Avoids `.exe` launch if the Linux client can reach the relay another way; usually still needs interop or a per-distro agent. | Prefer bridge if interop+signing are acceptable |

### Daemon-inside-WSL — brief

| Topic | Assessment | Complexity |
| --- | --- | --- |
| Install | Daemon + key (or key reference) **per distro** (or shared via careful mount — reintroduces key exposure). systemd user/system units inside WSL. MDM cannot easily configure every distro; often host-driven installer (ADS) per distro. | **High** ops |
| New distros | Each needs install/enrolment or host-driven provisioning — **not** zero per-distro. | Main risk: key duplication; missed distros |
| Policies | No Windows interop dependency; works when interop is off. | Best when interop is commonly disabled |

### Localhost TCP — brief

| Topic | Assessment | Complexity |
| --- | --- | --- |
| Install | Daemon binds `127.0.0.1`; WSL2 mirrored networking reaches it. | **Lower** wiring, **higher** security review |
| Policies | ProdSec flagged localhost TCP ([EE-4220](https://linear.app/snyk/issue/EE-4220)). Needs strong auth (mTLS). Port conflicts; exposure to other local processes. | **Not recommended** as default |

### Complexity rating summary

| Option | Rough complexity | Main risks |
| --- | --- | --- |
| Bridge (helper + UDS) | **Medium–high** | Interop off; AppLocker/WDAC; path mount; version skew |
| Named-pipe relay | **High** | Relay design; dual channel; still may need interop |
| Daemon-inside-WSL | **High** (ops) | Per-distro install; key copies; enrolment drift |
| Localhost TCP | **Medium** (impl) / **High** (security) | ProdSec; local attackers; ports |

## Follow-ups for the pitch

1. Record Windows ACL design (SDDL / allowed group) instead of Unix mode bits. **V** need confirmed on CI.
2. Decide WSL strategy with ProdSec: bridge vs daemon-in-WSL vs pipe; document interop-off behaviour (fail closed).
3. Enforce socket path length ≤107 on Windows config overrides. **V**
4. Cross-user Windows test (two accounts) — CI gap.
5. Run `run-wsl2-bridge.ps1` on a **nested** Windows Cloud Agent (ADS `.cursor/environment.wsl.json` pattern); paste job/host evidence into the bridge matrix above.
6. Production helper: Authenticode signing + Intune allowlist sample.
7. Align installer Windows Service work ([EE-4313](https://linear.app/snyk/issue/EE-4313)).
8. Do not use world-readable `/mnt/c` private keys for WSL (current ADS interim file approach) once the daemon+bridge ships.
