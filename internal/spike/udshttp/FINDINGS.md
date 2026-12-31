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
| 1. WSL interop launches Windows helper; stdout readable; how `.exe` is found | **unverified** on WSL2 (host blocked); unit **V** on Linux | `wslbridge` resolve/env tests PASS; e2e blocked — see WSL2 host blocker |
| 2. Windows identity of interop-launched helper; DACL admit/deny | **partially** **V** (ACL on CircleCI only); identity **unverified** on WSL2 | CircleCI ACL: owner still connects after Deny Everyone; `-whoami` not run under interop |
| 3. E2E WSL → helper → daemon → token/expiry/api_url + latency | **unverified** on WSL2 (host blocked) | Helper + daemon + script ready; no nested WSL2 host |
| 4. Failure modes: interop off, daemon down, helper missing, version mismatch | **unverified** on WSL2; coded in helper/script | Needs nested host; interop-off needs `/etc/wsl.conf` on a real distro |
| 5. Token cache on WSL side | **research recommendation** **R** | See below |

**Token cache (recommendation, R):** Cache `{access_token, expiry, api_url}` in the WSL user’s credential dir (mode `0600`), same idea as ADS `host-token.json`. Refresh when expiry is near (pitch M9 margin) or when the helper reports a new daemon enrolment. Do **not** cache assertions. Invalidate on helper/daemon version errors. No world-readable paths; no Windows-side cache required for WSL users beyond the daemon’s own key store.

**WSL2 host blocker (verified 2026-12-31):**

| Host | Result |
| --- | --- |
| CircleCI `win/server-2022` ([31061](https://circleci.com/gh/snyk/go-application-framework/31061)) | **V** — `wsl.exe` install stub only; no distro |
| Cursor Cloud Agent `platform: windows` **without** `virtualization: nested` (worker on Server 2022 build 20348, BIOS `cloud-hypervisor`, branch `b6d9a26`) | **V** — `wsl --status` exit 50 / empty; `wsl -l -v` prints Usage help; **no WSL1 or WSL2**; cannot import a distro |
| ADS nested path (`.cursor/environment.wsl.json`: `platform: windows`, `virtualization: nested`) | **R** — documented working WSL2 host for `test/wsl-e2e/`; this run could not start that class of VM (`CreateAgent` with `platform: windows` drops nested; no team env with nested Windows was available to attach to) |

**Implication:** Bridge e2e points 1–4 remain **unverified on real WSL2** until someone runs `internal/spike/udshttp/scripts/run-wsl2-bridge.ps1` on a **nested** Windows Cloud Agent (same setup as ADS WSL e2e) or a developer laptop with WSL2. Do not treat CircleCI or non-nested Windows agents as WSL2 evidence.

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

Evaluates customer-managed Windows + WSL fleets (Intune/SCCM/GPO), not only whether the transport works in CI. Legend: **V** = verified in this spike; **R** = documentation / research only (with links where available).

### Bridge (owned Windows helper) — primary

| Topic | Assessment | V/R |
| --- | --- | --- |
| **What is installed where** | **Windows (once, admin/SYSTEM):** (1) signing daemon as a Windows Service ([EE-4313](https://linear.app/snyk/issue/EE-4313)); (2) helper `.exe` in a machine-wide dir (e.g. `%ProgramFiles%\Snyk\`); (3) daemon config + socket under `%ProgramData%\Snyk\` with a tight DACL. **Per WSL distro:** Linux Snyk/ADS client binary that can resolve and launch the helper. **Per Linux user (optional):** token cache file (`0600`) in the distro home — access token only, never the private key. **Nothing per-distro on Windows** beyond what the client already needs. | **R** (layout); ProgramData socket path **V** on Windows CI ([31061](https://circleci.com/gh/snyk/go-application-framework/31061)) |
| **Who installs** | **Machine-wide:** MDM (Intune / SCCM / GPO) or Snyk Windows installer for service + helper + ProgramData layout. **Linux client:** existing distro package, ADS host-driven install into the distro, or user-local CLI install. Prefer host-driven so admins do not hand-touch each distro. | **R**; ADS host-driven WSL install pattern documented in ADS WSL e2e ([PR #1024](https://github.com/snyk/ads-distribution-service/pull/1024)) |
| **Zero per-user / per-distro admin steps?** | **Machine half: yes.** One admin/MDM pass can install daemon + signed helper + service for all users. **Distro half: not fully zero** unless the Linux client is already present and discovers a well-known helper path (e.g. `/mnt/c/Program Files/Snyk/...`) with no extra config. If automount is on and the client ships with that default, **no per-distro config file** is required; the first run still needs the Linux binary somehow (user, ADS, or copy). Pure “admin once, every future distro works with zero touch” only holds if something already puts the Linux client into new distros. | **R** |
| **New / reset / imported distros; multi-user** | **New / freshly created distro:** no second machine key; first Snyk invocation that has the Linux client uses the helper → same Windows daemon. **Import / `wsl --import` / reset:** lose only the **in-distro token cache**; machine enrolment stays on Windows. **Multiple Windows users:** DACL on the socket must admit each interactive user’s helper (or a shared group); interop-launched helper identity is expected to be the Windows user who owns the WSL session — **unverified** on real WSL2 (host blocked). **Multiple distros, one Windows user:** one helper + one daemon; separate Linux caches. | **R**; ACL owner-connect after Deny Everyone **V** on CI only; interop identity **unverified** |
| **Interop & mounts** | Requires WSL **interop** (`[interop] enabled=true`, binfmt `WSLInterop`) so Linux can exec the Windows `.exe` and read stdout. Helper discovery via `/mnt/c/...` needs **DrvFs automount** (`[automount] enabled=true`) unless an absolute Windows path is passed another way. `appendWindowsPath` is **not** required if the client uses an absolute path to the helper. Direct AF_UNIX from WSL2 → Windows remains unavailable ([WSL#8321](https://github.com/microsoft/WSL/issues/8321)). | **R** ([WSL settings](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)); no WSL2 e2e **V** yet |
| **Enterprise policy impact** | **Interop disabled** (per-distro `wsl.conf` or fleet lockdown): bridge **fails closed** — product must refuse or fall back (daemon-in-WSL). **Intune / enterprise WSL controls** can restrict WSL availability and features; treat “no interop / no WSL” as a supported error with a clear message. **AppLocker / WDAC:** helper and service binaries need publisher or path allow rules ([AppLocker](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview), [WDAC](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol)). **Code signing:** required for locked fleets; unsigned spike `.exe` will be blocked. **EDR:** may quarantine new helpers on first sight — plan vendor allowlisting. | **R** |
| **Required allowlisting** | (1) Windows Service binary; (2) helper `.exe` (publisher allow preferred); (3) `%ProgramData%\Snyk\` socket/config dir; (4) outbound network from the **daemon** (not from WSL) if the daemon exchanges assertions/tokens with the control plane. | **R** |
| **Upgrades / version skew** | Daemon advertises `x-snyk-daemon-version` (**V** on Windows CI). Helper rejects mismatched expected version (coded in spike helper). Linux client should treat helper/daemon version errors as hard failures — never fall back to reading a private key from `/mnt/c` (pitch M5). Suggested rollout: **daemon → helper (MDM) → Linux clients**. Skew window: old helper + new daemon should error clearly; document min compatible versions. | Header/client **V** on CI; fleet rollout **R** |
| **Uninstall / unenroll / verify** | **Uninstall:** stop/remove Windows Service; delete helper; remove ProgramData socket+config; revoke machine credential. **WSL cleanup:** delete per-user token caches and any host-credential pointer files (ADS ForgetHost-style). **Admin verify / health:** (1) service Running; (2) `helper -whoami` (Windows identity); (3) helper → daemon token fetch; (4) from WSL, one-shot Linux client token fetch. **Logs:** Windows Event Log + daemon log file; helper stderr on failure; Linux client debug log for interop launch errors. Spike script `run-wsl2-bridge.ps1` is a starting checklist (needs nested WSL2 host). | **R**; script/helper flags **V** as code only |
| **Complexity** | **Medium–high.** Good: one machine-wide privileged component, no key in WSL. Cost: interop + Authenticode + DACL + path discovery + fleet allowlisting. Main risks: interop off at scale; AppLocker/WDAC/EDR blocking helper; automount off; version skew during rollout. | **R** |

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
