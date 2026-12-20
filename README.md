# opencode-unitflow

OpenCode exposes one `/task-graph` command and the control tools declared by UnitFlowCore. Each OpenCode project, work directory and session has its own durable store. UnitFlowCore owns graph transitions, supervision, preplanning, compaction, the hash chain and recovery.

## Use

Install the tarball for the host line alongside `unitflow-core@^1.0.0` and add the installed plugin to the OpenCode v1 `plugin` list in `opencode.json`. For a local checkout, the server entry can also be loaded by absolute file URL. Provide Node ^22.19 or >=24 on PATH. The Bun-based OpenCode executable launches a Node worker over private IPC for the SQLite, compression and platform primitives. In a Node host the same adapter runs in process.

Run `/task-graph <task>`. The controller uses `dynamic_context_workflow` for start, approval, pause, continuation and status. Human choices use a native question callback when supplied or a session-specific `/task-graph answer <question-id> <number>` exchange. Read the resulting tool receipt for the next lifecycle state. The optional TUI status command projects the latest completed control receipt using Core's browser view model.

Configure a chat-completions-compatible model in OpenCode. Modern hosts accept plugin options in a package/options pair. To pin an independent Direct route use the following options. A local OpenAI-compatible server may use HTTP on loopback. Remote providers require HTTPS.

```json
{
  "config": {
    "provider": "local",
    "model": "my-model",
    "storageFormat": "sqlite",
    "direct": { "endpoint": "http://127.0.0.1:8080/v1/chat/completions" }
  }
}
```

For a remote endpoint, `config.direct.apiKeyEnv` names the environment variable holding the key. Configure one-argument hosts using OpenCode's model and provider settings or a local wrapper that calls `unitFlowPlugin(input, options)`. Very early ToolContext versions have no permission prompt. Their independent native tools require an explicit list such as `legacyAllowedTools: ["read"]` in the wrapper. The default private store is under the platform data directory in `opencode/unitflow`. `config.storageRoot` selects an alternative trusted private directory.

## Host boundaries

| Port | OpenCode surface | Adapter-owned operation |
|---|---|---|
| Session and UI | Session history, chat and event hooks, permission prompts and TUI notifications | Synchronous durable plugin records, scoped authority, exact human choice binding, Node workflow script loader |
| LLM | Provider/model observation and headers. An explicitly supplied raw client can report reasoning, usage and input metering | OpenAI-compatible HTTP/SSE, reasoning/tool-call fragments, usage, cancellation, bounded reads when configured, HTTP status receipts and redirect refusal |
| Tools | Core specs as OpenCode Zod tool definitions, live ToolContext permission checks | Bound child scopes expose reviewed read/write/bash implementations. Shell and write run through a proven confinement backend |
| Workspace | OpenCode work directory, worktree and optional workspace adapter registration | Public path checks, pinned single-link reads, directory digest and one-read ZIP inventory |
| Storage | Session/project identity | SQLite journal, CAS ledger with independent witness, files or SQLite blobs, exclusive cross-process leases and SQLite boundary backups |
| TUI | Command palette, session tool receipts and dialog | Browser-safe Core projections |

Observed provider usage supplies exact billed counts when the provider returns them. An explicit preflight token limit requires an exact meter. Set `config.direct.tokenCountEndpoint` to a trusted service that accepts the exact wire payload and returns `{ "tokens": 25, "method": "exact", "meterVersion": "..." }`. Set `meterVersion` to pin the tokenizer and template, and `tokenCountKeyEnv` if authentication is required. Standard OpenCode session prompts run their own agent loop, so the default Direct transport uses HTTP. Provider-specific OAuth or a wire protocol other than chat completions requires a compatible raw bridge. Programmatic integrations can supply a raw client with `capabilities.rawReasoning`, `capabilities.exactUsage`, `complete` and optionally `metering.measureInput`.

OpenCode permission hooks express intent. Confined subprocesses use an allowlisted environment and a separate OS backend. The platform layer tries a host confinement provider first when available, then probes these backends in order. Exhaustion raises `DIRECT_SANDBOX_UNAVAILABLE` with per-tier diagnostics.

| OS | Independent confinement tiers |
|---|---|
| Linux | Bubblewrap + seccomp (`full`), Landlock + seccomp (`full` on kernel ABI 6 or later with signal/abstract-UNIX-socket scoping; `partial` on ABI 1–5 without signal/IPC scoping) |
| Windows | MXC ProcessContainer, AppContainer/LPAC + Job Object, restricted token + Low Integrity workspace label (`S-1-16-4096`) + private-root deny ACEs + Job Object |
| macOS | Native Seatbelt API (`sandbox_init` via Koffi), `/usr/bin/sandbox-exec` + SBPL, signed App Sandbox helper |

Windows filesystem primitives and native Seatbelt use Koffi. MXC uses the optional Microsoft SDK. The Windows AppContainer/LPAC and restricted-token tiers compile and cache a native Win32 launcher via inbox .NET Framework `csc.exe` (falling back to PowerShell `-ExecutionPolicy Bypass -EncodedCommand` if needed, never `-File windows.ps1`), stage outer and inner launcher payloads via private files to stay under Windows command-line limits, and maintain per-user ref-counted grant recovery state in a global per-user directory outside the workspace (removing only invocation-specific ACEs and restoring only the workspace mandatory label on `1 -> 0`). The macOS helper tier requires building and signing `platform/native/app-sandbox-helper` from `AppSandboxHelper.swift` with `app-sandbox.entitlements` and provisioning app-scoped security bookmarks for the exact workspace in the private store at `.unitflow-bookmarks/read-only.bookmark` (created with `.securityScopeAllowOnlyReadAccess`, verified read-only by the helper before child launch) and `.unitflow-bookmarks/workspace-write.bookmark` (`danger-full-access` is rejected). Linux x64 and arm64 ship packaged cBPF filters for Bubblewrap; other architectures and the Landlock launcher require system Python 3 and `libseccomp`.

## Release lines

| Slot | Verified OpenCode plugin and SDK range | Era |
|---:|---|---:|
| 0 | 1.19.0–1.19.6 | 1 |
| 1 | 1.18.0–1.18.35 | 1 |
| 2 | 1.17.0–1.17.20 | 1 |
| 3 | 1.16.0–1.16.2 | 2 |
| 4 | 1.15.0–1.15.13 | 2 |
| 5 | 1.14.17–1.14.51 | 2 |
| 6 | 1.4.0–1.4.17 | 2 |
| 7 | 1.3.0–1.3.17 | 3 |
| 8 | 1.2.0–1.2.27 | 4 |
| 9 | 1.1.1–1.1.65 | 4 |

`compat/lines.json` records published patches shared by both npm packages. Later patches and development versions on a supported minor line use its latest applicable feature set. Feature arrays contain patch numbers at which the corresponding capability changes state, starting disabled. The source uses runtime health or the installed plugin version and falls back conservatively to the stamped minimum. Era 1 archives expose a default server module and named plugin function. Era 4 omits the TUI entry. Within a line, the package includes the union of eligible entry points, while runtime hooks use the installed patch surface. For example, TUI begins at 1.3.4, experimental workspace at 1.4.5, dispose at 1.15.11, and the v2 effect/promise exports at 1.17.10. Early 1.1 hosts use the config command template.

From this directory, run the following commands.

```sh
npm test
node scripts/pack-line.mjs --all --check
node scripts/pack-line.mjs --all
node scripts/pack-line.mjs --slots 0,9 --out dist/sample
```

Each check performs an actual offline npm pack, unpacks the archive and compares every member to the staged source. Publishing mode writes tarballs, OPENCODE-COMPATIBILITY.json and SHA256SUMS.json in the output directory. The source package uses local dependency links for development. Archives contain only package files.

The Linux verification record includes the exact file inventory, archive digests and completed tool receipts from ten upstream OpenCode executables. Each executable loaded the corresponding archive entry and handled `/task-graph status` with a deterministic local model endpoint. The managed workflow, crash recovery and delivery tests run separately against the real Core engine and orchestrator. Native Windows and macOS runs remain unverified.
