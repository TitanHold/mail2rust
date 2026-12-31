# Security & Stability Considerations (`mail2rust`)

---

## 1. Memory Safety & `#![forbid(unsafe_code)]`

12 of the 13 crates in `mail2rust` compile with **`#![forbid(unsafe_code)]`**:
- `mail2rust-core`, `mail2rust-pst`, `mail2rust-eml`, `mail2rust-mbox`, `mail2rust-filter`, `mail2rust-forensics`, `mail2rust-sync`, `mail2rust-imap`, `mail2rust-outlook`, `mail2rust-mcp`, `mail2rust-cli`, and `mail2rust-iced`.
- `unsafe` is strictly isolated to `mail2rust-win32` for native Win32 Common Control (`winsafe`) windowing and Vista+ COM dialog handles.

---

## 2. Adversarial Input & Parser Hardening

- **ZIP / Archive Traversal Guards**: `ArchiveReader` and `OlmReader` strip `.` and `..` path traversal segments and sanitize filenames before creating output paths.
- **OLE2 (`[MS-CFB]`) Cycle Bounds**: `MsgReader` enforces bounded sector traversal so malformed `.msg` files cannot trigger infinite loops or OOM panics.
- **Mutational Fuzzing**: Core MIME, MBOX, EMLX, MSG, OLM, and PST parsers are tested against 70,000+ mutational fuzz inputs without panicking.
- **CSV Formula Neutralization**: Forensic CSV manifests neutralize leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters to prevent spreadsheet formula execution.

---

## 3. Authentication, Network & Release Hardening

- **Strict Local-Only Default**: Offline format conversions, PST reading/writing, validation, search, and auditing perform zero network calls.
- **OAuth 2.0 Loopback Isolation**: `mail2rust oauth-login` binds strictly to `127.0.0.1` for RFC 8252 PKCE redirects and exchanges authorization codes over TLS.
- **Air-Gapped HTML Reports**: `--html-index` outputs enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';`.
- **MSVC Binary Mitigations**: Windows release builds enable Control Flow Guard (`-C control-flow-guard=on`), `/CETCOMPAT`, and `/STACK:16777216`.
- **MCP Fail-Closed Policy Gating, Schema Precedence & `guap/rollback` (`guap-mcp`)**: `mail2rust-mcp` exposes `8` read-only + `7` mutating tools and defaults to `PolicyMode::ReadOnlyOnly` (rejecting all mutating/disk-writing tools with JSON-RPC `-32003` **before** `-32602` `validate_against_schema` checks); `--dry-run-only` allows `dry_run: true` previews only, live mutations require `--allow-mutating` plus `confirm_destructive: true`, and `guap/rollback` restores `.bak` backups, `LoadBehavior` `DWORD` values, or generated output files under matching policy gates.
- **Vulnerability Reporting**: See [`SECURITY.md`](https://github.com/TitanHold/mail2rust/blob/main/SECURITY.md) or submit a private advisory via GitHub Security Advisories.

---

## 4. TitanHold Rust Hardening Standards & Deep Verification (R7)

`mail2rust` implements the four TitanHold Rust hardening, verification, supply-chain, and UI consolidation pillars documented in [`guap-kit/docs/RUST_HARDENING_STANDARDS.md`](https://github.com/TitanHold/guap-kit/blob/main/docs/RUST_HARDENING_STANDARDS.md) and [`guap-kit/docs/WIN32_UI_REMOVAL_PLAN.md`](https://github.com/TitanHold/guap-kit/blob/main/docs/WIN32_UI_REMOVAL_PLAN.md):

1. **Workspace Lints, `#![forbid(unsafe_code)]` & `zerocopy` NDB Headers**: Root `[workspace.lints]` enforces `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`, `ptr_as_ptr = "deny"`, `borrow_as_ptr = "deny"`, and `cast_possible_truncation = "warn"` across all workspace crates. All 12 non-Win32 crates (including `mail2rust-pst` and pure-Rust test targets) enforce `#![forbid(unsafe_code)]`, and `mail2rust-pst` maps MS-PST headers and trailers (`PstHeaderRaw`, `BtreePageTrailerRaw`, `BtreePageTrailerAnsiRaw`) with `zerocopy` (`0.8.63`) checked derives.
2. **Property Testing, Nextest & Miri Deep Verification**: `mail2rust-pst` exercises `proptest` (`1.12.0`) in `proptest_pst.rs` (`cyclic_crypt` and `permute_bytes`/`depermute_bytes` involutions plus NDB/LTP/`PstReader` no-panic checks). `.config/nextest.toml` and `.github/workflows/verify.yml` execute `cargo nextest run --profile ci --workspace --locked` across Windows and Linux plus `cargo miri test --locked` (`MIRIFLAGS="-Zmiri-tree-borrows"`) across pure-Rust crates (`core`, `pst`, `eml`, `mbox`, `filter`, `forensics`, `sync`, `outlook`, `mcp`).
3. **Supply-Chain & Policy Hardening**: Enforces `cargo deny --locked check advisories bans licenses sources`, 40-character SHA-pinned GitHub Actions with `permissions: contents: read`, MSVC `/STACK:16777216` + CFG + `/CETCOMPAT`, and offline `default-src 'none'` HTML index CSP.
4. **UI Consolidation Roadmap (`iced` / `tiny-skia`)**: `mail2rust-iced` provides the `#![forbid(unsafe_code)]` cross-platform Iced `0.14` (`tiny-skia`) interface aligned with the ecosystem `WIN32_UI_REMOVAL_PLAN.md` consolidation blueprint.
