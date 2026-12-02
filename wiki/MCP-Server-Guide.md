# MCP Server Guide (`mail2rust-mcp`)

`mail2rust` ships a native, policy-gated JSON-RPC 2.0 `stdio` **Model Context Protocol (MCP)** server (`protocolVersion: "2024-11-05"`), accessible via `mail2rust mcp` or the standalone `mail2rust-mcp` executable. It exposes **15 structured tools (`8` read-only + `7` mutating)** governed by `guap-mcp` `PolicyMode` and advertises `capabilities.experimental.guapRollback = true` in `initialize`, so LLM agents (Claude Desktop, Cursor, Google Antigravity, Windsurf, AutoGPT) can safely inspect, validate, audit, and—when explicitly authorized—convert, split, merge, or edit mailbox datasets.

---

## 1. Architecture & Policy Modes (`-32003` Safety Gating)

All internal tracing is routed exclusively to `stderr`, keeping `stdout` strictly compliant with newline-delimited JSON-RPC 2.0.

```mermaid
flowchart LR
    A["AI Agent<br/>(Claude / Cursor / Antigravity)"] <-->|"stdio (JSON-RPC 2.0)"| B["mail2rust-mcp<br/>guap-mcp PolicyMode Gate + Schema + guap/rollback"]
    B -->|"Always Allowed (8 RO)"| RO["Read-Only Tools (8)<br/>sniff · validate_pst · audit<br/>nk2_inspect · outlook_attach<br/>outlook_stats · outlook_contacts · office_addins"]
    B -->|"-32003 Default / --allow-mutating + confirm_destructive (7 Mut)"| MUT["Mutating Tools (7)<br/>convert · split · merge<br/>nk2_edit · outlook_attach_extract<br/>outlook_attach_strip · office_addins_toggle"]
```

### Policy Modes (`guap-mcp`) & Error Precedence
- **`ReadOnlyOnly` (Default):** All **8 read-only tools** execute freely. All **7 mutating / disk-writing tools** (plus `mail2rust_audit` when optional `output_csv` is supplied) fail closed with **JSON-RPC error `-32003` (`SAFETY REFUSAL`)**.
- **`--dry-run-only` (`DryRunOnly`):** Permits `dry_run: true` previews of mutating tools while refusing all live disk or Registry writes (`-32003`). Takes fail-safer precedence over `--allow-mutating`.
- **`--allow-mutating` (`AllowMutating`):** Permits mutating tools and file-writing arguments **only** when the caller explicitly passes `confirm_destructive: true`; unconfirmed calls fail closed with `-32003`.
- **Policy-First Schema Validation (`-32003` before `-32602`):** Across both the legacy dispatcher (`validate_against_schema` + `ensure_legacy_schema_properties` exposing `dry_run` and `confirm_destructive`, plus positive-integer/overflow validation on `mail2rust_split` `max_volume_mb`) and the `guap-mcp` Outlook/Office registry, `-32003` policy enforcement runs **before** `-32602` JSON Schema validation.

---

## 2. Launching & Client Configuration

### Running via `mail2rust` CLI or Standalone Binary
```bash
# Default: ReadOnlyOnly (-32003 on mutating/disk-writing tools)
mail2rust mcp
mail2rust-mcp

# Preview-only mode (allows dry_run=true previews; blocks live writes with -32003)
mail2rust mcp --dry-run-only
mail2rust-mcp --dry-run-only

# Enable mutating tools (requires confirm_destructive=true per mutating call)
mail2rust mcp --allow-mutating
mail2rust-mcp --allow-mutating

# Dump the raw JSON tool schemas for all 15 tools
mail2rust mcp --tools
```

### Claude Desktop (`claude_desktop_config.json`) & `mcp.json`
```json
{
  "mcpServers": {
    "mail2rust": {
      "command": "mail2rust",
      "args": ["mcp"],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

### Cursor IDE (`.cursor/mcp.json`) & Google Antigravity (`antigravity.json`)
```json
{
  "mcpServers": {
    "mail2rust": {
      "command": "mail2rust-mcp"
    }
  }
}
```

### Smithery.ai Registry Manifest (`smithery.yaml`)
`mail2rust` includes a root-level [`smithery.yaml`](https://github.com/adpaolucci/mail2rust/blob/main/smithery.yaml) declaring the standalone `mail2rust-mcp` `stdio` entrypoint (`crates/mail2rust-mcp`).

---

## 3. Supported JSON-RPC 2.0 Methods

- `initialize` — Negotiates protocol version `2024-11-05`, capabilities (`"tools": {}, "experimental": { "guapRollback": true }`), and `serverInfo` (`mail2rust-mcp` `v3.5.0`).
- `ping` — Health check returning `{}`.
- `notifications/initialized` / `notifications/cancelled` — Handled silently with no response frame.
- `tools/list` — Returns JSON Schema definitions for all **15 tools** (`8` read-only + `7` mutating).
- `tools/call` — Enforces `-32003` policy gates before `-32602` JSON Schema validation, then dispatches tool execution and wraps structured JSON results inside `content: [{ "type": "text", "text": "..." }]` with `isError`.
- `guap/rollback` — Executes or dry-runs compensating restores from `RollbackSnapshot` payloads under the active `PolicyMode` (`ReadOnlyOnly` -> `-32003`, `DryRunOnly` requires `dry_run: true`, `AllowMutating` requires `confirm_destructive: true` unless `dry_run: true`).

---

## 4. Exposed MCP Tools (15 Total: 8 Read-Only + 7 Mutating)

### Core Mailbox & Custody Tools (6: 3 Read-Only + 3 Mutating)

| Tool Name | Mode | Required Inputs | Optional Inputs | Description |
| :--- | :---: | :--- | :--- | :--- |
| **`mail2rust_sniff`** | Read-Only | `path` | — | Inspects magic bytes and directory layout to classify PST, OST, MBOX, EML, EMLX, MSG, OLM, Maildir, Thunderbird, MH, MMDF, or Babyl stores. |
| **`mail2rust_validate_pst`** | Read-Only | `path` | — | Validates 32-bit ANSI and 64-bit Unicode MS-PST binary integrity (`!BDN` magic, CRC-32 header checksum, and NBT/BBT root B-Tree offsets) without Microsoft Outlook. |
| **`mail2rust_audit`** | Read-Only *(CSV flag gated)* | `path` | `case_number`, `examiner`, `bates_prefix`, `output_csv`, `dry_run`, `confirm_destructive` | Performs cryptographic eDiscovery auditing (SHA-256 Merkle root & Bates stamps); writing `output_csv` to disk requires `--allow-mutating` + `confirm_destructive: true` and emits `RollbackSnapshot`. |
| **`mail2rust_convert`** | **`[MUT]`** | `source`, `destination` | `target_format`, `dedup`, `checkpoint_file`, `resume`, `dry_run`, `confirm_destructive` | Converts between PST, MBOX, and EML hierarchies with optional SHA-256 deduplication and checkpoint resumption (`-32003` under `ReadOnlyOnly`); emits `RollbackSnapshot`. |
| **`mail2rust_split`** | **`[MUT]`** | `source`, `destination_dir` | `max_volume_mb` (`>= 1`), `strategy` (`size` \| `year`), `target_format`, `dry_run`, `confirm_destructive` | Splits oversized archives (>20 GB / >50 GB) into multi-volume PST, MBOX, or EML parts while clustering conversation threads (`-32003` under `ReadOnlyOnly`); emits `RollbackSnapshot`. |
| **`mail2rust_merge`** | **`[MUT]`** | `sources` (array), `destination` | `dedup`, `dry_run`, `confirm_destructive` | Consolidates multiple disparate mailbox archives into a single container with cross-archive SHA-256 deduplication (`-32003` under `ReadOnlyOnly`); emits `RollbackSnapshot`. |

### Outlook Forensics, NK2 & Office Add-Ins (`mail2rust-outlook`, 9: 5 Read-Only + 4 Mutating)

| Tool Name | Mode | Description |
| :--- | :---: | :--- |
| **`mail2rust_nk2_inspect`** | Read-Only | Parse Outlook `.NK2` or `Stream_Autocomplete_*.dat` AutoComplete records |
| **`mail2rust_outlook_attach`** | Read-Only | List attachments with sizes, MIME types, and SHA-256 metadata across PST/OST/MSG/MBOX/EML |
| **`mail2rust_outlook_stats`** | Read-Only | Sent/received communication statistics grouped by correspondent, domain, folder, or month |
| **`mail2rust_outlook_contacts`** | Read-Only | Decode contacts and distribution lists from PST/OST, OAB, `.NK2`, or vCard stores |
| **`mail2rust_office_addins`** | Read-Only | Inspect registered COM, VSTO, XLL, WLL, DOTM, and OTM Office/Outlook add-ins |
| **`mail2rust_nk2_edit`** | **`[MUT]`** | Add, remove, sort, or normalize AutoComplete entries (`-32003` under `ReadOnlyOnly`; supports `dry_run: true` preview; requires `--allow-mutating` + `confirm_destructive: true`; emits `RollbackSnapshot`) |
| **`mail2rust_outlook_attach_extract`** | **`[MUT]`** | Extract attachments to a target output directory on disk (`-32003` under `ReadOnlyOnly`; requires `--allow-mutating` + `confirm_destructive: true`; emits `RollbackSnapshot`) |
| **`mail2rust_outlook_attach_strip`** | **`[MUT]`** | Strip attachments from mailbox containers (`-32003` under `ReadOnlyOnly`; requires `--allow-mutating` + `confirm_destructive: true`; emits `RollbackSnapshot`) |
| **`mail2rust_office_addins_toggle`** | **`[MUT]`** | Toggle add-in `LoadBehavior` under explicit mutating policy gates (`-32003` under `ReadOnlyOnly`; requires `--allow-mutating` + `confirm_destructive: true`; emits `RollbackSnapshot`) |

---

## 5. Compensating Rollback (`guap/rollback` & `RollbackSnapshot`)

| Tool | `RollbackSnapshot` Behavior | Compensating Restore (`guap/rollback`) |
| :--- | :--- | :--- |
| **`mail2rust_nk2_edit`** | In-place edits create a sibling `.bak` via `save_atomic(..., true)`; new-destination writes capture prior bytes up to `8 MiB` | Restores `.bak` (and removes `.bak`), restores `previous_hex`, or removes newly created NK2 and empty new parent dir |
| **`mail2rust_outlook_attach_extract`** | Tracks extracted output paths and `dir_existed` | Removes newly extracted attachment files and empty newly created output directory |
| **`mail2rust_outlook_attach_strip`** | In-place strips create `.msg.bak` / `.pst.bak` (with `no_op` tracking if 0 stripped); copies capture prior bytes up to `8 MiB` | Restores `.bak` and removes backup file, restores `previous_hex`, or deletes stripped copy + empty new parent dir |
| **`mail2rust_office_addins_toggle`** | Captures exact `previous_load_behavior` `DWORD` and `registry_path` | Restores exact prior `LoadBehavior` `DWORD` via `set_office_addin_load_behavior` |
| **`mail2rust_convert`** | Captures `destination` and optional `checkpoint_file` prior bytes up to `8 MiB` | Restores prior files or removes converted output, checkpoint file, and empty new parent dirs |
| **`mail2rust_split`** | Records `created_paths`, `dir_existed`, and `overwrote_existing` (non-restorable if pre-existing entries were overwritten) | Removes newly created split volumes/directories and empty newly created `destination_dir` |
| **`mail2rust_merge`** | Captures `destination` prior bytes up to `8 MiB` | Restores prior archive or deletes merged output and empty new parent dir |
| **`mail2rust_audit`** (`output_csv`) | Captures prior CSV text up to `4 MiB` | Restores prior CSV text or deletes created CSV and empty new parent dir |

---

## 6. Example End-to-End Agent Interaction

> *"Inspect `/evidence/archive.mbox`, convert it to a 64-bit Outlook PST file with Bates stamping prefix `CASE-2026`, and verify that the resulting PST passes structural integrity checks."*

1. **`mail2rust_sniff`** *(read-only, runs in default `ReadOnlyOnly` mode)*:
   ```json
   { "path": "/evidence/archive.mbox" }
   ```
   *Response*: Confirmed `MBOX` format (`12.4 MB`, 420 messages).
2. **`mail2rust_convert`** *(mutating — requires server started with `--allow-mutating` and explicit `confirm_destructive: true`; use `--dry-run-only` + `"dry_run": true` to preview safely first)*:
   ```json
   {
     "source": "/evidence/archive.mbox",
     "destination": "/evidence/output.pst",
     "target_format": "pst",
     "dedup": true,
     "confirm_destructive": true
   }
   ```
   *Response*: Ingested 420 messages, wrote 418 unique messages (2 duplicates skipped), plus `rollback_snapshot`.
3. **`mail2rust_validate_pst`** *(read-only)*:
   ```json
   { "path": "/evidence/output.pst" }
   ```
   *Response*: `is_valid: true`, `magic: 0x4E44424E (!BDN)`, `crc_match: true`, `version: 23`.
4. **`mail2rust_audit`** *(read-only without `output_csv`; passing `output_csv` requires `--allow-mutating` + `confirm_destructive: true`)*:
   ```json
   {
     "path": "/evidence/output.pst",
     "case_number": "CASE-2026-001",
     "bates_prefix": "CASE-2026",
     "output_csv": "/evidence/manifest.csv",
     "confirm_destructive": true
   }
   ```
   *Response*: Bates range `CASE-2026-0001000` to `CASE-2026-0001417`, Root SHA-256 verified, plus `rollback_snapshot`.
