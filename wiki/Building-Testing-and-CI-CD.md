# Building, Testing & CI/CD (`mail2rust`)

`mail2rust` is a **13-crate Cargo workspace** targeting **Rust 2024 Edition** with a minimum supported Rust version (MSRV) of **1.92+**.

---

## 1. Local Toolchain & Platform Dependencies

### Windows (`x86_64-pc-windows-msvc`)
- Rust `1.92+` (`rustup toolchain install stable`) with `rustfmt` and `clippy`.
- Builds all 4 binaries (`mail2rust`, `mail2rust-win32`, `mail2rust-iced`, `mail2rust-mcp`).

### Linux (`ubuntu-latest` / Debian-based)
```bash
sudo apt-get update && sudo apt-get install -y \
  libssl-dev libfontconfig1-dev libgtk-3-dev \
  libx11-dev libxi-dev libxrandr-dev libxinerama-dev libxcursor-dev \
  libgl1-mesa-dev libglu1-mesa-dev libwayland-dev libxkbcommon-dev \
  libxkbcommon-x11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

### macOS (`Unsupported for Now`)
- Platform Support: Windows (`x86_64`) and Linux (`x86_64`). macOS is currently not supported for the time being.

---

## 2. Build & Verification Commands

```bash
# Format, lint, test, audit, and build release binaries
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --verbose
cargo deny --locked check advisories bans licenses sources
cargo build --workspace --release
```

### 13 Workspace Crates
`mail2rust-core`, `mail2rust-pst`, `mail2rust-eml`, `mail2rust-mbox`, `mail2rust-filter`, `mail2rust-forensics`, `mail2rust-sync`, `mail2rust-imap`, `mail2rust-outlook`, `mail2rust-cli`, `mail2rust-win32`, `mail2rust-iced`, `mail2rust-mcp`.

---

## 3. GitHub Actions CI, CodeQL, `cargo-deny` & Policy G10 Releases

- **`.github/workflows/ci.yml`**: Runs `cargo fmt --check` (Linux), `cargo clippy -- -D warnings`, `cargo test --workspace`, and `cargo build --workspace --release` across `ubuntu-latest` and `windows-latest`, plus `taiki-e/install-action (cargo-deny --locked check advisories bans licenses sources)` (`deny.toml`) auditing `advisories bans licenses sources`.
- **`.github/workflows/codeql.yml`**: Automated GitHub CodeQL static security scanning covering Rust source code and GitHub Actions workflows on pushes, pull requests, and weekly schedules.
- **`.github/workflows/release.yml`**: Governed by **GUAP Policy G10** (`YYYY.MM.DD-<h4>` UTC date + 4-character lowercase commit SHA Git tags; Cargo SemVer `YYYY.M.D+<h4>`) with protected `release-approval` environments; builds release archives for `x86_64-pc-windows-msvc` and `x86_64-unknown-linux-gnu` (macOS is currently not supported for the time being), embeds `SBOM-crates.txt` (`cargo tree --workspace --locked`), generates per-archive `.sha256` sidecars and `SHA256SUMS.txt`, and publishes GitHub Releases.
- **`packaging/`**: Houses ready-to-submit WinGet (`packaging/winget/`) and Homebrew (`packaging/homebrew/mail2rust.rb`) manifests.
