# GUI Framework Decision & Comparison

Following the GUAP `*2rust` architecture consolidation, **`mail2rust`** standardizes on **`iced 0.14`** with the pure-Rust **`tiny-skia`** CPU renderer across both Windows and Linux (having retired the earlier `mail2rust-win32` / `winsafe` frontend), sharing 100% of the domain crates (`mail2rust-core`, `mail2rust-pst`, `mail2rust-eml`, `mail2rust-mbox`, `mail2rust-filter`, `mail2rust-forensics`, `mail2rust-sync`, `mail2rust-imap`, and `mail2rust-outlook`).

---

## Why Iced 0.14 (`tiny-skia`)?

| Criterion | `mail2rust-iced` (`Iced 0.14` / `tiny-skia`) | Electron / WebView2 / Python Tkinter GUIs |
| :--- | :--- | :--- |
| **Runtime Dependencies** | **Zero** — self-contained static binary | 150–300+ MiB Chromium/Node.js or Python interpreter + Tcl/Tk |
| **GPU / Hardware Acceleration** | **Zero** — `tiny-skia` pure-Rust CPU renderer (no `wgpu`) | GPU process / WebView2 runtime required |
| **Windows Server RDP & VM Stability** | Safe — compiled with `tiny-skia` CPU renderer (no GPU driver / DXGI dependency) | Frequent black screens or elevated admin WebView2 failures |
| **Platform Coverage** | **Windows, Linux** | Multi-OS with heavy memory footprint |
| **Memory Usage (Idle)** | **~25–45 MiB** | 250–600+ MiB |
| **Memory Safety** | **`#![forbid(unsafe_code)]`** | Native/C++ or WebView runtime exposure |
| **System File Dialogs** | `rfd` native OS file/folder pickers | IPC bridge dialogs |

---

## Key Technical Implementation Notes

1. **Pure-Rust CPU Rasterization (`tiny-skia`)**:
   - `Cargo.toml` configures `iced` with `default-features = false` and `tiny-skia` (without `wgpu`), guaranteeing deterministic software rendering over headless VMs, elevated Windows sessions, and RDP without GPU driver failures.
2. **CLI-to-GUI Dispatcher (`mail2rust gui`)**:
   - Running `mail2rust` with no subcommands or `mail2rust gui` spawns `mail2rust-iced.exe` on Windows and `mail2rust-iced` on Linux (macOS currently unsupported), while keeping `--iced` accepted as a compatibility flag alongside `--sample` and optional mailbox `<PATH>`.
3. **Zero-Outlook Cross-Platform Parity**:
   - Unlike legacy Windows email migration utilities that wrap Outlook's `MSMAPI32.DLL` or `pywin32` COM objects, `mail2rust-iced` calls `mail2rust-pst` directly in pure Rust — allowing Linux (macOS currently unsupported) forensics analysts to inspect, validate, split, merge, and generate 64-bit Unicode `.pst` archives identically to Windows users.
