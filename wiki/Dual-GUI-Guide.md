# Desktop GUI Guide (`mail2rust-iced`)

`mail2rust` ships a unified, `#![forbid(unsafe_code)]` pure-Rust desktop application (**`mail2rust-iced`**, built on Iced `0.14` with the `tiny-skia` software renderer) directly over `mail2rust-core`, `mail2rust-pst`, `mail2rust-filter`, `mail2rust-forensics`, `mail2rust-imap`, and `mail2rust-outlook` (the legacy `mail2rust-win32` / `winsafe` frontend has been retired):

| Feature / Surface | `mail2rust-iced` |
| :--- | :--- |
| **Rendering Stack** | Iced `0.14` (`tiny-skia` pure-Rust CPU renderer, no `wgpu`) |
| **Platforms** | Windows (`x86_64`), Linux (`x86_64`) |
| **Zero-GPU / RDP Safety** | Built with `tiny-skia` pure-Rust CPU rasterizer (no GPU required; safe over RDP & VMs) |
| **Mailbox Browser & Folder Tree** | Folder sidebar, searchable message table with read/flagged/attachment badges, multi-select checkboxes |
| **Message & MAPI Inspector** | Rich message reader, header table, attachment extractor, and raw MAPI property / hex viewer |
| **Direct PST / MBOX / EML Export** | Modal export studio with format selector, volume splitting (`--max-pst-size`), PST encryption (`None`/`Permute`/`Cyclic`), password protection, and selective checked-item export |
| **Multi-Format Merger** | Interactive Merger modal consolidating PST, MBOX, Maildir, EML, EMLX, MSG, OLM, VCF, and ICS |
| **Live IMAP & Server-to-Server Sync** | One-click provider presets (**Gmail**, **Outlook**, **Yahoo**, **Proton Bridge**, **iCloud**, **Fastmail**), live IMAP ingestion, and zero-disk IMAP-to-IMAP account migration |
| **Forensics & Bates Stamping** | Forensic Chain-of-Custody modal with Bates numbering, SHA-256 Merkle root, and compliance certificate generation |
| **Outlook Extensions (`mail2rust-outlook`)** | Cross-platform `guap-gui-iced` `IcedDataGrid` panels & 7-format `guap-export` integration for NK2 AutoComplete, Attachments/Stats/Contacts, and Office Add-Ins |

---

## Launching the Desktop Studio

```powershell
# Launch the Iced 0.14 desktop GUI (Windows & Linux)
mail2rust
# or
mail2rust gui

# Compatibility alias (also launches mail2rust-iced)
mail2rust gui --iced

# Open a specific mailbox file or directory on startup
mail2rust gui "D:\Archive\Mailbox.pst"

# Launch with the built-in multi-format synthetic sample dataset
mail2rust gui --sample
```
