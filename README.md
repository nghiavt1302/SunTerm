# SunTerm

<p align="center">
  <img src="assets/SunTerm-icon-1024.png" width="128" height="128" alt="SunTerm icon" />
</p>

A fast, lightweight, native macOS SSH, SFTP, and Terminal client built in **pure Rust** with **GPUI** (Metal & CoreText), `alacritty_terminal`, and `russh` — targeting **macOS 14+ (Apple Silicon / `arm64`)**.

## Features

- **Native GPU-Accelerated Terminal**: Built on GPUI + `alacritty_terminal` with 5 built-in color schemes (Catppuccin Mocha, Dracula, Tokyo Night, One Dark, Light), recursive split panes (`Cmd+D` / `Cmd+Shift+D`), broadcast input, scrollback search (`Cmd+F`), copy-on-select, right-click paste, and `Cmd+Click` URL opening.
- **Keyword Highlighting**: Live regex-based highlighting rules with customizable colors and bold styling (built-in rules for errors, warnings, success, IPv4, and UUIDs).
- **Shell Integration (OSC 133)**: Prompt jump navigation (`Cmd+↑` / `Cmd+↓`) and inline left-gutter exit code indicators.
- **Encrypted Local-First Vault**: SQLite (WAL) with `Argon2id` key derivation + `XChaCha20-Poly1305` field-level encryption (AAD), `zeroize` on drop, optional macOS Keychain / Touch ID quick unlock, `~/.ssh/config` importer, and encrypted `.tvault` backup export/import.
- **SSH Multiplexing & Security**: Pure-Rust `russh` client supporting password, private key file (or Vault Keychain), SSH Agent, keyboard-interactive auth, recursive `ProxyJump`, TOFU `known_hosts` verification, Ed25519 key generation, connection pooling across terminals/split panes/SFTP/tunnels, and live reconnect.
- **Host System Monitor**: Lightweight zero-agent mini-bar showing live `CPU`, `RAM`, `Disk`, and `Network` stats over the pooled SSH connection.
- **Dual-Pane SFTP Browser**: `Local ↔ Remote` and `Remote ↔ Remote` file management with drag-and-drop upload from Finder (with Overwrite / Keep Both / Skip conflict prompt), editable path bar, sortable columns (`Name`, `Size`, `Permissions`, `Updated At`), **Edit Locally** with atomic-save auto-sync, **Sudo Mode**, and transfer queue with **Pause/Resume** and bandwidth rate limiting.
- **Port Forwarding & Snippets**: Live Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) tunnels, plus reusable command snippets with `{{variable}}` prompts.
- **Multi-Protocol Support**: Local PTY (`$SHELL`), SSH, Mosh (`mosh-client`), Serial/UART (`/dev/cu.*`), and Telnet (RFC 854/NAWS), plus **Login Scripts** (`Expect → Send` with ANSI stripping and regex support).

## Quick Start

Requires Rust toolchain (`aarch64-apple-darwin`) and macOS 14+ with Command Line Tools.

```bash
# Run in release mode
cargo run --release -p tc-app

# Run workspace tests
cargo test --workspace

# Build & package dist/SunTerm.app and dist/SunTerm-arm64.dmg
./scripts/bundle-macos.sh
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for the workspace crate layout, concurrency model, security key hierarchy, and SQLite schema.

## License

MIT
