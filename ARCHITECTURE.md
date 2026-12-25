# Kiến trúc & Lộ trình Triển khai — Termius-like Client cho macOS (Rust + GPUI)

Tài liệu này mô tả kiến trúc hệ thống, mô hình bảo mật, lược đồ cơ sở dữ liệu và lộ trình triển khai cho ứng dụng Terminal/SSH Client dành riêng cho **macOS 14+ (Sonoma trở lên) trên Apple Silicon (`aarch64-apple-darwin`)**, viết thuần Rust với GPU UI framework **GPUI**.

---

## 1. Tóm tắt Quyết định Thiết kế

| Hạng mục | Quyết định | Lý do |
| :--- | :--- | :--- |
| **Nền tảng mục tiêu** | macOS 14+ (Sonoma+), chỉ `arm64` (Apple Silicon), phân phối `.app`/`.dmg` ngoài App Store | Build nhanh, không bị giới hạn bởi App Sandbox (truy cập tự do `~/.ssh`, local PTY, Serial port, `mosh-client`). |
| **UI Framework** | **GPUI** (Zed) + `gpui-component` | Render trực tiếp bằng Metal & CoreText, hỗ trợ 120fps, cảm giác native macOS, 100% Rust, không WebView. |
| **Terminal Emulator** | `alacritty_terminal` | Bộ xử lý VT100/xterm chuẩn, hiệu năng cao, đã được chứng minh thực tế cùng GPUI trong Zed. |
| **SSH & SFTP** | `russh` + `russh-sftp` (Tokio async) | Thuần Rust, không phụ thuộc thư viện C (`libssh2`/`OpenSSL`), kiểm soát chặt channel, ProxyJump, Port Forwarding & SFTP. |
| **Giao thức mở rộng** | Local PTY (`portable-pty`), Serial (`tokio-serial`), Telnet (thuần Rust RFC 854), Mosh (`mosh-client` qua PTY) | Cân bằng giữa tính thuần Rust và độ ổn định thực tế của giao thức Mosh (SSP/UDP). |
| **Vault & Lưu trữ** | Local-first SQLite + mã hóa AEAD (`XChaCha20-Poly1305`) + Export/Import bản backup mã hóa | An toàn, không cần backend server, dễ mở rộng sync sau này. |
| **Bảo mật & Mở khóa** | Master Password (`Argon2id`) + mở khóa nhanh bằng **Touch ID** (macOS Keychain) + Auto-lock khi idle | Bảo mật cao, vẫn tiện mở nhanh hằng ngày trên Mac. |
| **Giao diện SFTP** | **Dual-Pane SFTP Tab** độc lập (Local ↔ Remote hoặc Remote ↔ Remote) | Chuẩn trải nghiệm Termius, rõ ràng, quản lý trạng thái UI gọn gàng. |

---

## 2. Kiến trúc Cargo Workspace

Dự án được tổ chức thành Cargo workspace nhiều crate để tách biệt rõ tầng giao diện (GPUI), tầng giao thức (Tokio async), tầng terminal và tầng bảo mật Vault.

```mermaid
graph TD
    app["crates/app<br/>(Binary, macOS Menu, Bundle)"]
    ui["crates/ui<br/>(GPUI Views, Tabs, Splits, SFTP UI)"]
    term["crates/terminal<br/>(alacritty_terminal + Metal Grid View)"]
    vault["crates/vault<br/>(SQLite, Crypto, Keychain/TouchID)"]
    ssh["crates/ssh<br/>(russh, Auth, ProxyJump, Tunnels)"]
    sftp["crates/sftp<br/>(russh-sftp, Dual-Pane FS, Queue)"]
    proto["crates/protocols<br/>(Local PTY, Mosh, Serial, Telnet)"]
    core["crates/core<br/>(Domain Models, Traits, Events)"]

    app --> ui
    app --> vault
    ui --> term
    ui --> vault
    ui --> ssh
    ui --> sftp
    ui --> proto
    ui --> core
    term --> core
    ssh --> core
    ssh --> vault
    sftp --> ssh
    sftp --> core
    proto --> core
    vault --> core
```

### Trách nhiệm từng crate

- **`crates/core`**:
  - Các model dùng chung: `Host`, `Group`, `Tag`, `SshKey`, `PortForwardRule`, `Snippet`, `KnownHost`, `SessionTarget`.
  - Trait trung tâm `SessionBackend` (chuẩn hóa đọc/ghi luồng byte, resize PTY, đóng kết nối, trạng thái kết nối) để `crates/terminal` không cần biết bên dưới là Local PTY, SSH, Mosh, Serial hay Telnet.
- **`crates/vault`**:
  - Quản lý SQLite (`rusqlite` / `sqlx`), migration, truy vấn CRUD cho Hosts, Groups, Tags, Keys, Snippets, Port Forwards, Known Hosts.
  - Crypto engine (`argon2`, `chacha20poly1305`, `zeroize`).
  - Bridge tới macOS Keychain & `LocalAuthentication` (Touch ID) qua `security-framework` / `objc2`.
  - Bộ import `~/.ssh/config` (parse `Host`, `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump`, `ForwardAgent`).
  - Export/Import file backup mã hóa (`.tvault`).
- **`crates/ssh`**:
  - Quản lý SSH session trên Tokio runtime bằng `russh`.
  - Hỗ trợ xác thực: Password, PublicKey (Ed25519/RSA/ECDSA), macOS `SSH_AUTH_SOCK` Agent, Keyboard-Interactive (2FA/OTP).
  - Hỗ trợ `ProxyJump` (nhiều hop qua `direct-tcpip` channel).
  - Quản lý vòng đời Port Forwarding: Local (`-L`), Remote (`-R`), Dynamic SOCKS5 (`-D`) độc lập hoặc gắn kèm session.
  - Xác thực Host Key (TOFU — Trust On First Use, cảnh báo MITM khi fingerprint thay đổi).
- **`crates/sftp`**:
  - Trừu tượng hóa `FileSystemProvider` với 2 implementation: `LocalFsProvider` và `SftpFsProvider` (`russh-sftp`).
  - Cho phép Dual-Pane hoạt động linh hoạt: `Local ↔ Remote`, `Remote ↔ Local`, hoặc `Remote A ↔ Remote B` (stream trực tiếp qua bộ đệm RAM không cần lưu tạm ra đĩa).
  - `TransferQueue`: hàng đợi upload/download đa luồng, theo dõi tiến độ (bytes/s, ETA), tạm dừng/hủy, xử lý xung đột file (Overwrite / Skip / Rename).
- **`crates/protocols`**:
  - **Local Terminal**: `portable-pty` gọi shell mặc định của user (`$SHELL`, thường là `/bin/zsh` với login flag `-l`).
  - **Mosh**: Tự tìm `mosh-client` (Homebrew `/opt/homebrew/bin/mosh-client` hoặc cấu hình tùy chỉnh), thực hiện bước bootstrap SSH qua `russh` để lấy `MOSH_KEY` & UDP port rồi spawn `mosh-client` trong PTY.
  - **Serial/UART**: `tokio-serial` (chọn device `/dev/cu.*`, baud rate, data bits, parity, stop bits, flow control).
  - **Telnet**: Client TCP thuần Rust xử lý cơ bản RFC 854 (IAC, NAWS resize, SGA, ECHO).
- **`crates/terminal`**:
  - Bọc `alacritty_terminal::Term` + `FairMutex`.
  - Custom GPUI `Element` vẽ cell grid (background rects, glyph runs qua CoreText, cursor block/beam/underline, selection highlight, URL hover underline).
  - Hỗ trợ 256-color, TrueColor (24-bit), bracketed paste, mouse reporting, tìm kiếm trong scrollback (`Cmd+F`), ghi log session ra file.
- **`crates/ui` & `crates/app`**:
  - Toàn bộ giao diện GPUI, điều hướng, hệ thống Tab & Split Pane đệ quy, Command Palette (`Cmd+K`), macOS native menu bar & phím tắt.

---

## 3. Kiến trúc Concurrency & Threading

Để terminal giữ được **120fps** ngay cả khi `cat` file lớn hoặc chạy nhiều tunnel/SFTP song song:

1. **GPUI Main Thread (UI & Metal Rendering)**:
   - Chỉ xử lý sự kiện chuột/phím, layout và vẽ frame. Tuyệt đối không thực hiện I/O mạng hay mã hóa Argon2id trên main thread.
2. **Tokio Multi-Thread Runtime (Background I/O)**:
   - Chạy toàn bộ `russh`, `russh-sftp`, Port Forwarding, Serial, Telnet và Local PTY reader/writer.
3. **Bridge giữa Tokio và GPUI**:
   - Luồng dữ liệu từ backend vào `alacritty_terminal` được parse trên background task (giữ lock tối thiểu), sau đó gom batch (coalesce theo frame ~8ms) và gửi tín hiệu `cx.notify()` lên GPUI entity để vẽ lại.
   - Input bàn phím từ GPUI đẩy qua bounded async channel (`flume` hoặc `tokio::sync::mpsc`) xuống backend (hoặc fan-out tới nhiều pane khi bật **Broadcast Input**).

---

## 4. Mô hình Bảo mật & Vault

### 4.1. Phân cấp khóa (Key Hierarchy)

```text
Master Password
      │
      ▼ (Argon2id: m=64MiB, t=3, p=4 + random 16-byte salt)
KEK (Key Encryption Key, 32 bytes)
      │
      ▼ (XChaCha20-Poly1305 wrap)
DEK (Data Encryption Key, 32 bytes — lưu dạng wrapped trong SQLite `vault_meta`)
      │
      ├──► (Tùy chọn Touch ID) Lưu bản sao DEK trong macOS Keychain
      │    với SecAccessControl = biometryCurrentSet
      │
      └──► Mã hóa từng trường nhạy cảm (password, private_key, passphrase)
           bằng XChaCha20-Poly1305 + nonce 24-byte ngẫu nhiên
           + AAD = "{table}:{row_id}:{column}"
```

### 4.2. Cơ chế bảo vệ khi chạy (Runtime Security)
- **Zeroize**: Mọi struct chứa Master Password, KEK, DEK, SSH private key hoặc mật khẩu host đều implement `ZeroizeOnDrop`.
- **Auto-lock**: Khi app idle quá thời gian cấu hình (mặc định 15 phút) hoặc macOS sleep/lock screen, `Vault` xóa DEK khỏi RAM và khóa UI về màn hình Unlock (các phiên SSH đang mở có thể tùy chọn giữ sống hoặc tự ngắt).
- **Backup mã hóa (`.tvault`)**: Export toàn bộ SQLite/JSON snapshot được nén (`zstd`) và mã hóa độc lập bằng Master Password (hoặc mật khẩu export riêng) qua `Argon2id + XChaCha20-Poly1305`, hoàn toàn tách biệt khỏi macOS Keychain của máy nguồn.

---

## 5. Lược đồ Cơ sở Dữ liệu (SQLite)

Lưu tại `~/Library/Application Support/<AppName>/vault.db` (chế độ `WAL`, `foreign_keys = ON`). Metadata không nhạy cảm (tên host, nhóm, tag) lưu dạng rõ để tìm kiếm `Cmd+K` tức thì; toàn bộ secret lưu dạng `BLOB` đã mã hóa bằng DEK.

```sql
-- Metadata của Vault (salt, wrapped DEK, phiên bản schema)
CREATE TABLE vault_meta (
    key         TEXT PRIMARY KEY,
    value       BLOB NOT NULL
);

-- Nhóm Host (hỗ trợ cây thư mục lồng nhau)
CREATE TABLE groups (
    id          TEXT PRIMARY KEY, -- UUIDv7
    parent_id   TEXT REFERENCES groups(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    icon        TEXT,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- SSH Keys / Identities (tái sử dụng cho nhiều host)
CREATE TABLE ssh_keys (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    key_type        TEXT NOT NULL,        -- 'ed25519' | 'rsa' | 'ecdsa'
    public_key      TEXT NOT NULL,
    private_key_enc BLOB NOT NULL,        -- XChaCha20-Poly1305
    passphrase_enc  BLOB,                 -- XChaCha20-Poly1305 (nullable)
    fingerprint     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- Danh sách Host (SSH, Mosh, Serial, Telnet)
CREATE TABLE hosts (
    id              TEXT PRIMARY KEY,
    group_id        TEXT REFERENCES groups(id) ON DELETE SET NULL,
    label           TEXT NOT NULL,
    protocol        TEXT NOT NULL,        -- 'ssh' | 'mosh' | 'serial' | 'telnet'
    hostname        TEXT,                 -- IP/domain (hoặc serial device path)
    port            INTEGER,              -- mặc định 22 cho SSH
    username        TEXT,
    auth_method     TEXT,                 -- 'password' | 'key' | 'agent' | 'interactive'
    password_enc    BLOB,                 -- XChaCha20-Poly1305
    ssh_key_id      TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
    jump_host_id    TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    extra_config    TEXT,                 -- JSON (serial baud/parity, mosh port range, env vars, startup cmd, theme override)
    last_connected  INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- Tags (quan hệ nhiều-nhiều với hosts)
CREATE TABLE tags (
    id      TEXT PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    color   TEXT
);

CREATE TABLE host_tags (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    tag_id  TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, tag_id)
);

-- Port Forwarding Rules
CREATE TABLE port_forwards (
    id              TEXT PRIMARY KEY,
    label           TEXT NOT NULL,
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    forward_type    TEXT NOT NULL,        -- 'local' | 'remote' | 'dynamic'
    bind_address    TEXT NOT NULL DEFAULT '127.0.0.1',
    bind_port       INTEGER NOT NULL,
    target_host     TEXT,                 -- NULL nếu 'dynamic' (SOCKS5)
    target_port     INTEGER,
    auto_start      INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- Snippets (lệnh/script tái sử dụng, hỗ trợ biến kiểu {{env}} hoặc {{service}})
CREATE TABLE snippets (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    category    TEXT,
    script      TEXT NOT NULL,
    description TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

-- Known Hosts (quản lý fingerprint riêng trong Vault, đồng bộ tùy chọn với ~/.ssh/known_hosts)
CREATE TABLE known_hosts (
    id          TEXT PRIMARY KEY,
    hostname    TEXT NOT NULL,
    port        INTEGER NOT NULL,
    key_type    TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    trusted_at  INTEGER NOT NULL,
    UNIQUE(hostname, port, key_type)
);
```

---

## 6. Thiết kế Giao diện (UI/UX chuẩn Termius trên macOS)

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ ● ● ●  [Vault] [prod-api] [Local zsh] [SFTP: prod-api] [+]    [Cmd+K]   │  ← Unified macOS Titlebar & Tab Bar
├───────────────┬─────────────────────────────────────────────────────────┤
│  HOSTS        │                                                         │
│  SFTP         │  ┌─────────────────────────┬─────────────────────────┐  │
│  KEYCHAIN     │  │ prod-api-1 (SSH)   [x]  │ prod-api-2 (SSH)   [x]  │  │  ← Split Panes (Horizontal / Vertical)
│  PORT FWD     │  │ $ tail -f /var/log/...  │ $ htop                  │  │
│  SNIPPETS     │  │                         │                         │  │
│  KNOWN HOSTS  │  │                         │                         │  │
│               │  └─────────────────────────┴─────────────────────────┘  │
│  ───────────  │  [Broadcast: OFF] [Snippets] [Search Cmd+F]   UTF-8     │  ← Status Bar (tùy chọn ẩn)
│  Settings     │                                                         │
│  Lock Vault   │                                                         │
└───────────────┴─────────────────────────────────────────────────────────┘
```

- **Unified Titlebar & Tab Bar**: Tận dụng vùng traffic lights của macOS; tab đầu tiên là **Vault Workspace** (cố định), các tab tiếp theo là phiên Terminal (SSH/Local/Mosh/Serial/Telnet) hoặc **Dual-Pane SFTP Tab**.
- **Collapsible Sidebar**: Có thể thu gọn (`Cmd+B`) để tối đa không gian terminal.
- **Quick Connect (`Cmd+K`)**: Fuzzy search toàn bộ Hosts, Groups, Tags, Snippets, Port Forwards, hoặc gõ thẳng `user@host:port` để kết nối nhanh mà không cần lưu.
- **Dual-Pane SFTP Tab**: Hai bảng chọn nguồn độc lập (Local macOS FS hoặc bất kỳ SSH Host nào trong Vault), hỗ trợ breadcrumb path, kéo thả file giữa 2 bảng hoặc từ Finder vào bảng Remote, context menu (Rename, Chmod, Delete, New Folder, Edit), và thanh **Transfer Queue** ở đáy tab.
- **Broadcast Input**: Bật trên 1 tab có nhiều split pane để gõ lệnh đồng thời vào tất cả (hoặc các pane được chọn), có viền màu cảnh báo nổi bật tránh gõ nhầm vào production.

---

## 7. Lộ trình Triển khai theo Phase

Mỗi Phase đều kết thúc bằng một bản build chạy được và kiểm chứng được tính năng thực tế trên macOS.

### Phase 0: Khởi tạo Workspace & Pipeline đóng gói macOS
- Tạo cấu trúc Cargo workspace 8 crate (`app`, `ui`, `terminal`, `vault`, `ssh`, `sftp`, `protocols`, `core`).
- Khởi tạo cửa sổ GPUI native macOS (unified titlebar, menu bar, theme sáng/tối, phím tắt cơ bản).
- Viết script đóng gói `AppName.app` và `AppName-arm64.dmg` cho `aarch64-apple-darwin`.

### Phase 1: Terminal Engine & Local PTY + Tabs/Split Panes
- Tích hợp `alacritty_terminal` + custom GPUI Metal/CoreText terminal grid view.
- Hỗ trợ màu 256/TrueColor, Nerd Fonts, selection/copy/paste, scrollback, tìm kiếm `Cmd+F`, bộ theme terminal cơ bản (Catppuccin, Dracula, Tokyo Night, One Dark).
- Kết nối Local PTY (`portable-pty`) chạy `/bin/zsh`.
- Xây dựng hệ thống Tab Bar và cây **Split Pane** (chia ngang `Cmd+D`, chia dọc `Cmd+Shift+D`, kéo thay đổi kích thước, điều hướng focus).

### Phase 2: Encrypted Vault, Touch ID & Quản lý Hosts
- Xây dựng `crates/vault`: SQLite schema, Argon2id + XChaCha20-Poly1305, Zeroize, Auto-lock.
- Tích hợp macOS Keychain & Touch ID unlock (`LocalAuthentication`).
- UI màn hình Create/Unlock Vault, quản lý Hosts / Groups / Tags / SSH Keys (tạo key mới Ed25519/RSA, import key).
- Importer đọc `~/.ssh/config` (preview & chọn host để import) và Export/Import file backup mã hóa `.tvault`.

### Phase 3: Core SSH Client & Quick Connect
- Xây dựng `crates/ssh` với `russh`: kết nối SSH, xác thực Password / Key / `SSH_AUTH_SOCK` Agent / Keyboard-Interactive (2FA).
- Hỗ trợ `ProxyJump` (Bastion host) và hộp thoại xác thực `known_hosts` (TOFU + cảnh báo thay đổi key).
- Tự động reconnect khi rớt mạng (tùy chọn), KeepAlive.
- Xây dựng Command Palette / Quick Connect (`Cmd+K`).

### Phase 4: Dual-Pane SFTP File Browser
- Xây dựng `crates/sftp` với `FileSystemProvider` (`LocalFsProvider` + `SftpFsProvider`) và `TransferQueue`.
- Xây dựng giao diện **Dual-Pane SFTP Tab** (Local ↔ Remote và Remote ↔ Remote), kéo thả file từ Finder, thao tác file cơ bản (Upload, Download, Rename, Delete, Mkdir, Chmod), hiển thị tiến độ truyền file.

### Phase 5: Port Forwarding, Snippets & Broadcast Input
- Xây dựng Port Forwarding Manager (Local `-L`, Remote `-R`, Dynamic SOCKS5 `-D`) với trạng thái live (Active/Error, số kết nối đang mở, bật/tắt nhanh).
- Xây dựng Snippets Manager (biến động `{{var}}`, popup điền biến trước khi chạy, chạy vào pane hiện tại hoặc nhiều pane).
- Hoàn thiện chế độ **Broadcast Input** cho Split Panes.

### Phase 6: Giao thức mở rộng & Hoàn thiện Release
- Tích hợp **Mosh** (bootstrap SSH bằng `russh` + spawn `mosh-client` qua PTY).
- Tích hợp **Serial/UART** (`tokio-serial`) với danh sách cổng `/dev/cu.*` tự phát hiện và cấu hình baud/parity.
- Tích hợp **Telnet** thuần Rust.
- Tối ưu hiệu năng render terminal (benchmark 120fps), ghi log session, hoàn thiện icon `.icns` và script build `.dmg` release.

---

## 8. Rủi ro Kỹ thuật & Cách Giảm thiểu

1. **API của GPUI thay đổi nhanh**:
   - *Giảm thiểu*: Pin cố định phiên bản `gpui` và `gpui-component` trong `Cargo.toml` (git rev hoặc crates.io version cụ thể), chỉ nâng cấp có chủ đích theo từng mốc Phase.
2. **Độ phức tạp của Terminal Renderer (IME tiếng Việt/CJK, Ligatures, Selection)**:
   - *Giảm thiểu*: Tận dụng trực tiếp `CoreText` text shaping có sẵn của GPUI và tham khảo kiến trúc `terminal_view` của Zed (cùng cặp `gpui` + `alacritty_terminal`).
3. **Tương thích SSH với server cũ / cấu hình phức tạp**:
   - *Giảm thiểu*: Cấu hình danh sách thuật toán (kex, cipher, hostkey) linh hoạt trong `russh::client::Config`, hỗ trợ tùy chọn bật legacy algorithms theo từng host khi cần.
4. **Touch ID & macOS Keychain trên bản build không ký (unsigned dev build)**:
   - *Giảm thiểu*: Khi dev cục bộ, dùng ad-hoc codesign (`codesign --force --deep --sign -`) kèm Entitlements phù hợp để test Keychain; khi release dùng Developer ID certificate + `notarytool`.
