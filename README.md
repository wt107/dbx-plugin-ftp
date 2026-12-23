# dbx-plugin-ftp

Cross-platform **dual-pane FTP & FTPS (Explicit / Implicit TLS)** remote file manager plugin for [DBX](https://github.com/t8y2/dbx).

## Features

- **Auto-detection & Endpoint Profile cache**: Automatically detects protocol (`ftps-explicit` / `ftps-implicit` / `ftp`), encoding (`UTF-8` / `GB18030` / `GBK` across login, `PWD`, `LIST`, `NLST`, and file operations), `PASV`/`IgnorePASVIP`, and `PWD`, persisting profiles per `host:port::username` under `DBX_PLUGIN_DATA_DIR`.
- **Parity dual-pane browser**: Browse local drives on the left and remote FTP/FTPS on the right — sorting, filtering, hidden files, breadcrumbs, back/forward history, bookmarks, rename/delete, multi-select, and keyboard shortcuts (`F5`, `F2`, `Delete`).
- **Recursive folder transfer & transfer queue**: Stream upload/download files and folders with progress bars, speed (`KB/s`), cancel, and retry-failed controls.
- **Smart conflict policies**: `overwrite`, `skip`, auto-`rename`, `newer`, and `diff_size`.
- **Diagnostics & logs**: Raw sanitized FTP control-channel log (`PASS ***`), listing probe diagnostics, and append-only JSONL operation logs with unread error counter.
- **Batch Dispatch**: Rule-based local-to-remote dispatch (`contains` / `prefix` / `glob` / `regex`) with rule ordering, per-rule conflict policy, dry-run preview, confirmation dialog, and optional `_sent` archive.
- **Offline ready**: Zero external CDN/font requests; static Go sidecar (`CGO_ENABLED=0`).

## Supported Platforms

DBX plugins with native sidecar backends are distributed as one `.dbxp` per platform from the same source tree:

| Platform | Package |
| :--- | :--- |
| Windows x64 | `io.github.wt107.ftp-1.0.0-windows-x64.dbxp` |
| macOS Apple Silicon (arm64) | `io.github.wt107.ftp-1.0.0-darwin-arm64.dbxp` |
| macOS Intel (x64) | `io.github.wt107.ftp-1.0.0-darwin-x64.dbxp` |
| Linux x64 | `io.github.wt107.ftp-1.0.0-linux-x64.dbxp` |
| Linux arm64 | `io.github.wt107.ftp-1.0.0-linux-arm64.dbxp` |

## Installation

1. Download the `.dbxp` file matching your OS and CPU architecture from the Releases page (or build locally with `./scripts/build.sh all`).
2. Open **DBX** → **Plugin Center** → **Settings** → **Third-party & Developer options** → enable **Allow unsigned development packages**.
3. Click **Install `.dbxp`** and select the package for your platform.
4. Create a new connection, choose **FTP / FTPS Server**, and enter host / username / password (protocol defaults to **Auto detect**).

## Build from Source

```bash
# Run tests
cd backend && go test -v ./...

# Build all 5 DBX targets
./scripts/build.sh all
```

## License

MIT
