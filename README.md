# CrackProof Unpacker

A drag-and-drop static unpacker for CrackProof-protected Windows PE executables (`.exe` / `.dll`), available as a client-side WebAssembly web app and a matching native desktop application.

Everything runs statically and locally on your machine — no Wine, no emulation, no execution of protected binaries, and no file uploads.

## Highlights

- **Client-side web app (`crackproof-web`):** Compiles the Rust unpacking engine to WebAssembly so files are detected and unpacked directly in the browser and downloaded under their original names.
- **Native desktop app (`crackproof-gui`):** Matches the browser dropzone UI while adding multi-threaded worker unpacking, folder drag-and-drop, configurable output directories, and a live log drawer.
- **Safe by default:** Never overwrites packed originals; native output defaults to an `unpack/` directory beside the input.
- **Static PE reconstruction:** Powered by the [Senbei](https://github.com/Momoko-Ayase/Senbei) unpacking engine, restoring headers, sections, imports, and entry points directly from file bytes.

## Quick start

Requires Rust `1.100.1` (configured via `rust-toolchain.toml`).

### Desktop app

```sh
cargo run --release -p crackproof-gui
```

Or build the standalone binary:

```sh
cargo build --release -p crackproof-gui
./target/release/crackproof-gui
```

### Web app (WASM)

Requires [Trunk](https://trunkrs.dev/) (`trunk`) and the `wasm32-unknown-unknown` target:

```sh
./crackproof-web/build.sh          # build static bundle into crackproof-web/dist/
./crackproof-web/build.sh --serve  # build and serve locally at http://127.0.0.1:8080
```

`crackproof-web/dist/` is a self-contained static bundle that can be served by any static host with `application/wasm` MIME support.

### Full CLI & workbench

This workspace also includes the upstream `senbei-cli` and `senbei-gui` crates for advanced workflows such as split `._` companion payloads, Android `.so`/APK targets, hex inspection, and structured reports:

```sh
cargo run --release -p senbei-cli -- protected.exe
cargo run --release -p senbei-gui
```

## Workspace layout

| Crate | Purpose |
|---|---|
| `crackproof-web` | Browser dropzone UI and WebAssembly bindings (`trunk` build) |
| `crackproof-gui` | Native desktop drag-and-drop app (`eframe` / `egui`) |
| `senbei-engine` | Core static PE and Android unpacking engine |
| `senbei-cli` / `senbei-gui` | Upstream CLI and full inspection workbench |
| `senbei-pe` / `senbei-elf` / `senbei-crypto` / `senbei-io` / `senbei-metadata` / `senbei-i18n` | Format parsing, crypto primitives, and shared runtime crates |

## Intended use & attribution

Built on the [Senbei](https://github.com/Momoko-Ayase/Senbei) static unpacking engine by Momoko-Ayase. Only process binaries you own or are explicitly authorized to analyze for lawful research, preservation, or interoperability. This software performs static file transformations only, contains no proprietary vendor code, and is provided "as is" without warranty.

"CrackProof" is a trademark of its respective owner; this project is not affiliated with or endorsed by any protection vendor or software publisher.

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`).
