# crackproof-gui

A native **and** browser (WASM) drag-and-drop front end for unpacking
**CrackProof**-protected Windows PE executables (`.exe` / `.dll`), built on the
[Senbei](https://github.com/Momoko-Ayase/Senbei) static unpacking engine.

**No Wine. No emulation. No running of protected code.** Every byte of the output is
derived statically from the input file by the Senbei engine.

![status](https://img.shields.io/badge/engine-senbei%201.4.1-blue) ![license](https://img.shields.io/badge/license-AGPL--3.0-green)

## What it does

- **Drag & drop** files (browser: single files; native: files *or* whole folders) onto the window.
- Files are **auto-detected** (CrackProof magic + PE classification: native/.NET, exe/dll)
  as they are added.
- Click **▶ Unpack** to recover every detected target — native writes each file under its
  original name in the chosen output folder (default: an `unpack/` folder beside the input); the browser build **downloads** each result.
- Live **log** pane, per-item status, and progress. Panic-safe: one bad file never aborts
  the run.

## Native desktop app

Requires Rust ≥ 1.100 (the workspace pins `1.100.1` via `rust-toolchain.toml`).

```sh
cd Senbei
cargo build --release -p crackproof-gui
./target/release/crackproof-gui        # or: cargo run --release -p crackproof-gui
```

## Browser (WASM) app

The same UI compiled to WebAssembly — runs in any modern browser (WebGL2 renderer,
works in Chrome/Edge/Firefox/Safari).

```sh
cd Senbei/crackproof-web
./build.sh            # trunk build --release -> dist/
./build.sh --serve    # + serve on http://127.0.0.1:8080
```

`dist/` is fully static — serve it from any web server (the bundled `serve.mjs`
sets the `application/wasm` MIME type that streaming compilation needs).

Browser specifics:

- Results are **downloaded** by the browser (no filesystem); each unpacked file
  keeps its original file name.
- Folder drops aren't a thing in browsers — drop files (multi-select works).
- Unpacking is pumped one file per animation frame, so the UI stays responsive.
- Everything runs client-side; no bytes ever leave the machine.

## How it works

One `App` in `src/lib.rs`, dual-targeted with `cfg`:

| GUI action | Engine call |
|---|---|
| detect on drop | `senbei_engine::detect(&bytes)` (native: 1 MiB prefix read; browser: dropped bytes) |
| unpack | `senbei_engine::unpack_auto(&bytes)` → reconstructed image bytes |
| output | native: write under out dir · browser: `Blob` download |

Native runs detection/unpacking on worker threads; wasm pumps a one-item-per-frame
queue from the egui logic pass (no threads there).

## Verification

- **Engine** (native, `cargo test -p crackproof-gui`): prefix detection matches
  whole-file detection; `unpack_source` yields a valid, larger PE — run against
  local `samples/` fixtures when present.
- **Browser end-to-end**: verified in-browser WASM detection and unpacking against
  protected PE fixtures, producing byte-identical output to the native build with
  zero page errors.
- The underlying Senbei engine was independently verified: its decrypted `.text`
  matches a known-good runtime unpack of the same binaries byte-for-byte.

## License

AGPL-3.0-only (inherited from the Senbei workspace, since this links `senbei-engine`).

## Credits / legal

Unpacking engine: [Senbei](https://github.com/Momoko-Ayase/Senbei) by Momoko-Ayase (AGPL-3.0).
This front end only adds the drag-and-drop UI. Only process binaries you own or are
authorized to analyze; see Senbei's legal notice for intended-use guidance.