//! crackproof-gui — a drag-and-drop front end for unpacking CrackProof-protected
//! Windows PE executables (`.exe` / `.dll`).
//!
//! The unpacking itself is done natively by the Senbei engine (`senbei-engine`),
//! a static, evidence-driven CrackProof recoverer. No Wine, no emulation, no
//! running of protected code: every byte is derived from the input file.
//!
//! This library is dual-target:
//!
//! * **native** (`src/main.rs`): files and folders are dropped by path, read
//!   from disk, and unpacked files are written under an output folder.
//! * **wasm32** (served by `../crackproof-web`): the browser has no filesystem,
//!   so dropped files arrive as bytes (read asynchronously), results are
//!   downloaded as blobs, and work is pumped from the UI loop instead of
//!   worker threads.

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

use senbei_engine::Kind;

/// Where an item's input bytes come from.
#[derive(Clone)]
pub enum Source {
    /// Native: a path on disk.
    Path(PathBuf),
    /// Browser: bytes delivered by the file drop, with the file's name.
    Bytes { name: String, data: Vec<u8> },
}

impl Source {
    /// Display name for the item (file name, or "name" for browser bytes).
    fn name(&self) -> String {
        match self {
            Source::Path(p) => p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string()),
            Source::Bytes { name, .. } => name.clone(),
        }
    }

    /// Output file name: the input's own name, unchanged.
    fn output_name(&self) -> String {
        self.name()
    }

    /// The bytes to run detection on: the whole input for browser sources,
    /// and at most the first 1 MiB for paths (the CrackProof header key table
    /// and PE signature live at the start of the image, so a prefix is enough
    /// and keeps folder-wide detection fast).
    fn detect_head(&self) -> std::io::Result<Vec<u8>> {
        match self {
            Source::Bytes { data, .. } => Ok(data.clone()),
            Source::Path(p) => {
                use std::io::Read;
                let mut buf = Vec::new();
                std::fs::File::open(p)?
                    .take(1024 * 1024)
                    .read_to_end(&mut buf)?;
                Ok(buf)
            }
        }
    }

    /// Read the full input bytes (native only: browser items already carry
    /// their bytes and unpack straight from `Source::Bytes`).
    #[cfg(not(target_arch = "wasm32"))]
    fn full_bytes(&self) -> std::io::Result<Vec<u8>> {
        match self {
            Source::Bytes { data, .. } => Ok(data.clone()),
            Source::Path(p) => std::fs::read(p),
        }
    }
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Detection pass running.
    Detecting,
    /// Confirmed CrackProof-packed; ready to unpack.
    Ready,
    /// Not CrackProof-packed.
    NotCrackProof,
    /// Unpack worker running on this item.
    Running,
    /// Unpacked successfully.
    Done,
    /// Unpack failed.
    Error,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Detecting => "detecting…",
            Status::Ready => "packed",
            Status::NotCrackProof => "not packed",
            Status::Running => "unpacking…",
            Status::Done => "done",
            Status::Error => "error",
        }
    }
    fn rgb(self) -> (u8, u8, u8) {
        match self {
            Status::Detecting => (230, 200, 90),
            Status::Ready => (90, 200, 120),
            Status::NotCrackProof => (110, 110, 110),
            Status::Running => (90, 160, 255),
            Status::Done => (60, 220, 130),
            Status::Error => (235, 85, 75),
        }
    }
}

struct Item {
    id: usize,
    source: Source,
    kind: Option<Kind>,
    status: Status,
    /// Human-readable result: output path (native) or "downloaded" (browser).
    output: Option<String>,
    detail: String,
}

fn kind_label(kind: Option<Kind>) -> &'static str {
    match kind {
        Some(Kind::NativeExe) => "native exe",
        Some(Kind::ManagedExe) => ".NET exe",
        Some(Kind::NativeDll) => "native dll",
        Some(Kind::ManagedDll) => ".NET dll",
        None => "—",
    }
}

// ---------------------------------------------------------------------------
// Worker messages
// ---------------------------------------------------------------------------

enum Msg {
    /// Browser: dropped-file bytes finished loading.
    #[cfg(target_arch = "wasm32")]
    BytesReady {
        name: String,
        data: Vec<u8>,
    },
    UnpackStarted(usize),
    UnpackDone(usize, Result<String, String>),
    #[cfg(target_arch = "wasm32")]
    Log(String),
    /// A worker finished its whole batch (native thread pools only).
    #[cfg(not(target_arch = "wasm32"))]
    BatchDone,
}

// ---------------------------------------------------------------------------
// Target helpers: spawning work, writing/downloading results
// ---------------------------------------------------------------------------

/// Native: run on a worker thread. (Browser work is pumped from the UI loop,
/// one item per frame — see `App::logic`.)
#[cfg(not(target_arch = "wasm32"))]
fn spawn_work<F: FnOnce() + Send + 'static>(f: F) {
    std::thread::spawn(f);
}

/// Native: write the unpacked image to `out_dir/<name>`, return the path.
#[cfg(not(target_arch = "wasm32"))]
fn emit_output(name: &str, out_dir: &Path, image: &[u8]) -> Result<String, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("cannot create output dir: {e}"))?;
    let dest = out_dir.join(name);
    std::fs::write(&dest, image).map_err(|e| format!("write failed: {e}"))?;
    Ok(dest.display().to_string())
}

/// Browser: hand the image to the browser as a download.
#[cfg(target_arch = "wasm32")]
fn emit_output(name: &str, image: &[u8]) -> Result<String, String> {
    use wasm_bindgen::JsCast;
    let bytes = js_sys::Uint8Array::new_with_length(image.len() as u32);
    bytes.copy_from(image);
    let parts = js_sys::Array::new();
    parts.push(&bytes.into());
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(
        &wasm_bindgen::JsValue::from(parts),
        &bag,
    )
    .map_err(|e| format!("blob failed: {e:?}"))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("object url failed: {e:?}"))?;
    let window = web_sys::window().ok_or("no window")?;
    let document = window.document().ok_or("no document")?;
    let anchor = document
        .create_element("a")
        .map_err(|e| format!("create <a> failed: {e:?}"))?;
    let anchor = anchor
        .dyn_into::<web_sys::HtmlAnchorElement>()
        .map_err(|_| "not an anchor".to_string())?;
    anchor.set_href(&url);
    anchor.set_download(name);
    anchor.click();
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(format!("downloaded as {name}"))
}

/// Unpack one source into image bytes (the engine call, target-independent).
fn unpack_source(source: &Source) -> Result<Vec<u8>, String> {
    let bytes = match source {
        Source::Bytes { data, .. } => data.clone(),
        Source::Path(p) => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = p;
                source
                    .full_bytes()
                    .map_err(|e| format!("read failed: {e}"))?
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = p;
                return Err("path sources are not available in the browser build".into());
            }
        }
    };
    let (_kind, image) = senbei_engine::unpack_auto(&bytes).map_err(|e| format!("{e}"))?;
    Ok(image)
}

/// Run detection on a source's head bytes.
fn detect_source(source: &Source) -> Result<Option<Kind>, String> {
    let head = source
        .detect_head()
        .map_err(|e| format!("read failed: {e}"))?;
    Ok(senbei_engine::detect(&head).map(|d| d.kind))
}

fn panic_payload(payload: &Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown".into())
}

fn stamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

pub struct App {
    items: Vec<Item>,
    next_id: usize,
    /// Native only: chosen output folder (browser results download instead).
    #[cfg(not(target_arch = "wasm32"))]
    out_dir: Option<PathBuf>,
    log: Vec<String>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    /// Number of live native worker batches.
    active_workers: usize,
    hover_drop: bool,
    selected: Option<usize>,
    status_note: String,
    /// Browser: ids waiting to be unpacked, pumped one per frame.
    #[cfg(target_arch = "wasm32")]
    web_queue: Vec<usize>,
}

impl App {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            items: Vec::new(),
            next_id: 0,
            #[cfg(not(target_arch = "wasm32"))]
            out_dir: None,
            log: Vec::new(),
            tx,
            rx,
            active_workers: 0,
            hover_drop: false,
            selected: None,
            status_note: String::new(),
            #[cfg(target_arch = "wasm32")]
            web_queue: Vec::new(),
        }
    }

    fn push_log(&mut self, line: String) {
        self.log.push(format!("{}  {}", stamp(), line));
        if self.log.len() > 4000 {
            let drop = self.log.len() - 4000;
            self.log.drain(..drop);
        }
    }

    fn item_by_id(&self, id: usize) -> Option<&Item> {
        self.items.iter().find(|it| it.id == id)
    }
    fn item_by_id_mut(&mut self, id: usize) -> Option<&mut Item> {
        self.items.iter_mut().find(|it| it.id == id)
    }

    fn add_source(&mut self, source: Source) {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(Item {
            id,
            source,
            kind: None,
            status: Status::Detecting,
            output: None,
            detail: String::new(),
        });
        // Detection is cheap (prefix of the image); run it right away.
        let idx = self.items.len() - 1;
        let detected = detect_source(&self.items[idx].source);
        match detected {
            Ok(Some(kind)) => {
                self.items[idx].kind = Some(kind);
                self.items[idx].status = Status::Ready;
            }
            Ok(None) => self.items[idx].status = Status::NotCrackProof,
            Err(e) => {
                self.items[idx].status = Status::Error;
                self.items[idx].detail = e.clone();
                self.push_log(format!("detect error: {e}"));
            }
        }
    }

    /// Native: expand dropped/picked paths — files stay, folders are walked
    /// for PE/SO targets.
    #[cfg(not(target_arch = "wasm32"))]
    fn add_paths(&mut self, paths: Vec<PathBuf>) {
        let mut files: Vec<PathBuf> = Vec::new();
        for p in paths {
            match std::fs::metadata(&p) {
                Ok(m) if m.is_dir() => {
                    for entry in walkdir::WalkDir::new(&p)
                        .into_iter()
                        .filter_entry(|e| {
                            !matches!(
                                e.file_name().to_string_lossy().as_ref(),
                                ".git" | "target" | "node_modules"
                            )
                        })
                        .filter_map(|e| e.ok())
                    {
                        if !entry.file_type().is_file() {
                            continue;
                        }
                        let ext = entry
                            .path()
                            .extension()
                            .map(|e| e.to_ascii_lowercase().to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if matches!(ext.as_str(), "exe" | "dll" | "so") {
                            files.push(entry.path().to_path_buf());
                        }
                    }
                }
                Ok(_) => files.push(p),
                Err(e) => self.push_log(format!("cannot access {}: {e}", p.display())),
            }
        }

        let mut added = 0;
        for f in files {
            if self
                .items
                .iter()
                .any(|it| matches!(&it.source, Source::Path(p) if *p == f))
            {
                continue;
            }
            self.add_source(Source::Path(f));
            added += 1;
        }
        if added > 0 {
            self.push_log(format!("added {added} file(s)"));
        }
    }

    /// Browser: a dropped file's bytes finished loading; queue it up.
    #[cfg(target_arch = "wasm32")]
    fn add_bytes(&mut self, name: String, data: Vec<u8>) {
        if self
            .items
            .iter()
            .any(|it| matches!(&it.source, Source::Bytes { name: n, .. } if *n == name))
        {
            return;
        }
        self.push_log(format!("added {name}, detecting…"));
        self.add_source(Source::Bytes { name, data });
    }

    /// Native: unpack queue on worker threads.
    #[cfg(not(target_arch = "wasm32"))]
    fn start_unpack(&mut self, ids: Vec<usize>, out_dir: PathBuf) {
        let targets: Vec<(usize, Source)> = ids
            .iter()
            .filter_map(|&id| self.item_by_id(id).map(|it| (id, it.source.clone())))
            .collect();
        let tx = self.tx.clone();
        self.active_workers += 1;
        spawn_work(move || {
            for (id, source) in targets {
                let _ = tx.send(Msg::UnpackStarted(id));
                let result = senbei_engine::catch_unwind_quiet(|| {
                    let image = unpack_source(&source)?;
                    // The output keeps the input's name, so never let it
                    // land on top of the packed original.
                    if let Source::Path(input) = &source {
                        let dest = out_dir.join(source.output_name());
                        if dest.canonicalize().ok() == input.canonicalize().ok() {
                            return Err(
                                "output would overwrite the input; choose another output folder"
                                    .to_string(),
                            );
                        }
                    }
                    emit_output(&source.output_name(), &out_dir, &image)
                });
                match result {
                    Ok(Ok(path)) => {
                        let _ = tx.send(Msg::UnpackDone(id, Ok(path)));
                    }
                    Ok(Err(e)) => {
                        let _ = tx.send(Msg::UnpackDone(id, Err(e)));
                    }
                    Err(panic) => {
                        let _ = tx.send(Msg::UnpackDone(
                            id,
                            Err(format!("panic during unpack: {}", panic_payload(&panic))),
                        ));
                    }
                }
            }
            let _ = tx.send(Msg::BatchDone);
        });
    }

    /// Browser: enqueue ids; `logic()` pumps one per frame.
    #[cfg(target_arch = "wasm32")]
    fn start_unpack(&mut self, ids: Vec<usize>) {
        self.web_queue = ids;
    }

    /// Drain worker messages. Returns true if the UI should repaint.
    fn poll(&mut self) -> bool {
        let mut got = false;
        loop {
            match self.rx.try_recv() {
                Ok(msg) => {
                    got = true;
                    match msg {
                        #[cfg(target_arch = "wasm32")]
                        Msg::BytesReady { name, data } => {
                            self.add_bytes(name, data);
                        }
                        Msg::UnpackStarted(id) => {
                            if let Some(it) = self.item_by_id_mut(id) {
                                it.status = Status::Running;
                            }
                        }
                        Msg::UnpackDone(id, result) => match result {
                            Ok(output) => {
                                if let Some(it) = self.item_by_id_mut(id) {
                                    it.status = Status::Done;
                                    it.output = Some(output.clone());
                                    it.detail = output;
                                }
                                let name = self
                                    .item_by_id(id)
                                    .map(|it| it.source.name())
                                    .unwrap_or_default();
                                self.push_log(format!("OK  {name}"));
                            }
                            Err(e) => {
                                if let Some(it) = self.item_by_id_mut(id) {
                                    it.status = Status::Error;
                                    it.detail = e.clone();
                                }
                                let name = self
                                    .item_by_id(id)
                                    .map(|it| it.source.name())
                                    .unwrap_or_default();
                                self.push_log(format!("ERR {name} : {e}"));
                            }
                        },
                        #[cfg(target_arch = "wasm32")]
                        Msg::Log(line) => self.push_log(line),
                        #[cfg(not(target_arch = "wasm32"))]
                        Msg::BatchDone => {
                            self.active_workers = self.active_workers.saturating_sub(1);
                            if self.active_workers == 0 {
                                self.status_note = "idle".into();
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        got
    }

    fn unpack_selected_or_all(&mut self, ctx: &egui::Context) {
        #[cfg(not(target_arch = "wasm32"))]
        let _ = ctx;
        let selectable: Vec<usize> = self
            .items
            .iter()
            .filter(|it| it.status == Status::Ready)
            .map(|it| it.id)
            .collect();
        if selectable.is_empty() {
            self.status_note = "nothing to unpack".into();
            return;
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let out_dir = match &self.out_dir {
                Some(d) => d.clone(),
                None => {
                    let first = self
                        .items
                        .iter()
                        .find(|it| it.id == selectable[0])
                        .map(|it| it.source.clone())
                        .unwrap_or_else(|| Source::Path(PathBuf::from(".")));
                    let parent = match &first {
                        Source::Path(p) => p
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."))
                            .to_path_buf(),
                        Source::Bytes { .. } => PathBuf::from("."),
                    };
                    parent.join("unpack")
                }
            };
            self.out_dir = Some(out_dir.clone());
            self.status_note = format!("unpacking to {}", out_dir.display());
            self.push_log(format!(
                "unpacking {} file(s) -> {}",
                selectable.len(),
                out_dir.display()
            ));
            self.start_unpack(selectable, out_dir);
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.status_note = "unpacking…".into();
            self.push_log(format!("unpacking {} file(s)", selectable.len()));
            self.start_unpack(selectable);
            ctx.request_repaint();
        }
    }
}

// ---------------------------------------------------------------------------
// eframe App
// ---------------------------------------------------------------------------

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Drag & drop: collect dropped file paths (native) or kick off async
        // byte reads (browser).
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path().to_path_buf())
                    .collect()
            });
            self.hover_drop = ctx.input(|i| !i.raw.hovered_files.is_empty());
            if !dropped.is_empty() {
                self.add_paths(dropped);
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.hover_drop = ctx.input(|i| !i.raw.hovered_files.is_empty());
            let dropped: Vec<egui::DroppedFileHandle> = ctx.input(|i| i.raw.dropped_files.clone());
            if !dropped.is_empty() {
                for file in dropped {
                    let tx = self.tx.clone();
                    let name = file
                        .path()
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into());
                    wasm_bindgen_futures::spawn_local(async move {
                        match file.bytes_async().await {
                            Ok(data) => {
                                let _ = tx.send(Msg::BytesReady { name, data });
                            }
                            Err(e) => {
                                let _ = tx.send(Msg::Log(format!("read failed for {name}: {e}")));
                            }
                        }
                    });
                    ctx.request_repaint();
                }
            }

            // Pump the unpack queue: one file per frame keeps the UI alive.
            if let Some(id) = self.web_queue.first().copied() {
                self.web_queue.remove(0);
                let _ = self.tx.send(Msg::UnpackStarted(id));
                if let Some(source) = self.item_by_id(id).map(|it| it.source.clone()) {
                    let name = source.output_name();
                    let tx = self.tx.clone();
                    // Engine call is synchronous (~100 ms per 20 MB file);
                    // done inline between frames.
                    let result = senbei_engine::catch_unwind_quiet(|| {
                        let image = unpack_source(&source)?;
                        emit_output(&name, &image)
                    });
                    match result {
                        Ok(Ok(output)) => {
                            let _ = tx.send(Msg::UnpackDone(id, Ok(output)));
                        }
                        Ok(Err(e)) => {
                            let _ = tx.send(Msg::UnpackDone(id, Err(e)));
                        }
                        Err(panic) => {
                            let _ = tx.send(Msg::UnpackDone(
                                id,
                                Err(format!("panic during unpack: {}", panic_payload(&panic))),
                            ));
                        }
                    }
                    ctx.request_repaint();
                }
            }
        }

        let got = self.poll();
        let busy = self.active_workers > 0
            || self
                .items
                .iter()
                .any(|it| matches!(it.status, Status::Detecting | Status::Running));
        #[cfg(target_arch = "wasm32")]
        let busy = busy || !self.web_queue.is_empty();
        if got || busy {
            ctx.request_repaint();
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        use egui::{Align, Align2, Button, Color32, FontId, Layout, Rect, RichText, Stroke, vec2};
        let bg = Color32::from_rgb(7, 8, 13);
        let ink = Color32::from_rgb(243, 244, 250);
        let dim = Color32::from_rgb(154, 159, 181);
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(bg))
            .show(ui, |ui| {
                let screen = ui.max_rect();
                let empty = self.items.is_empty();
                let busy = self.active_workers > 0;
                let height = if empty {
                    220.
                } else {
                    (216. + self.items.len() as f32 * 62.).min(screen.height() - 94.)
                };
                let tray = Rect::from_center_size(
                    screen.center() - vec2(0., 16.),
                    vec2(680_f32.min(screen.width() * 0.92), height),
                );
                let zone = tray.shrink(8.);
                let p = ui.painter().clone();
                let t = ui.input(|i| i.time) as f32;
                scene(&p, screen, tray, t, self.hover_drop, busy);
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(33));
                p.rect_filled(tray.shrink(1.5), 27, Color32::from_rgb(15, 15, 18));
                p.rect_filled(zone, 20, Color32::from_rgb(31, 31, 35));
                p.rect_stroke(
                    zone,
                    20,
                    Stroke::new(1., Color32::from_white_alpha(18)),
                    egui::StrokeKind::Inside,
                );
                ui.visuals_mut().override_text_color = Some(ink);
                ui.spacing_mut().button_padding = vec2(12., 7.);
                let inside = zone.shrink(9.);
                let mut panel = ui.new_child(egui::UiBuilder::new().max_rect(inside));
                if empty {
                    let c = zone.center_top() + vec2(0., 49.);
                    for points in [
                        vec![(-12., 2.), (-12., 11.), (12., 11.), (12., 2.)],
                        vec![(-6., -5.), (0., -11.), (6., -5.)],
                        vec![(0., -11.), (0., 3.)],
                    ] {
                        p.add(egui::Shape::line(
                            points.into_iter().map(|(x, y)| c + vec2(x, y)).collect(),
                            Stroke::new(2., dim),
                        ));
                    }
                    p.text(
                        c + vec2(0., 40.),
                        Align2::CENTER_CENTER,
                        "File Dropzone",
                        FontId::proportional(18.),
                        ink,
                    );
                    p.text(
                        c + vec2(0., 66.),
                        Align2::CENTER_CENTER,
                        "Drag and drop CrackProof protected files here",
                        FontId::proportional(14.),
                        dim,
                    );
                } else {
                    panel.horizontal(|ui| {
                        ui.strong(format!("{} files", self.items.len()));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_enabled(!busy, Button::new("Clear all").frame(false))
                                .clicked()
                            {
                                self.items.clear();
                                self.log.clear();
                                self.selected = None;
                                self.status_note.clear();
                            }
                            if ui
                                .add_enabled(!busy, Button::new("Clear finished").frame(false))
                                .clicked()
                            {
                                self.items.retain(|it| {
                                    !matches!(
                                        it.status,
                                        Status::Done | Status::NotCrackProof | Status::Error
                                    )
                                });
                                self.selected = None;
                            }
                        });
                    });
                    let mut remove = None;
                    egui::ScrollArea::vertical()
                        .max_height(height - 200.)
                        .show(&mut panel, |ui| {
                            for (idx, it) in self.items.iter().enumerate() {
                                egui::Frame::new()
                                    .fill(Color32::from_white_alpha(11))
                                    .corner_radius(12)
                                    .inner_margin(7)
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.set_width(ui.available_width() - 54.);
                                                let name = it.source.name();
                                                if ui
                                                    .add(
                                                        egui::Button::selectable(
                                                            self.selected == Some(it.id),
                                                            RichText::new(&name).size(15.),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(name)
                                                    .clicked()
                                                {
                                                    self.selected = Some(it.id);
                                                }
                                                let (r, g, b) = it.status.rgb();
                                                let detail = if it.detail.is_empty()
                                                    && let Source::Path(path) = &it.source
                                                {
                                                    path.display().to_string()
                                                } else {
                                                    it.detail.clone()
                                                };
                                                ui.horizontal(|ui| {
                                                    ui.colored_label(
                                                        Color32::from_rgb(r, g, b),
                                                        it.status.label(),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(format!(
                                                                "{}   {}",
                                                                kind_label(it.kind),
                                                                detail
                                                            ))
                                                            .color(dim),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(detail);
                                                });
                                            });
                                            if ui
                                                .add_enabled(!busy, Button::new("×").frame(false))
                                                .on_hover_text("Remove")
                                                .clicked()
                                            {
                                                remove = Some(idx);
                                            }
                                        });
                                    });
                            }
                        });
                    if let Some(idx) = remove {
                        self.items.remove(idx);
                        self.selected = None;
                    }
                    panel
                        .add(
                            egui::Label::new(RichText::new(&self.status_note).color(dim))
                                .truncate(),
                        )
                        .on_hover_text(&self.status_note);
                    #[cfg(not(target_arch = "wasm32"))]
                    panel.horizontal(|ui| {
                        if ui.button("Output folder").clicked()
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            self.out_dir = Some(dir);
                        }
                        let path = self
                            .out_dir
                            .as_ref()
                            .map(|d| d.display().to_string())
                            .unwrap_or_else(|| "Automatic (unpack/)".into());
                        ui.add(egui::Label::new(&path).truncate())
                            .on_hover_text(&path);
                    });
                }
                let tools =
                    Rect::from_min_max(inside.left_bottom() - vec2(0., 39.), inside.right_bottom());
                let mut bar = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(tools)
                        .layout(Layout::left_to_right(Align::Center)),
                );
                for ext in [".exe", ".dll"] {
                    egui::Frame::new()
                        .stroke(Stroke::new(1., Color32::from_white_alpha(31)))
                        .corner_radius(5)
                        .inner_margin(5)
                        .show(&mut bar, |ui| {
                            ui.label(RichText::new(ext).monospace().color(dim));
                        });
                }
                bar.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !empty
                        && ui
                            .add_enabled(
                                !busy,
                                Button::new(
                                    RichText::new(if busy { "Unpacking..." } else { "Unpack" })
                                        .color(bg),
                                )
                                .fill(ink)
                                .corner_radius(12)
                                .min_size(vec2(96., 39.)),
                            )
                            .clicked()
                    {
                        self.unpack_selected_or_all(ui.ctx());
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        if ui
                            .add(
                                Button::new(RichText::new("+   Browse files").size(14.))
                                    .fill(Color32::from_white_alpha(20))
                                    .corner_radius(12)
                                    .min_size(vec2(138., 39.)),
                            )
                            .clicked()
                            && let Some(paths) = rfd::FileDialog::new()
                                .add_filter("Targets", &["exe", "dll", "so"])
                                .pick_files()
                        {
                            self.add_paths(paths);
                        }
                    }
                });
                let footer = screen.shrink(12.);
                p.rect_filled(
                    Rect::from_min_size(footer.left_bottom() - vec2(0., 32.), vec2(305., 32.)),
                    16,
                    bg,
                );
                p.text(
                    footer.left_bottom() + vec2(12., -16.),
                    Align2::LEFT_CENTER,
                    "Files stay on your device. Nothing is uploaded.",
                    FontId::proportional(13.),
                    dim,
                );
                if !self.log.is_empty() {
                    let id = ui.scope_id().with("show_log");
                    let mut open = ui.data(|d| d.get_temp(id).unwrap_or(false));
                    if ui
                        .put(
                            Rect::from_min_size(
                                footer.right_bottom() - vec2(70., 32.),
                                vec2(70., 32.),
                            ),
                            Button::new("Log"),
                        )
                        .clicked()
                    {
                        open = !open;
                    }
                    egui::Window::new("Log")
                        .open(&mut open)
                        .default_width(540.)
                        .show(ui.ctx(), |ui| {
                            if ui.button("Clear").clicked() {
                                self.log.clear();
                            }
                            egui::ScrollArea::both()
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    ui.monospace(self.log.join("\n"));
                                });
                        });
                    ui.data_mut(|d| d.insert_temp(id, open));
                }
                if self.hover_drop {
                    p.rect_filled(zone, 20, Color32::from_black_alpha(220));
                    p.text(
                        zone.center(),
                        Align2::CENTER_CENTER,
                        "Drop to add to the queue",
                        FontId::proportional(20.),
                        ink,
                    );
                }
            });
    }
}

fn scene(p: &egui::Painter, screen: egui::Rect, tray: egui::Rect, t: f32, drag: bool, busy: bool) {
    use egui::{Color32, pos2};
    let palette = [
        [66., 133., 244.],
        [124., 92., 255.],
        [217., 70., 239.],
        [255., 99., 146.],
        [255., 176., 96.],
        [255., 99., 146.],
        [124., 92., 255.],
        [66., 133., 244.],
    ];
    let color = |phase: f32, alpha: f32| {
        let u = phase.rem_euclid(1.) * 7.;
        let i = (u as usize).min(6);
        let channel = |j: usize| egui::lerp(palette[i][j]..=palette[i + 1][j], u.fract()) as u8;
        Color32::from_rgba_unmultiplied(channel(0), channel(1), channel(2), (alpha * 255.) as u8)
    };
    let center = tray.center();
    let reach = screen.width().hypot(screen.height());
    let pulse = (t * 340.).rem_euclid(reach + 260.) - 130.;
    for y in (10..screen.height() as usize).step_by(22) {
        for x in (10..screen.width() as usize).step_by(22) {
            let (x, y) = (x as f32, y as f32);
            let pt = screen.min + egui::vec2(x, y);
            if tray.shrink(10.).contains(pt) {
                continue;
            }
            let d = pt - center;
            let r = d.length();
            let angle = d.y.atan2(d.x);
            let wobble = (angle * 3. + t * 0.9).sin() * 26.
                + (angle * 5. - t * 0.65 + r * 0.007).sin() * 15.
                + (angle * 2. + t * 0.45 - r * 0.004).cos() * 18.;
            let wr = r + wobble;
            let w1 = (wr * 0.022 - t * 2.2).sin();
            let w2 = (wr * 0.013 - t * 1.35 + (angle * 2. - t * 0.5).cos() * 0.85).sin();
            let v = (w1 * 0.68 + w2 * 0.32) * 0.5 + 0.5;
            let v = v * v * (3. - 2. * v);
            let mut lift = if busy || drag { 0.25 } else { 0. };
            if busy {
                let off = wr - pulse;
                if off.abs() < 220. {
                    lift += (-(off * off) / 7000.).exp() * 0.85;
                }
            }
            let level = (v + lift).min(1.6);
            let quiet = if drag {
                0.2
            } else {
                0.28 + 0.72 * (tray.distance_to_pos(pt) / 110.).min(1.)
            };
            p.circle_filled(
                pt,
                (1.2 + level * level * 2.4) * (0.75 + 0.25 * quiet),
                color(
                    wr * 0.0012 - t * 0.1 + v * 0.25 + lift * 0.12,
                    ((0.3 + level * 0.6) * quiet).min(1.),
                ),
            );
        }
    }
    // Rounded perimeter, with a travelling highlight.
    let inner = tray.shrink(28.);
    let mut points = Vec::new();
    for (i, c) in [
        inner.right_bottom(),
        inner.left_bottom(),
        inner.left_top(),
        inner.right_top(),
    ]
    .into_iter()
    .enumerate()
    {
        for n in 0..=12 {
            let angle = (i * 12 + n) as f32 * std::f32::consts::FRAC_PI_2 / 12.;
            points.push(pos2(c.x + 27. * angle.cos(), c.y + 27. * angle.sin()));
        }
    }
    for i in 0..points.len() {
        let a = points[i];
        let b = points[(i + 1) % points.len()];
        let count = (a.distance(b) / 5.).ceil() as usize;
        for j in 0..count {
            let pt = a.lerp(b, j as f32 / count as f32);
            let phase = ((pt - tray.center()).angle() / std::f32::consts::TAU
                - t / if drag { 1.6 } else { 6. })
            .rem_euclid(1.);
            p.line_segment(
                [pt, a.lerp(b, (j + 1) as f32 / count as f32)],
                egui::Stroke::new(
                    1.6,
                    color(phase, ((0.35 - (phase - 0.32).abs()) * 10.).clamp(0.14, 1.)),
                ),
            );
        }
    }
}
// ---------------------------------------------------------------------------
// Browser entry point (used by the crackproof-web cdylib)
// ---------------------------------------------------------------------------

/// The JS-facing handle. `../crackproof-web` re-exports this; see its
/// `index.html` for how `start(canvas)` is called.
#[cfg(target_arch = "wasm32")]
pub mod web_shim {
    use eframe::{WebOptions, WebRunner};

    /// Handle to the running app, kept alive by JS.
    #[wasm_bindgen::prelude::wasm_bindgen]
    #[derive(Clone)]
    pub struct WebHandle {
        runner: WebRunner,
    }

    #[wasm_bindgen::prelude::wasm_bindgen]
    impl WebHandle {
        /// Install the panic hook (console-visible) and return.
        #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
        pub fn new() -> Self {
            console_error_panic_hook::set_once();
            Self {
                runner: WebRunner::new(),
            }
        }

        /// Start the app on the given canvas. Called once from `index.html`.
        #[wasm_bindgen::prelude::wasm_bindgen]
        pub async fn start(
            &self,
            canvas: web_sys::HtmlCanvasElement,
        ) -> Result<(), wasm_bindgen::JsValue> {
            self.runner
                .start(
                    canvas,
                    WebOptions::default(),
                    Box::new(|cc| Ok(Box::new(super::App::new(cc)))),
                )
                .await
        }

        /// Stop the app (JS page unload / hot reload).
        #[wasm_bindgen::prelude::wasm_bindgen]
        pub fn destroy(&self) {
            self.runner.destroy();
        }
    }

    /// Smoke-test hook: run detection + the full unpack entirely inside wasm
    /// on a buffer, and report what happened. Returns one of:
    ///
    /// * `not-crackproof` — the magic didn't match,
    /// * `<kind>:<unpacked_len>` — e.g. `0:12345678`,
    /// * `error:<msg>` — the engine rejected the input.
    ///
    /// Used by the browser end-to-end test; harmless in production.
    #[wasm_bindgen::prelude::wasm_bindgen]
    pub fn probe(bytes: &[u8]) -> String {
        let Some(d) = senbei_engine::detect(bytes) else {
            return "not-crackproof".to_string();
        };
        match senbei_engine::unpack_auto(bytes) {
            Ok((_kind, image)) => format!("{}:{}", d.kind as u8, image.len()),
            Err(e) => format!("error:{e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests — verify the engine code paths against real packed samples.
// Skipped automatically when the sample files are absent.
// ---------------------------------------------------------------------------

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn packed_samples() -> Vec<PathBuf> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../samples");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            })
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn prefix_detection_matches_full_detection() {
        let samples = packed_samples();
        let Some(path) = samples.first() else {
            eprintln!("skip: no local .exe samples present");
            return;
        };
        let full = std::fs::read(path).unwrap();
        let full_kind = senbei_engine::detect(&full).map(|d| d.kind);

        let src = Source::Path(path.clone());
        let head = src.detect_head().unwrap();
        let head_kind = senbei_engine::detect(&head).map(|d| d.kind);

        assert!(
            full_kind.is_some(),
            "sample should be detected as CrackProof"
        );
        assert_eq!(full_kind, head_kind, "prefix detect must match full detect");
    }

    #[test]
    fn detect_source_returns_kind_for_packed_sample() {
        let samples = packed_samples();
        let Some(path) = samples.get(1).or_else(|| samples.first()) else {
            eprintln!("skip: no local .exe samples present");
            return;
        };
        let kind = detect_source(&Source::Path(path.clone())).unwrap();
        assert!(kind.is_some(), "sample should be detected as CrackProof");
    }

    #[test]
    fn unpack_source_produces_valid_pe() {
        let samples = packed_samples();
        let Some(path) = samples.first() else {
            eprintln!("skip: no local .exe samples present");
            return;
        };
        let src = Source::Path(path.clone());
        let image = unpack_source(&src).expect("unpack should succeed");
        // Valid PE: MZ header + PE signature.
        assert_eq!(&image[0..2], b"MZ", "output should be a PE (MZ)");
        let e_lfanew =
            u32::from_le_bytes([image[0x3c], image[0x3d], image[0x3e], image[0x3f]]) as usize;
        assert_eq!(&image[e_lfanew..e_lfanew + 4], b"PE\0\0", "PE signature");
        // Unpacked image must be larger than the packed input.
        let packed_len = std::fs::metadata(path).unwrap().len();
        assert!(
            image.len() as u64 > packed_len,
            "unpacked should be larger than packed"
        );
        // Output name sanity.
        let expected_name = path.file_name().unwrap().to_string_lossy();
        assert_eq!(src.output_name(), expected_name);
    }

    #[test]
    fn output_name_transforms() {
        assert_eq!(
            Source::Path(PathBuf::from("/a/b/game.exe")).output_name(),
            "game.exe"
        );
        assert_eq!(
            Source::Bytes {
                name: "DLL.DLL".into(),
                data: vec![]
            }
            .output_name(),
            "DLL.DLL"
        );
        assert_eq!(
            Source::Bytes {
                name: "noext".into(),
                data: vec![]
            }
            .output_name(),
            "noext"
        );
    }
}
