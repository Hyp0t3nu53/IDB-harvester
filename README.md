# IndexedDB File Extractor

A lightweight, read-only Chrome / Chromium (Manifest V3) extension that opens an isolated Shadow DOM overlay on the active tab to inspect same-origin IndexedDB databases, preview embedded payloads, and extract stored files locally.

Zero external dependencies. Zero network requests. Zero data collection. (~130 KiB unpacked runtime / ~46 KiB zipped.)

---

## What It Does

Clicking the toolbar icon injects a dark-theme, DevTools-style explorer directly onto the current tab. It discovers IndexedDB databases and object stores on that origin, scans records in strictly read-only mode, detects embedded binary or encoded files—even when stored without extensions or MIME types—and lets you filter, preview, and export them as individual files, a single ZIP archive, or directly into a local folder.

### Key Features
- **Strictly read-only:** Never modifies, upgrades, creates, or deletes IndexedDB databases or records.
- **Deep payload discovery:** Recursively scans nested objects, arrays, `Map`, and `Set` structures (up to 8 levels deep) for:
  - `Blob` and `File` objects (preserving original filenames when present)
  - `ArrayBuffer` and `SharedArrayBuffer`
  - Typed arrays / `ArrayBufferView`
  - Serialized Node.js `Buffer` JSON objects (`{ "type": "Buffer", "data": [...] }`)
  - Data URIs (Base64 and URL-encoded)
  - Raw Base64 strings matching known file magic headers (PDF, images, audio/video, archives, Office/EPUB, SQLite, fonts, WASM, etc.)
  - Non-file records as optional `.json` exports
- **Magic-byte MIME sniffing:** Identifies real file types from the first 128 bytes and inspects ZIP headers/trailers to distinguish `.docx`, `.xlsx`, `.pptx`, `.epub`, `.odt`, `.ods`, `.odp`, `.apk`, and `.jar` from generic `.zip` files.
- **Smart filename recovery & deduplication:** Resolves filenames from `File.name`, parent/root metadata fields (`url`, `filename`, `name`, `title`, etc.), or primary keys; sanitizes invalid/Windows-reserved names; decodes URL-encoded names; and appends `(1)`, `(2)`, etc. on collisions.
- **Filter, sort & search:** Filter by category (`PDF`, `Images`, `Video`, `Audio`, `Documents`, `Archives`, `Text / Data`, `Other`, `Raw JSON`) with live item counts, minimum size threshold (`> 100 B` to `> 10 MB`), sort order (`Store order`, `Largest/Smallest first`, `Name A–Z / Z–A`, `MIME type`), or live text search across filenames, keys, field paths, and MIME types.
- **Built-in preview modal:** Preview images, video, audio, PDFs, text/JSON/SVG (first 64 KB), or a 256-byte hex dump for unknown binaries, plus a **Raw Record Structure** tab and one-click single-record JSON export.
- **Flexible local exports:**
  - **Save to Folder** via the File System Access API (no repeated download prompts)
  - **Single ZIP Archive** built in pure JS (`STORE` mode, UTF-8 headers, 4 MB chunked CRC-32)
  - **Individual Downloads** with configurable throttling delay (default `350 ms`)
  - Export scopes: single file, selected items, filtered items, entire active store, or **all databases** on the origin
  - Optional `Database/ObjectStore` subfolder structure, live progress bar, cancel button, and timestamped log drawer

---

## Why Choose This Over Alternatives?

Most IndexedDB extensions—such as **IndexedDB Explorer** (CRUD, interactive structure graphs, Chart.js analytics), **IdxBeaver** (multi-storage DevTools query/editor client), **IndexedDBeacon** (DevTools CRUD/JSON editor), **IDBPort** (`.idb` snapshot import/export), or Chrome's built-in Application tab—are built around **editing records or migrating raw databases**, not recovering real, usable files.

### Better UI & Workflow
- **Instant on-page overlay instead of buried DevTools tabs:** Clicking the toolbar icon opens the explorer right over the active tab—no pressing `F12` or hunting through extra DevTools panels. Minimize it to a corner pill (`–`) to interact with the page and pop it straight back up, maximize it (`□`) for large stores, or hit `×` to cleanly destroy it.
- **Style-proof Shadow DOM isolation:** Renders inside an open Shadow DOM (`#__idb_extractor_host__`) matching Chrome DevTools' dark theme (`#202124` / `#292a2d` / `#8ab4f8` / `#81c995`). Page CSS can never break the UI, and our styles never leak onto the host site.
- **Zero visual bloat, built for triage:** Rather than dedicating viewport space to Chart.js charts or node graphs, the layout puts a master-detail sidebar, sticky sortable table, and live-counted file-type chips front and center.
- **Non-blocking progressive loading:** Discovered database names appear in the sidebar immediately while store metadata and record counts hydrate in parallel (`Promise.allSettled()`) with clear loading (`…`) and error (`!`) states—no blank sidebar while one slow or blocked database stalls the rest.
- **All-in-one preview modal:** Inspect images, video, audio, PDFs, text/SVG, hex dumps, and the raw underlying record structure in a single two-tab modal without downloading anything first.
- **Tiny zero-dependency footprint:** Pure vanilla JavaScript (~130 KiB runtime total) versus heavy bundled frameworks (for reference, `IDBPort` ships at ~1.06 MiB with React/Tailwind/shadcn/ui, and `IdxBeaver` at ~415 KiB).

### Stronger File Extraction & Safety Features
- **Finds files other tools miss:** Automatically scans 8 levels deep for `Blob`, `File`, `ArrayBuffer`, typed arrays, Node `Buffer` JSON, Data URIs, and unprefixed Base64 payloads. Most CRUD/viewer tools display these as truncated placeholders, raw strings, or basic key-value rows.
- **True file detection, not blind extensions:** Sniffs magic bytes and ZIP internals so extensionless blobs or mislabeled `application/octet-stream` payloads export with the right MIME type and extension (`.pdf`, `.png`, `.mp4`, `.docx`, `.epub`, etc.).
- **Real bulk export pipelines:** Instead of forcing you to save items one-by-one or trapping data inside a proprietary `.idb` archive or JSON/CSV dump, it writes directly to a local folder (`showDirectoryPicker`), packages a standard UTF-8 `.zip` archive (with `DB/Store` subfolders and collision-safe filenames), or paces individual downloads—even across **every database on the origin** in one click.
- **Safe against accidental data loss:** CRUD tools like `IndexedDB Explorer` or `IdxBeaver` expose add/edit/delete controls that can break production site state with a misclick. IndexedDB File Extractor uses `'readonly'` transactions exclusively and aborts `onupgradeneeded`, making mutation impossible.
- **Strict CSP & minimal permissions:** Requests only `activeTab` and `scripting` (no `<all_urls>`), runs in Chrome's `ISOLATED` world so strict page CSPs won't block it, and uses zero `innerHTML` calls (Trusted-Types safe).

### Feature Comparison

| Feature | IndexedDB File Extractor | IndexedDB Explorer | Other Extensions (e.g., IDBPort / IdxBeaver / IndexedDBeacon) | Chrome Built-in DevTools |
| :--- | :--- | :--- | :--- | :--- |
| **Primary focus** | Read-only file discovery, preview & bulk export | DB browsing, CRUD, graphs & charts | DB migration (`.idb`), SQL-like queries, or CRUD editing | Basic debugging |
| **UI surface** | Floating / maximizable / minimizable Shadow DOM overlay | Extension UI | DevTools panel or extension popup | DevTools Application tab |
| **Read-only safety guarantee** | Yes (`readonly` + aborts `onupgradeneeded`) | No (CRUD write/delete) | Varies (most focus on read/write editing) | Read + manual delete/clear |
| **Deep nested binary/Base64/Data URI scan** | Yes (up to 8 levels + Node `Buffer` JSON) | Not listed | Not listed | No |
| **Magic-byte MIME & Office/EPUB ZIP sniffing** | Yes (first 128 bytes + ZIP inspection) | Not listed | Not listed | No |
| **Inline previews** | Images, Video, Audio, PDF, Text/JSON/SVG, Hex dump | Record views & Chart.js charts | Limited (e.g., `IndexedDBeacon`: PNG/JPEG/SVG & audio) | Basic truncated view |
| **Bulk export formats** | Local Folder (no popups), pure-JS ZIP, throttled files, JSON | Not listed | Typically `.idb`, JSON, or CSV | None |
| **Multi-DB one-click export** | Yes (all DBs on origin) | Not listed | Usually per-DB / per-store | No |
| **Smart filename recovery & collision handling** | Yes | Not listed | N/A (JSON/CSV/`.idb` dumps) | No |
| **Dependencies / runtime size** | Zero deps (~130 KiB unpacked) | Chrome APIs + Chart.js | Often React / Tailwind / shadcn/ui (415 KiB–1.06 MiB+) | Built-in |
| **CRUD editing / schema graphs / charts** | No (intentionally read-only) | Yes (add/delete, graphs, Chart.js) | Yes (depends on tool) | Clear/delete only |

> **Which tool should you pick?** If you want to **add, edit, or delete records**, draw **Chart.js charts / schema graphs**, or migrate full **`.idb` backups** between browser profiles, reach for a CRUD/migration tool like IndexedDB Explorer, IdxBeaver, or IDBPort. If you want to **safely inspect, preview, and extract actual files, media, documents, and encoded payloads** without risking site data, use **IndexedDB File Extractor**.

---

## How It Works

### 1. Injection & Isolation
- `manifest.json` requests only `activeTab` and `scripting` (no broad host permissions).
- Clicking the toolbar icon triggers `background.js` (MV3 service worker), which checks against restricted browser prefixes (`chrome://`, `edge://`, `about:`, `view-source:`, Chrome Web Store, Edge Add-ons, etc.). On restricted pages, it briefly flashes a red `!` badge (2.5 s) instead of failing silently.
- On allowed pages, `chrome.scripting.executeScript` injects `extractor.js` into Chrome's default `ISOLATED` world, keeping strict page CSPs happy and leaving page globals untouched.
- Clicking the icon while minimized restores the window; clicking `×` cancels active operations, removes listeners, and removes the Shadow DOM host.

### 2. Discovery & Read-Only Scanning
- Lists databases via `indexedDB.databases()` (plus a manual **"Open DB by name…"** fallback when unavailable).
- Hydrates store lists and record counts in parallel with `Promise.allSettled()` and a sequence guard against overlapping refreshes.
- Cursor pagination reads 500 records per UI page (1,000 per batch during full-store / all-DB exports). Async `Blob` magic-byte sniffing runs *after* each transaction closes to prevent `TransactionInactiveError` exceptions.

### 3. Export Pipeline
- **Folder mode** requests the `showDirectoryPicker` handle synchronously inside the click gesture before any async scanning so Chrome preserves user activation.
- **ZIP mode** writes local file headers, UTF-8 paths, raw `Blob` slices, and central directory records using 4 MB chunked CRC-32 calculation to keep memory overhead low.
- **Individual mode** triggers sequential object-URL downloads spaced by a configurable delay so Chromium does not throttle multi-file saves.

---

## Use Cases

- **Web & PWA debugging:** Inspect what a service worker, local-first app, or wrapper (Dexie, localForage, PouchDB) is actually storing in IndexedDB without wading through DevTools' nested object tree.
- **Data recovery:** Rescue locally saved drafts, canvases, recordings, photos, or attachments from broken, deprecated, or offline web apps before clearing site data or switching devices.
- **Local backups & audits:** Archive entire origin-level IndexedDB datasets (including raw JSON records) into organized `DB/Store` folders or a single ZIP archive.
- **Storage bloat triage:** Sort largest-first and filter by size/MIME type to catch oversized blobs, duplicate cached assets, or mistyped payloads consuming quota.
- **Offline asset inspection:** Verify actual MIME types, binary headers (hex dump), and decoded Base64 / data-URI payloads stored by client-side apps.

---

## Installation (Load Unpacked)

1. Download or clone this repository (or unzip the release archive into a permanent folder).
2. Open `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the folder containing `manifest.json`.
5. (Optional) Pin **IndexedDB File Extractor** to your toolbar.

To update later, pull/replace the files and click the reload icon on the extension card in `chrome://extensions`.

---

## Usage

1. Open any standard `http://` or `https://` tab whose IndexedDB you want to inspect.
2. Click the **IndexedDB File Extractor** toolbar icon.
3. Expand a database in the sidebar and select an object store (or enter a database name manually).
4. Filter by category, search term, or minimum size—click any filename or **View** to preview the file or raw record JSON.
5. Choose an output mode (`Save to Folder`, `Single ZIP Archive`, or `Individual Downloads`) and click **Save**, **Extract Selected**, **Extract Filtered**, **Extract Store (All)**, or **Extract Everything (All DBs)**.
6. Press `Escape` to close the preview modal, `–` to minimize to the corner pill, or `×` to close and clean up.

---

## Repository Structure

```text
.
├── manifest.json     # MV3 manifest (activeTab + scripting only)
├── background.js     # Service worker for icon-click injection & badge errors
├── extractor.js      # Read-only IDB scanner, MIME sniffer, ZIP writer, Shadow DOM UI
├── icons/            # 16×16, 32×32, 48×48, and 128×128 PNG icons
├── PRIVACY.md        # Privacy policy (local-only processing)
└── README.md
```

---

## Known Limitations

- **Same-origin only:** Inspects the active tab's top-level origin only (no cross-origin iframes or other tabs).
- **Restricted browser pages:** Cannot run on `chrome://`, `edge://`, `about:`, `view-source:`, or extension store pages.
- **Folder export availability:** `Save to Folder` requires `window.showDirectoryPicker` (Chromium browsers in secure contexts); falls back to ZIP when unavailable.
- **ZIP limits:** Uses uncompressed `STORE` mode (fast/low-CPU, no compression) with standard ZIP32 limits (~4 GB total / 65,535 entries). Use **Save to Folder** for larger exports.
- **Table render cap:** Renders up to 1,000 filtered rows at once in the DOM to keep scrolling responsive, while **Extract Filtered** still exports every matching item.
- **Raw Base64 detection:** Unprefixed Base64 strings are auto-detected only when matching known file magic headers (data URIs work for any MIME type).
- **Preview caps:** Text, JSON, and SVG previews truncate at 64 KB; unknown binaries display a 256-byte hex dump.

---

## Privacy & Security

All scanning, MIME sniffing, previewing, and exporting happen **100% locally in your browser**. The extension performs zero external network requests, includes no analytics or telemetry, and never modifies IndexedDB data. See [`PRIVACY.md`](PRIVACY.md) for details.

---

## Responsible Use

Intended for local web development, debugging, data recovery, and backing up your own browser data or content you are authorized to access.
