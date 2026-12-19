# IndexedDB File Extractor (Manifest V3 Extension)

Read-only Chrome/Chromium extension that opens an isolated dark-theme overlay to inspect same-origin IndexedDB object stores and extract stored files locally (to a folder, single `.zip`, or individual downloads).

## Files
- `manifest.json` — Manifest V3 config using minimal permissions (`activeTab`, `scripting`)
- `background.js` — Service worker that injects the UI on toolbar click and handles restricted pages cleanly
- `extractor.js` — Full Shadow DOM GUI, MIME sniffing engine, preview modal, ZIP writer, and read-only IndexedDB scanner
- `icons/` — 16×16, 32×32, 48×48, and 128×128 PNG icons
- `PRIVACY.md` — Template privacy policy to host if publishing to the Chrome Web Store

## Install locally (Load unpacked)
1. Unzip this archive into a permanent folder (e.g. `Documents/idb-extractor`).
2. Open `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the extracted folder (the one containing `manifest.json`).
5. Pin **IndexedDB File Extractor** to the toolbar if desired, open any standard `http://` or `https://` tab, and click the icon.

Clicking the icon while the overlay is minimized restores it. Clicking `×` inside the overlay cleanly destroys it and removes its DOM host.

## Notes
- Runs in the extension's default `ISOLATED` world, so strict page Content Security Policies will not block it and page globals are left untouched.
- Cannot inject on restricted browser pages (`chrome://`, `edge://`, `about:`, Chrome Web Store, etc.) — the icon briefly shows a red `!` badge on those tabs.
- When updating later, replace the files and click the reload icon on the extension card in `chrome://extensions`.
- The `.zip` itself has `manifest.json` at the root, so it can be uploaded directly to the Chrome Web Store Developer Dashboard if you choose to publish.
