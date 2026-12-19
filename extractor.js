/*
 * IndexedDB File Extractor — Chrome Extension Content Script (MV3)
 * ------------------------------------------------------------------
 * Strictly read-only: never modifies, upgrades, or deletes IndexedDB data.
 * Zero external dependencies, zero network requests, Shadow DOM isolated,
 * Trusted-Types safe (no innerHTML).
 */
(() => {
  'use strict';

  const HOST_ID = '__idb_extractor_host__';
  const GLOBAL_KEY = '__IDB_EXTRACTOR_INSTANCE__';

  // If already mounted, simply un-minimize and bring to front.
  const existing = window[GLOBAL_KEY];
  if (existing && document.getElementById(HOST_ID)) {
    existing.restore();
    return;
  }

  // ---------------------------------------------------------------------------
  // 1. Constants & Helpers
  // ---------------------------------------------------------------------------
  const MAX_SCAN_DEPTH = 8;
  const DEFAULT_PAGE_SIZE = 500;
  const SNIFF_BYTES = 128;
  const MAX_ZIP_BYTES = 0xFFFFFF00; // ~4 GB (standard 32-bit ZIP limit)
  const MAX_ZIP_ENTRIES = 65535;
  const RESERVED_WIN_NAMES = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

  const CATEGORIES = [
    { id: 'all', label: 'All' },
    { id: 'pdf', label: 'PDF' },
    { id: 'image', label: 'Images' },
    { id: 'video', label: 'Video' },
    { id: 'audio', label: 'Audio' },
    { id: 'document', label: 'Documents' },
    { id: 'archive', label: 'Archives' },
    { id: 'text', label: 'Text / Data' },
    { id: 'other', label: 'Other' },
    { id: 'record-json', label: 'Raw JSON' },
  ];

  const CATEGORY_COLORS = {
    pdf: '#f28b82',
    image: '#81c995',
    video: '#c58af9',
    audio: '#fdd663',
    document: '#8ab4f8',
    archive: '#ffab70',
    text: '#78d9ec',
    other: '#9aa0a6',
    'record-json': '#dadce0',
  };

  const MIME_TO_EXT = {
    'application/pdf': 'pdf',
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/gif': 'gif',
    'image/webp': 'webp',
    'image/bmp': 'bmp',
    'image/tiff': 'tiff',
    'image/x-icon': 'ico',
    'image/vnd.microsoft.icon': 'ico',
    'image/svg+xml': 'svg',
    'image/avif': 'avif',
    'image/heic': 'heic',
    'image/heif': 'heif',
    'image/jxl': 'jxl',
    'video/mp4': 'mp4',
    'video/webm': 'webm',
    'video/x-matroska': 'mkv',
    'video/quicktime': 'mov',
    'video/x-msvideo': 'avi',
    'video/x-flv': 'flv',
    'video/ogg': 'ogv',
    'video/3gpp': '3gp',
    'video/3gpp2': '3g2',
    'video/mp2t': 'ts',
    'video/mpeg': 'mpg',
    'audio/mpeg': 'mp3',
    'audio/mp3': 'mp3',
    'audio/wav': 'wav',
    'audio/x-wav': 'wav',
    'audio/wave': 'wav',
    'audio/ogg': 'ogg',
    'audio/opus': 'opus',
    'audio/flac': 'flac',
    'audio/aac': 'aac',
    'audio/mp4': 'm4a',
    'audio/x-m4a': 'm4a',
    'audio/webm': 'weba',
    'audio/midi': 'mid',
    'audio/x-midi': 'mid',
    'application/zip': 'zip',
    'application/x-zip-compressed': 'zip',
    'application/gzip': 'gz',
    'application/x-gzip': 'gz',
    'application/x-tar': 'tar',
    'application/vnd.rar': 'rar',
    'application/x-rar-compressed': 'rar',
    'application/x-7z-compressed': '7z',
    'application/x-bzip2': 'bz2',
    'application/x-xz': 'xz',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
    'application/msword': 'doc',
    'application/vnd.ms-excel': 'xls',
    'application/vnd.ms-powerpoint': 'ppt',
    'application/vnd.oasis.opendocument.text': 'odt',
    'application/vnd.oasis.opendocument.spreadsheet': 'ods',
    'application/vnd.oasis.opendocument.presentation': 'odp',
    'application/epub+zip': 'epub',
    'application/rtf': 'rtf',
    'text/rtf': 'rtf',
    'application/vnd.android.package-archive': 'apk',
    'application/java-archive': 'jar',
    'application/json': 'json',
    'application/ld+json': 'json',
    'text/plain': 'txt',
    'text/html': 'html',
    'text/css': 'css',
    'text/javascript': 'js',
    'application/javascript': 'js',
    'text/csv': 'csv',
    'text/tab-separated-values': 'tsv',
    'text/markdown': 'md',
    'application/xml': 'xml',
    'text/xml': 'xml',
    'application/wasm': 'wasm',
    'application/x-sqlite3': 'sqlite',
    'application/vnd.sqlite3': 'sqlite',
    'font/woff': 'woff',
    'font/woff2': 'woff2',
    'font/ttf': 'ttf',
    'font/otf': 'otf',
    'application/octet-stream': 'bin',
  };

  const KNOWN_B64_PREFIXES = [
    'JVBERi0',     // PDF (%PDF-)
    'iVBORw0KGgo', // PNG
    '/9j/',        // JPEG
    'R0lGOD',      // GIF
    'UklGR',       // RIFF (WebP/WAV/AVI)
    'UEsDB',       // ZIP / Office / EPUB / APK
    'UEsFB',       // Empty ZIP
    'H4sI',        // GZIP
    'UmFyIR',      // RAR
    'N3q8ry',      // 7z
    'SUQz',        // MP3 (ID3)
    'ZkxhQw',      // FLAC
    'T2dnUw',      // OggS
    'GkXfo',       // WebM / MKV
    'U1FMaXRl',    // SQLite
    '0M8R4KGx',    // OLE/CFB (.doc/.xls/.ppt)
    'd09GMg',      // WOFF2
    'd09GRg',      // WOFF
    'AGFzbQ',      // WASM
    'Qk',          // BMP (verified with magic bytes)
    'SUkqAA',      // TIFF LE
    'TU0AKg',      // TIFF BE
    'AAABAA',      // ICO
    'TVRoZA',      // MIDI
    'RkxWAQ',      // FLV
    'AAAA',        // ftyp MP4/HEIC/AVIF/MOV (verified with magic bytes)
  ];

  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder('utf-8', { fatal: false });
  const latin1Decoder = new TextDecoder('latin1');

  function tagOf(val) {
    return Object.prototype.toString.call(val);
  }

  function isBlobLike(val) {
    const t = tagOf(val);
    return t === '[object Blob]' || t === '[object File]';
  }

  function isFileLike(val) {
    return tagOf(val) === '[object File]';
  }

  function isArrayBufferLike(val) {
    const t = tagOf(val);
    return t === '[object ArrayBuffer]' || t === '[object SharedArrayBuffer]';
  }

  function isTypedView(val) {
    return ArrayBuffer.isView(val);
  }

  function isNodeBufferJson(val) {
    if (!val || typeof val !== 'object' || val.type !== 'Buffer' || !Array.isArray(val.data)) {
      return false;
    }
    const len = val.data.length;
    if (len < 4 || len > 100_000_000) return false;
    const sample = Math.min(16, len);
    for (let i = 0; i < sample; i++) {
      const n = val.data[i];
      if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > 255) return false;
    }
    return true;
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
    if (bytes < 1024) return `${bytes} B`;
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = bytes / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
  }

  function formatKey(key) {
    if (key === undefined) return 'undefined';
    if (key === null) return 'null';
    if (typeof key === 'string') return key;
    if (typeof key === 'number' || typeof key === 'boolean') return String(key);
    if (key instanceof Date) return key.toISOString();
    if (Array.isArray(key)) return `[${key.map(formatKey).join(', ')}]`;
    if (isArrayBufferLike(key)) return `ArrayBuffer(${key.byteLength})`;
    if (isTypedView(key)) return `TypedArray(${key.byteLength})`;
    return String(key);
  }

  function formatPath(path) {
    if (!path || path.length === 0) return '(root value)';
    return path.map((seg, idx) => {
      if (seg.t === 'i') return `[${seg.v}]`;
      if (seg.t === 'm') return `.get(${JSON.stringify(formatKey(seg.v))})`;
      if (seg.t === 's') return `.set[${seg.v}]`;
      const k = String(seg.v);
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k)) {
        return idx === 0 ? k : `.${k}`;
      }
      return `[${JSON.stringify(k)}]`;
    }).join('');
  }

  function sanitizeSegment(str, fallback = 'item', maxLen = 120) {
    let s = String(str ?? '').trim();
    try {
      s = s.replace(/[\x00-\x1F\x7F<>:"/\\|?*]+/g, '_');
    } catch {
      s = s.replace(/[^A-Za-z0-9._ -]+/g, '_');
    }
    s = s.replace(/\s+/g, ' ').replace(/^[.\s]+|[.\s]+$/g, '');
    if (!s || RESERVED_WIN_NAMES.test(s)) s = fallback;
    if (s.length > maxLen) s = s.slice(0, maxLen).replace(/[.\s]+$/g, '');
    return s || fallback;
  }

  function sanitizeFilename(name, ext, fallbackBase = 'file') {
    const cleanExt = (ext || '').replace(/^\.+/, '').toLowerCase().replace(/[^a-z0-9]/g, '');
    let raw = String(name ?? '').trim();
    // Attempt URL decoding if percent-encoded.
    if (/%[0-9A-Fa-f]{2}/.test(raw)) {
      try { raw = decodeURIComponent(raw); } catch { /* keep raw */ }
    }
    // Strip query/hash if URL-like path leaked through.
    raw = raw.split('?')[0].split('#')[0];
    raw = sanitizeSegment(raw, fallbackBase, 140);

    const lastDot = raw.lastIndexOf('.');
    const maybeExt = lastDot > 0 ? raw.slice(lastDot + 1) : '';
    const hasExt = lastDot > 0 && lastDot > raw.length - 8 && /^[A-Za-z0-9]+$/.test(maybeExt) && !/^\d+$/.test(maybeExt);

    if (!cleanExt) return raw;
    if (!hasExt) {
      return `${raw.slice(0, 140 - cleanExt.length - 1)}.${cleanExt}`;
    }
    const existingExt = raw.slice(lastDot + 1).toLowerCase();
    // Keep existing extension if it matches closely (e.g. jpeg vs jpg), otherwise update if generic/wrong.
    if (existingExt === cleanExt) return raw;
    if ((existingExt === 'jpeg' && cleanExt === 'jpg') || (existingExt === 'jpg' && cleanExt === 'jpeg')) return raw;
    if ((existingExt === 'htm' && cleanExt === 'html') || (existingExt === 'tif' && cleanExt === 'tiff')) return raw;
    if (cleanExt === 'bin') return raw;
    const base = raw.slice(0, lastDot);
    return `${base.slice(0, 140 - cleanExt.length - 1)}.${cleanExt}`;
  }

  function makeUniqueName(name, usedSet) {
    let candidate = name;
    if (!usedSet.has(candidate.toLowerCase())) {
      usedSet.add(candidate.toLowerCase());
      return candidate;
    }
    const dot = candidate.lastIndexOf('.');
    const hasExt = dot > 0 && dot > candidate.length - 9;
    const base = hasExt ? candidate.slice(0, dot) : candidate;
    const ext = hasExt ? candidate.slice(dot) : '';
    let n = 1;
    while (n < 100000) {
      const next = `${base} (${n})${ext}`;
      if (!usedSet.has(next.toLowerCase())) {
        usedSet.add(next.toLowerCase());
        return next;
      }
      n++;
    }
    const fallback = `${base}_${Date.now()}${ext}`;
    usedSet.add(fallback.toLowerCase());
    return fallback;
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
        else if (k === 'dataset' && typeof v === 'object') Object.assign(node.dataset, v);
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
        else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'indeterminate') node[k] = Boolean(v);
        else if (k === 'value') node.value = v;
        else node.setAttribute(k, v === true ? '' : String(v));
      }
    }
    if (children !== undefined) {
      const arr = Array.isArray(children) ? children : [children];
      for (const child of arr) {
        if (child === null || child === undefined || child === false) continue;
        node.appendChild(typeof child === 'object' ? child : document.createTextNode(String(child)));
      }
    }
    return node;
  }

  function safeStringify(value, opts = {}) {
    const maxStr = opts.maxStr ?? 400;
    const maxArr = opts.maxArr ?? 60;
    const maxDepth = opts.maxDepth ?? 6;
    const seen = new WeakSet();

    function normalize(v, depth) {
      if (v === null || v === undefined) return v;
      const t = typeof v;
      if (t === 'bigint') return `[BigInt ${v.toString()}]`;
      if (t === 'boolean' || t === 'number') return v;
      if (t === 'string') {
        if (v.length > maxStr) return `${v.slice(0, maxStr)}… [${v.length} chars]`;
        return v;
      }
      if (t === 'function' || t === 'symbol') return `[${t}]`;
      if (isFileLike(v)) return `[File "${v.name}" ${v.type || 'unknown'} ${formatBytes(v.size)}]`;
      if (isBlobLike(v)) return `[Blob ${v.type || 'unknown'} ${formatBytes(v.size)}]`;
      if (isArrayBufferLike(v)) return `[ArrayBuffer ${formatBytes(v.byteLength)}]`;
      if (isTypedView(v)) return `[${v.constructor?.name || 'TypedArray'} ${formatBytes(v.byteLength)}]`;
      if (v instanceof Date) return v.toISOString();
      if (v instanceof RegExp) return v.toString();
      if (depth >= maxDepth) return '[MaxDepth]';
      if (seen.has(v)) return '[Circular]';
      seen.add(v);

      if (isNodeBufferJson(v)) return `[BufferJSON ${formatBytes(v.data.length)}]`;
      if (Array.isArray(v)) {
        const sliced = v.slice(0, maxArr).map((x) => normalize(x, depth + 1));
        if (v.length > maxArr) sliced.push(`… (+${v.length - maxArr} more items)`);
        return sliced;
      }
      if (tagOf(v) === '[object Map]') {
        const out = {};
        let c = 0;
        for (const [mk, mv] of v.entries()) {
          if (c++ >= maxArr) { out['…'] = `(+${v.size - maxArr} more entries)`; break; }
          out[formatKey(mk)] = normalize(mv, depth + 1);
        }
        return { __type: 'Map', entries: out };
      }
      if (tagOf(v) === '[object Set]') {
        const arr = [];
        let c = 0;
        for (const sv of v.values()) {
          if (c++ >= maxArr) { arr.push(`… (+${v.size - maxArr} more items)`); break; }
          arr.push(normalize(sv, depth + 1));
        }
        return { __type: 'Set', values: arr };
      }
      const out = {};
      const keys = Object.keys(v);
      for (let i = 0; i < Math.min(keys.length, 100); i++) {
        const k = keys[i];
        try { out[k] = normalize(v[k], depth + 1); } catch (err) { out[k] = `[Error: ${err.message}]`; }
      }
      if (keys.length > 100) out['…'] = `(+${keys.length - 100} more keys)`;
      return out;
    }

    try {
      return JSON.stringify(normalize(value, 0), null, 2);
    } catch (err) {
      return `// Could not serialize: ${err.message}`;
    }
  }

  function exportableJsonReplacer(seen) {
    return function (_key, v) {
      if (typeof v === 'bigint') return v.toString();
      if (v && typeof v === 'object') {
        if (isFileLike(v)) return { __type: 'File', name: v.name, mime: v.type, size: v.size };
        if (isBlobLike(v)) return { __type: 'Blob', mime: v.type, size: v.size };
        if (isArrayBufferLike(v)) return { __type: 'ArrayBuffer', size: v.byteLength };
        if (isTypedView(v)) return { __type: v.constructor?.name || 'TypedArray', size: v.byteLength };
        if (tagOf(v) === '[object Map]') return { __type: 'Map', entries: Array.from(v.entries()) };
        if (tagOf(v) === '[object Set]') return { __type: 'Set', values: Array.from(v.values()) };
        if (seen.has(v)) return '[Circular]';
        seen.add(v);
      }
      return v;
    };
  }

  // ---------------------------------------------------------------------------
  // 2. MIME Sniffing & Category Classification
  // ---------------------------------------------------------------------------
  function matchBytes(u8, offset, seq) {
    if (offset + seq.length > u8.length) return false;
    for (let i = 0; i < seq.length; i++) {
      if (u8[offset + i] !== seq[i]) return false;
    }
    return true;
  }

  function asciiSlice(u8, offset, len) {
    if (offset >= u8.length) return '';
    const end = Math.min(u8.length, offset + len);
    let out = '';
    for (let i = offset; i < end; i++) out += String.fromCharCode(u8[i]);
    return out;
  }

  function categoryFromMime(mime, ext) {
    const m = (mime || '').toLowerCase();
    const e = (ext || '').toLowerCase();
    if (m === 'application/pdf' || e === 'pdf') return 'pdf';
    if (m.startsWith('image/') || ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'ico', 'avif', 'heic', 'heif', 'tiff'].includes(e)) return 'image';
    if (m.startsWith('video/') || ['mp4', 'webm', 'mkv', 'mov', 'avi', 'flv', 'ogv', '3gp', '3g2', 'ts', 'mpg', 'm4v'].includes(e)) return 'video';
    if (m.startsWith('audio/') || ['mp3', 'wav', 'ogg', 'opus', 'flac', 'aac', 'm4a', 'weba', 'mid'].includes(e)) return 'audio';
    if (
      ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp', 'epub', 'rtf'].includes(e) ||
      m.includes('wordprocessingml') || m.includes('spreadsheetml') || m.includes('presentationml') ||
      m.includes('opendocument') || m === 'application/msword' || m === 'application/vnd.ms-excel' ||
      m === 'application/vnd.ms-powerpoint' || m === 'application/epub+zip' || m === 'application/rtf'
    ) return 'document';
    if (['zip', 'gz', 'tar', 'rar', '7z', 'bz2', 'xz', 'apk', 'jar'].includes(e) ||
        m.includes('zip') || m.includes('gzip') || m.includes('rar') || m.includes('7z') || m.includes('tar')) return 'archive';
    if (
      m.startsWith('text/') || m === 'application/json' || m === 'application/ld+json' ||
      m === 'application/xml' || m === 'application/javascript' ||
      m.includes('sqlite') ||
      ['txt', 'json', 'html', 'htm', 'css', 'js', 'csv', 'tsv', 'md', 'xml', 'sqlite', 'db'].includes(e)
    ) return 'text';
    return 'other';
  }

  function sniffMagic(u8, totalSize = 0) {
    if (!u8 || u8.length < 2) return null;

    // PDF: %PDF-
    if (matchBytes(u8, 0, [0x25, 0x50, 0x44, 0x46, 0x2D])) return { mime: 'application/pdf', ext: 'pdf' };
    // PNG
    if (matchBytes(u8, 0, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return { mime: 'image/png', ext: 'png' };
    // JPEG
    if (matchBytes(u8, 0, [0xFF, 0xD8, 0xFF])) return { mime: 'image/jpeg', ext: 'jpg' };
    // GIF
    if (asciiSlice(u8, 0, 6) === 'GIF87a' || asciiSlice(u8, 0, 6) === 'GIF89a') return { mime: 'image/gif', ext: 'gif' };
    // RIFF container (WebP / WAV / AVI)
    if (asciiSlice(u8, 0, 4) === 'RIFF' && u8.length >= 12) {
      const form = asciiSlice(u8, 8, 4);
      if (form === 'WEBP') return { mime: 'image/webp', ext: 'webp' };
      if (form === 'WAVE') return { mime: 'audio/wav', ext: 'wav' };
      if (form === 'AVI ') return { mime: 'video/x-msvideo', ext: 'avi' };
    }
    // BMP
    if (u8[0] === 0x42 && u8[1] === 0x4D && (totalSize === 0 || totalSize >= 26)) {
      if (u8.length >= 10 && u8[6] === 0 && u8[7] === 0 && u8[8] === 0 && u8[9] === 0) {
        return { mime: 'image/bmp', ext: 'bmp' };
      }
    }
    // TIFF
    if (matchBytes(u8, 0, [0x49, 0x49, 0x2A, 0x00]) || matchBytes(u8, 0, [0x4D, 0x4D, 0x00, 0x2A])) {
      return { mime: 'image/tiff', ext: 'tiff' };
    }
    // ICO
    if (matchBytes(u8, 0, [0x00, 0x00, 0x01, 0x00]) && u8.length >= 6 && (u8[4] > 0 || u8[5] > 0)) {
      return { mime: 'image/x-icon', ext: 'ico' };
    }
    // JPEG XL
    if (matchBytes(u8, 0, [0xFF, 0x0A]) || matchBytes(u8, 0, [0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20])) {
      return { mime: 'image/jxl', ext: 'jxl' };
    }
    // ISO BMFF (ftyp): MP4, MOV, M4A, AVIF, HEIC, 3GP
    if (u8.length >= 12 && asciiSlice(u8, 4, 4) === 'ftyp') {
      const brand = asciiSlice(u8, 8, 4);
      const compat = asciiSlice(u8, 16, Math.min(32, Math.max(0, u8.length - 16)));
      if (brand === 'avif' || brand === 'avis' || compat.includes('avif')) return { mime: 'image/avif', ext: 'avif' };
      if (['heic', 'heix', 'hevc', 'hevx', 'mif1', 'msf1'].includes(brand)) return { mime: 'image/heic', ext: 'heic' };
      if (brand === 'M4A ' || brand === 'M4B ' || brand === 'M4P ') return { mime: 'audio/mp4', ext: 'm4a' };
      if (brand === 'qt  ') return { mime: 'video/quicktime', ext: 'mov' };
      if (brand.startsWith('3gp')) return { mime: 'video/3gpp', ext: '3gp' };
      if (brand.startsWith('3g2')) return { mime: 'video/3gpp2', ext: '3g2' };
      return { mime: 'video/mp4', ext: 'mp4' };
    }
    // EBML (WebM / Matroska)
    if (matchBytes(u8, 0, [0x1A, 0x45, 0xDF, 0xA3])) {
      const probe = asciiSlice(u8, 0, Math.min(u8.length, 64)).toLowerCase();
      if (probe.includes('matroska')) return { mime: 'video/x-matroska', ext: 'mkv' };
      return { mime: 'video/webm', ext: 'webm' };
    }
    // FLV
    if (matchBytes(u8, 0, [0x46, 0x4C, 0x56, 0x01])) return { mime: 'video/x-flv', ext: 'flv' };
    // Ogg (Opus / Vorbis / Theora)
    if (asciiSlice(u8, 0, 4) === 'OggS') {
      const probe = asciiSlice(u8, 0, Math.min(u8.length, 64));
      if (probe.includes('theora')) return { mime: 'video/ogg', ext: 'ogv' };
      if (probe.includes('OpusHead')) return { mime: 'audio/ogg', ext: 'opus' };
      return { mime: 'audio/ogg', ext: 'ogg' };
    }
    // FLAC
    if (asciiSlice(u8, 0, 4) === 'fLaC') return { mime: 'audio/flac', ext: 'flac' };
    // MP3 (ID3 tag or MPEG sync)
    if (asciiSlice(u8, 0, 3) === 'ID3') return { mime: 'audio/mpeg', ext: 'mp3' };
    if (u8.length >= 2 && (matchBytes(u8, 0, [0xFF, 0xFB]) || matchBytes(u8, 0, [0xFF, 0xF3]) || matchBytes(u8, 0, [0xFF, 0xF2]))) {
      return { mime: 'audio/mpeg', ext: 'mp3' };
    }
    // AAC ADTS
    if (u8.length >= 2 && (matchBytes(u8, 0, [0xFF, 0xF1]) || matchBytes(u8, 0, [0xFF, 0xF9]))) {
      return { mime: 'audio/aac', ext: 'aac' };
    }
    // MIDI
    if (asciiSlice(u8, 0, 4) === 'MThd') return { mime: 'audio/midi', ext: 'mid' };
    // ZIP container
    if (
      matchBytes(u8, 0, [0x50, 0x4B, 0x03, 0x04]) ||
      matchBytes(u8, 0, [0x50, 0x4B, 0x05, 0x06]) ||
      matchBytes(u8, 0, [0x50, 0x4B, 0x07, 0x08])
    ) {
      return { mime: 'application/zip', ext: 'zip', isZip: true };
    }
    // GZIP / RAR / 7z / BZIP2 / XZ
    if (matchBytes(u8, 0, [0x1F, 0x8B])) return { mime: 'application/gzip', ext: 'gz' };
    if (matchBytes(u8, 0, [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07])) return { mime: 'application/vnd.rar', ext: 'rar' };
    if (matchBytes(u8, 0, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return { mime: 'application/x-7z-compressed', ext: '7z' };
    if (matchBytes(u8, 0, [0x42, 0x5A, 0x68])) return { mime: 'application/x-bzip2', ext: 'bz2' };
    if (matchBytes(u8, 0, [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])) return { mime: 'application/x-xz', ext: 'xz' };
    // OLE Compound File (legacy doc/xls/ppt)
    if (matchBytes(u8, 0, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])) return { mime: 'application/x-cfb', ext: 'doc' };
    // SQLite
    if (asciiSlice(u8, 0, 15) === 'SQLite format 3') return { mime: 'application/x-sqlite3', ext: 'sqlite' };
    // WASM
    if (matchBytes(u8, 0, [0x00, 0x61, 0x73, 0x6D])) return { mime: 'application/wasm', ext: 'wasm' };
    // Fonts
    if (asciiSlice(u8, 0, 4) === 'wOFF') return { mime: 'font/woff', ext: 'woff' };
    if (asciiSlice(u8, 0, 4) === 'wOF2') return { mime: 'font/woff2', ext: 'woff2' };
    if (asciiSlice(u8, 0, 4) === 'OTTO') return { mime: 'font/otf', ext: 'otf' };
    if (matchBytes(u8, 0, [0x00, 0x01, 0x00, 0x00, 0x00])) return { mime: 'font/ttf', ext: 'ttf' };

    // Text-based heuristics (SVG / HTML / XML / JSON / plain text)
    if (looksLikeText(u8)) {
      const txt = textDecoder.decode(u8).trimStart();
      const low = txt.slice(0, 128).toLowerCase();
      if (low.startsWith('<svg') || (low.startsWith('<?xml') && low.includes('<svg'))) return { mime: 'image/svg+xml', ext: 'svg' };
      if (low.startsWith('<!doctype html') || low.startsWith('<html')) return { mime: 'text/html', ext: 'html' };
      if (low.startsWith('<?xml')) return { mime: 'application/xml', ext: 'xml' };
      if ((txt.startsWith('{') && txt.length > 2) || (txt.startsWith('[') && txt.length > 2)) {
        if (/^[\[{]\s*["'\d\-tfn{\[]/.test(txt)) return { mime: 'application/json', ext: 'json' };
      }
      if (txt.startsWith('{\\rtf')) return { mime: 'application/rtf', ext: 'rtf' };
      return { mime: 'text/plain', ext: 'txt' };
    }
    return null;
  }

  function looksLikeText(u8) {
    const len = Math.min(u8.length, 128);
    if (len < 4) return false;
    let printable = 0;
    for (let i = 0; i < len; i++) {
      const b = u8[i];
      if (b === 0) return false;
      if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) {
        printable++;
      } else {
        return false;
      }
    }
    return printable / len > 0.95;
  }

  function refineZipType(probeStr) {
    if (probeStr.includes('mimetypeapplication/epub+zip')) return { mime: 'application/epub+zip', ext: 'epub' };
    if (probeStr.includes('mimetypeapplication/vnd.oasis.opendocument.text')) return { mime: 'application/vnd.oasis.opendocument.text', ext: 'odt' };
    if (probeStr.includes('mimetypeapplication/vnd.oasis.opendocument.spreadsheet')) return { mime: 'application/vnd.oasis.opendocument.spreadsheet', ext: 'ods' };
    if (probeStr.includes('mimetypeapplication/vnd.oasis.opendocument.presentation')) return { mime: 'application/vnd.oasis.opendocument.presentation', ext: 'odp' };
    if (probeStr.includes('word/document.xml') || probeStr.includes('word/_rels')) return { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', ext: 'docx' };
    if (probeStr.includes('xl/workbook.xml') || probeStr.includes('xl/_rels')) return { mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ext: 'xlsx' };
    if (probeStr.includes('ppt/presentation.xml') || probeStr.includes('ppt/_rels')) return { mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', ext: 'pptx' };
    if (probeStr.includes('AndroidManifest.xml')) return { mime: 'application/vnd.android.package-archive', ext: 'apk' };
    if (probeStr.includes('META-INF/MANIFEST.MF')) return { mime: 'application/java-archive', ext: 'jar' };
    return null;
  }

  function resolveFileInfo(declaredMime, sniffed, originalName) {
    const cleanDeclared = (declaredMime || '').split(';')[0].trim().toLowerCase();
    const isGeneric = !cleanDeclared || cleanDeclared === 'application/octet-stream' || cleanDeclared === 'binary/octet-stream';

    let extFromName = '';
    if (originalName && originalName.includes('.')) {
      const candidate = originalName.split('?')[0].split('#')[0].split('.').pop().toLowerCase();
      if (/^[a-z0-9]{1,7}$/.test(candidate)) extFromName = candidate;
    }

    let mime = 'application/octet-stream';
    let ext = extFromName || 'bin';

    if (sniffed && sniffed.mime && sniffed.mime !== 'text/plain') {
      mime = sniffed.mime;
      ext = sniffed.ext;
      // Preserve specialized ZIP subtype declared by blob/filename when magic only sees generic ZIP.
      if (sniffed.isZip) {
        if (!isGeneric && cleanDeclared !== 'application/zip' && cleanDeclared !== 'application/x-zip-compressed') {
          mime = cleanDeclared;
          ext = MIME_TO_EXT[cleanDeclared] || extFromName || sniffed.ext;
        } else if (['docx', 'xlsx', 'pptx', 'epub', 'odt', 'ods', 'odp', 'apk', 'jar'].includes(extFromName)) {
          ext = extFromName;
        }
      }
    } else if (!isGeneric) {
      mime = cleanDeclared;
      ext = MIME_TO_EXT[cleanDeclared] || extFromName || 'bin';
    } else if (sniffed && sniffed.mime === 'text/plain') {
      mime = 'text/plain';
      ext = extFromName || 'txt';
    }

    const category = categoryFromMime(mime, ext);
    return { mime, ext, category };
  }

  // ---------------------------------------------------------------------------
  // 3. Data URI & Base64 Decoding
  // ---------------------------------------------------------------------------
  const DATA_URI_RE = /^data:([a-zA-Z0-9!#$&^_.+-]+\/[a-zA-Z0-9!#$&^_.+-]+)?((?:;[a-zA-Z0-9_.+-]+=[^;,]+)*)(;base64)?,/;

  function parseDataUriMeta(str) {
    if (typeof str !== 'string' || str.length < 32 || !str.startsWith('data:')) return null;
    const m = DATA_URI_RE.exec(str);
    if (!m) return null;
    const mime = (m[1] || 'text/plain').toLowerCase();
    const isB64 = Boolean(m[3]);
    const dataLen = str.length - m[0].length;
    if (dataLen <= 0) return null;
    const estSize = isB64 ? Math.floor((dataLen * 3) / 4) : dataLen;
    return { mime, isB64, headerLen: m[0].length, estSize };
  }

  function decodeDataUriToBlob(str) {
    const meta = parseDataUriMeta(str);
    if (!meta) return null;
    const payload = str.slice(meta.headerLen);
    if (meta.isB64) {
      const cleaned = payload.replace(/\s+/g, '');
      const bin = atob(cleaned);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return new Blob([u8], { type: meta.mime });
    }
    const decoded = decodeURIComponent(payload);
    return new Blob([decoded], { type: meta.mime });
  }

  function parseKnownBase64(str) {
    if (typeof str !== 'string' || str.length < 80 || str.length > 100_000_000) return null;
    const head = str.slice(0, 24);
    let matchedPrefix = false;
    for (let i = 0; i < KNOWN_B64_PREFIXES.length; i++) {
      if (head.startsWith(KNOWN_B64_PREFIXES[i])) { matchedPrefix = true; break; }
    }
    if (!matchedPrefix) return null;
    // Quick character check on sample
    const sample = str.slice(0, Math.min(str.length, 256));
    if (!/^[A-Za-z0-9+/=\s]+$/.test(sample)) return null;
    const cleanHead = str.slice(0, 200).replace(/\s+/g, '');
    const alignLen = Math.floor(cleanHead.length / 4) * 4;
    try {
      const bin = atob(cleanHead.slice(0, alignLen));
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      const sniff = sniffMagic(u8, Math.floor((str.length * 3) / 4));
      if (!sniff || sniff.mime === 'text/plain') return null;
      return { sniff, estSize: Math.floor((str.replace(/\s+/g, '').length * 3) / 4) };
    } catch {
      return null;
    }
  }

  function decodeBase64ToBlob(str, mime) {
    const clean = str.replace(/\s+/g, '');
    const bin = atob(clean);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return new Blob([u8], { type: mime || 'application/octet-stream' });
  }

  // ---------------------------------------------------------------------------
  // 4. IndexedDB Read-Only Access Layer
  // ---------------------------------------------------------------------------
  function openDbReadOnly(name) {
    return new Promise((resolve, reject) => {
      let req;
      try {
        req = indexedDB.open(name);
      } catch (err) {
        return reject(err);
      }
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error(`Failed to open "${name}"`));
      req.onblocked = () => reject(new Error(`Opening "${name}" is blocked by another tab`));
      req.onupgradeneeded = () => {
        // Never mutate or create empty databases.
        try { req.transaction.abort(); } catch { /* ignore */ }
        reject(new Error(`Database "${name}" does not exist`));
      };
    });
  }

  async function listDatabases() {
    if (typeof indexedDB.databases !== 'function') {
      return { supported: false, dbs: [] };
    }
    const list = await indexedDB.databases();
    const valid = list.filter((d) => d && typeof d.name === 'string' && d.name.length > 0);
    valid.sort((a, b) => a.name.localeCompare(b.name));
    return { supported: true, dbs: valid };
  }

  async function inspectDatabaseMeta(name) {
    const db = await openDbReadOnly(name);
    try {
      const storeNames = Array.from(db.objectStoreNames).sort((a, b) => a.localeCompare(b));
      const stores = [];
      if (storeNames.length > 0) {
        const tx = db.transaction(storeNames, 'readonly');
        await Promise.all(
          storeNames.map(
            (sName) =>
              new Promise((res) => {
                try {
                  const req = tx.objectStore(sName).count();
                  req.onsuccess = () => {
                    stores.push({ name: sName, count: req.result });
                    res();
                  };
                  req.onerror = () => {
                    stores.push({ name: sName, count: -1 });
                    res();
                  };
                } catch {
                  stores.push({ name: sName, count: -1 });
                  res();
                }
              })
          )
        );
        stores.sort((a, b) => a.name.localeCompare(b.name));
      }
      return { name: db.name, version: db.version, stores };
    } finally {
      db.close();
    }
  }

  function deriveFilename(record, primaryKey, fieldPath, storeName, recordIdx, fileObj, ext) {
    // 1. Real File object name
    if (fileObj && isFileLike(fileObj) && fileObj.name) {
      return sanitizeFilename(fileObj.name, ext, `${storeName}-${recordIdx}`);
    }

    const pickString = (obj) => {
      if (!obj || typeof obj !== 'object') return null;
      const urlKeys = ['url', 'href', 'src', 'uri', 'sourceUrl', 'originalUrl'];
      for (const k of urlKeys) {
        if (typeof obj[k] === 'string' && obj[k].trim()) {
          try {
            const p = new URL(obj[k], location.href).pathname;
            const last = p.split('/').filter(Boolean).pop();
            if (last && last.length <= 160) return last;
          } catch { /* ignore */ }
        }
      }
      const nameKeys = ['filename', 'fileName', 'file_name', 'name', 'title', 'topic', 'label', 'originalName', 'path', 'id', 'number', 'page'];
      for (const k of nameKeys) {
        const v = obj[k];
        if (typeof v === 'string' && v.trim() && v.length <= 160 && !v.startsWith('data:')) {
          const base = v.includes('/') ? v.split('/').filter(Boolean).pop() : v;
          if (base) return base;
        }
        if (typeof v === 'number' && Number.isFinite(v)) {
          return `${k}-${v}`;
        }
      }
      return null;
    };

    // 2. Check immediate parent object along fieldPath first (e.g. record.attachments[0].name)
    let rawName = null;
    if (record && typeof record === 'object' && fieldPath.length > 1) {
      let cur = record;
      for (let i = 0; i < fieldPath.length - 1; i++) {
        const seg = fieldPath[i];
        if (!cur) break;
        if (seg.t === 'k' || seg.t === 'i') cur = cur[seg.v];
        else if (seg.t === 'm' && tagOf(cur) === '[object Map]') cur = cur.get(seg.v);
        else if (seg.t === 's' && tagOf(cur) === '[object Set]') cur = Array.from(cur.values())[seg.v];
        else { cur = null; break; }
      }
      if (cur && cur !== record && typeof cur === 'object') {
        rawName = pickString(cur);
      }
    }

    // 3. Check root record (preserves original script's url -> topic -> number priority)
    if (!rawName && record && typeof record === 'object') {
      rawName = pickString(record);
    }

    // 4. Primary key if informative URL / filename / ID
    if (!rawName && (typeof primaryKey === 'string' || typeof primaryKey === 'number')) {
      const ks = String(primaryKey).trim();
      if (/^https?:\/\//i.test(ks) || ks.startsWith('/')) {
        try {
          const p = new URL(ks, location.href).pathname;
          const last = p.split('/').filter(Boolean).pop();
          if (last) rawName = last;
        } catch {
          rawName = ks.split('/').filter(Boolean).pop() || ks;
        }
      } else if (ks && ks.length <= 120) {
        rawName = ks;
      }
    }

    // 5. Fallback
    if (!rawName) {
      const fieldSuffix = fieldPath.length > 0 ? `-${fieldPath.map((s) => s.v).join('_')}` : '';
      rawName = `${storeName}-${recordIdx}${fieldSuffix}`;
    }

    return sanitizeFilename(rawName, ext, `${storeName}-${recordIdx}`);
  }

  function extractCandidatesFromRecord(record) {
    const candidates = [];
    const seen = new WeakSet();

    function walk(val, path, depth) {
      if (val === null || val === undefined || depth > MAX_SCAN_DEPTH) return;

      if (typeof val === 'string') {
        if (val.startsWith('data:')) {
          const meta = parseDataUriMeta(val);
          if (meta) {
            candidates.push({
              kind: 'datauri',
              path: path.slice(),
              size: meta.estSize,
              declaredMime: meta.mime,
              fileName: null,
              tempRef: val.slice(0, meta.headerLen + 320),
            });
          }
          return;
        }
        const b64 = parseKnownBase64(val);
        if (b64) {
          candidates.push({
            kind: 'base64',
            path: path.slice(),
            size: b64.estSize,
            declaredMime: b64.sniff.mime,
            sniffed: b64.sniff,
            fileName: null,
          });
        }
        return;
      }

      if (typeof val !== 'object') return;

      if (isBlobLike(val)) {
        candidates.push({
          kind: 'blob',
          path: path.slice(),
          size: val.size,
          declaredMime: val.type || '',
          fileName: isFileLike(val) ? val.name : null,
          tempBlob: val, // cleared right after async magic sniff!
        });
        return;
      }

      if (isArrayBufferLike(val)) {
        const u8Head = new Uint8Array(val, 0, Math.min(SNIFF_BYTES, val.byteLength));
        const sniff = sniffMagic(u8Head, val.byteLength);
        let zipProbe = null;
        if (sniff && sniff.isZip) {
          zipProbe = getZipProbeStringFromBuffer(val, 0, val.byteLength);
        }
        candidates.push({
          kind: 'arraybuffer',
          path: path.slice(),
          size: val.byteLength,
          declaredMime: '',
          sniffed: zipProbe ? refineZipType(zipProbe) || sniff : sniff,
          fileName: null,
        });
        return;
      }

      if (isTypedView(val)) {
        const headLen = Math.min(SNIFF_BYTES, val.byteLength);
        const u8Head = new Uint8Array(val.buffer, val.byteOffset, headLen);
        const sniff = sniffMagic(u8Head, val.byteLength);
        let zipProbe = null;
        if (sniff && sniff.isZip) {
          zipProbe = getZipProbeStringFromBuffer(val.buffer, val.byteOffset, val.byteLength);
        }
        candidates.push({
          kind: 'typedarray',
          path: path.slice(),
          size: val.byteLength,
          declaredMime: '',
          sniffed: zipProbe ? refineZipType(zipProbe) || sniff : sniff,
          fileName: null,
        });
        return;
      }

      if (seen.has(val)) return;
      seen.add(val);

      if (isNodeBufferJson(val)) {
        const head = Uint8Array.from(val.data.slice(0, Math.min(SNIFF_BYTES, val.data.length)));
        const sniff = sniffMagic(head, val.data.length);
        let zipProbe = null;
        if (sniff && sniff.isZip) {
          const pHead = latin1Decoder.decode(Uint8Array.from(val.data.slice(0, Math.min(8192, val.data.length))));
          const tailStart = Math.max(0, val.data.length - 65536);
          const pTail = tailStart > 8192 ? latin1Decoder.decode(Uint8Array.from(val.data.slice(tailStart))) : '';
          zipProbe = pHead + pTail;
        }
        candidates.push({
          kind: 'bufferjson',
          path: path.slice(),
          size: val.data.length,
          declaredMime: '',
          sniffed: zipProbe ? refineZipType(zipProbe) || sniff : sniff,
          fileName: null,
        });
        return;
      }

      if (Array.isArray(val)) {
        // Avoid walking huge arrays of plain numbers.
        if (val.length > 64 && typeof val[0] === 'number' && typeof val[1] === 'number') return;
        for (let i = 0; i < val.length; i++) {
          path.push({ t: 'i', v: i });
          walk(val[i], path, depth + 1);
          path.pop();
        }
        return;
      }

      if (tagOf(val) === '[object Map]') {
        for (const [mk, mv] of val.entries()) {
          path.push({ t: 'm', v: mk });
          walk(mv, path, depth + 1);
          path.pop();
        }
        return;
      }

      if (tagOf(val) === '[object Set]') {
        let idx = 0;
        for (const sv of val.values()) {
          path.push({ t: 's', v: idx++ });
          walk(sv, path, depth + 1);
          path.pop();
        }
        return;
      }

      const keys = Object.keys(val);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        let child;
        try { child = val[k]; } catch { continue; }
        path.push({ t: 'k', v: k });
        walk(child, path, depth + 1);
        path.pop();
      }
    }

    walk(record, [], 0);
    return candidates;
  }

  function getZipProbeStringFromBuffer(buf, byteOffset, byteLength) {
    const headLen = Math.min(8192, byteLength);
    const headStr = latin1Decoder.decode(new Uint8Array(buf, byteOffset, headLen));
    let tailStr = '';
    if (byteLength > 8192) {
      const tailLen = Math.min(65536, byteLength);
      tailStr = latin1Decoder.decode(new Uint8Array(buf, byteOffset + (byteLength - tailLen), tailLen));
    }
    return headStr + tailStr;
  }

  async function sniffBlobCandidate(blob) {
    try {
      const headBuf = await blob.slice(0, Math.min(SNIFF_BYTES, blob.size)).arrayBuffer();
      const sniff = sniffMagic(new Uint8Array(headBuf), blob.size);
      if (sniff && sniff.isZip) {
        const headZip = latin1Decoder.decode(await blob.slice(0, Math.min(8192, blob.size)).arrayBuffer());
        let tailZip = '';
        if (blob.size > 8192) {
          tailZip = latin1Decoder.decode(await blob.slice(Math.max(0, blob.size - 65536), blob.size).arrayBuffer());
        }
        return refineZipType(headZip + tailZip) || sniff;
      }
      return sniff;
    } catch {
      return null;
    }
  }

  function resolveValueAtPath(root, path) {
    let cur = root;
    for (let i = 0; i < path.length; i++) {
      if (cur === null || cur === undefined) return undefined;
      const seg = path[i];
      if (seg.t === 'k' || seg.t === 'i') cur = cur[seg.v];
      else if (seg.t === 'm' && tagOf(cur) === '[object Map]') cur = cur.get(seg.v);
      else if (seg.t === 's' && tagOf(cur) === '[object Set]') cur = Array.from(cur.values())[seg.v];
      else return undefined;
    }
    return cur;
  }

  async function fetchItemBlob(item) {
    const db = await openDbReadOnly(item.dbName);
    try {
      const record = await new Promise((resolve, reject) => {
        const tx = db.transaction(item.storeName, 'readonly');
        const req = tx.objectStore(item.storeName).get(item.primaryKey);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('Record fetch failed'));
      });
      if (record === undefined) throw new Error('Record no longer exists');

      if (item.kind === 'record-json') {
        const json = JSON.stringify(record, exportableJsonReplacer(new WeakSet()), 2);
        return new Blob([json], { type: 'application/json' });
      }

      const target = resolveValueAtPath(record, item.path);
      if (target === undefined || target === null) throw new Error(`Payload missing at ${formatPath(item.path)}`);

      if (isBlobLike(target)) {
        if (target.type === item.mime || !item.mime) return target;
        return new Blob([target], { type: item.mime });
      }
      if (isArrayBufferLike(target)) {
        return new Blob([target], { type: item.mime });
      }
      if (isTypedView(target)) {
        return new Blob([target.buffer.slice(target.byteOffset, target.byteOffset + target.byteLength)], { type: item.mime });
      }
      if (isNodeBufferJson(target)) {
        return new Blob([Uint8Array.from(target.data)], { type: item.mime });
      }
      if (item.kind === 'datauri' && typeof target === 'string') {
        const blob = decodeDataUriToBlob(target);
        if (!blob) throw new Error('Invalid data URI');
        return blob;
      }
      if (item.kind === 'base64' && typeof target === 'string') {
        return decodeBase64ToBlob(target, item.mime);
      }
      throw new Error(`Unsupported value type at ${formatPath(item.path)}`);
    } finally {
      db.close();
    }
  }

  async function fetchRawRecord(dbName, storeName, primaryKey) {
    const db = await openDbReadOnly(dbName);
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).get(primaryKey);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('Failed to fetch record'));
      });
    } finally {
      db.close();
    }
  }

  async function scanStorePage(dbName, storeName, opts = {}) {
    const limit = opts.limit ?? DEFAULT_PAGE_SIZE;
    const afterKey = opts.afterKey;
    const startIndex = opts.startIndex ?? 0;

    const db = await openDbReadOnly(dbName);
    const items = [];
    const blobQueue = [];
    let lastKey = undefined;
    let hasMore = false;
    let recordsScanned = 0;

    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(storeName, 'readonly');
        const store = tx.objectStore(storeName);
        const range = afterKey !== undefined ? IDBKeyRange.lowerBound(afterKey, true) : null;
        const req = store.openCursor(range);
        req.onerror = () => reject(req.error || new Error(`Cursor error on ${storeName}`));
        req.onsuccess = () => {
          const cursor = req.result;
          if (!cursor) return resolve();
          if (recordsScanned >= limit) {
            hasMore = true;
            return resolve();
          }
          const key = cursor.primaryKey;
          const val = cursor.value;
          lastKey = key;
          const recIdx = startIndex + recordsScanned;
          recordsScanned++;

          const candidates = extractCandidatesFromRecord(val);
          if (candidates.length === 0) {
            // Expose non-binary record as optional Raw JSON item
            const approxJsonLen = estimateApproxSize(val);
            const jsonName = deriveFilename(val, key, [], storeName, recIdx, null, 'json');
            items.push({
              uid: `${dbName}\0${storeName}\0${recIdx}\0raw`,
              dbName,
              storeName,
              primaryKey: key,
              keyDisplay: formatKey(key),
              path: [],
              pathDisplay: '(raw record)',
              kind: 'record-json',
              size: approxJsonLen,
              mime: 'application/json',
              ext: 'json',
              category: 'record-json',
              filename: jsonName,
              hasFiles: false,
            });
          } else {
            for (let c = 0; c < candidates.length; c++) {
              const cand = candidates[c];
              let sniffed = cand.sniffed || null;
              const info = resolveFileInfo(cand.declaredMime, sniffed, cand.fileName);
              const fname = deriveFilename(val, key, cand.path, storeName, recIdx, cand.tempBlob || null, info.ext);
              const item = {
                uid: `${dbName}\0${storeName}\0${recIdx}\0${c}`,
                dbName,
                storeName,
                primaryKey: key,
                keyDisplay: formatKey(key),
                path: cand.path,
                pathDisplay: formatPath(cand.path),
                kind: cand.kind,
                size: cand.size,
                mime: info.mime,
                ext: info.ext,
                category: info.category,
                filename: fname,
                declaredMime: cand.declaredMime || '',
                origFileName: cand.fileName || '',
                hasFiles: true,
              };
              items.push(item);
              if (cand.tempBlob) {
                blobQueue.push({ item, blob: cand.tempBlob, valHint: null });
              }
              if (cand.tempRef) {
                // Decode only prefix asynchronously after tx finishes? Sync here is fine.
                try {
                  const m = DATA_URI_RE.exec(cand.tempRef);
                  if (m && m[3]) {
                    const chunk = cand.tempRef.slice(m[0].length).replace(/\s+/g, '');
                    const aligned = Math.floor(chunk.length / 4) * 4;
                    if (aligned >= 8) {
                      const bin = atob(chunk.slice(0, aligned));
                      const u8 = new Uint8Array(bin.length);
                      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
                      const dSniff = sniffMagic(u8, cand.size);
                      if (dSniff) {
                        const refined = resolveFileInfo(cand.declaredMime, dSniff, null);
                        item.mime = refined.mime;
                        item.ext = refined.ext;
                        item.category = refined.category;
                        item.filename = sanitizeFilename(item.filename, refined.ext, `${storeName}-${recIdx}`);
                      }
                    }
                  }
                } catch { /* keep declared mime */ }
              }
            }
          }
          cursor.continue();
        };
      });
    } finally {
      db.close();
    }

    // Async blob magic-byte sniffing OUTSIDE the IDB transaction (prevents TransactionInactiveError!)
    for (let i = 0; i < blobQueue.length; i++) {
      const entry = blobQueue[i];
      const sniffed = await sniffBlobCandidate(entry.blob);
      if (sniffed) {
        const refined = resolveFileInfo(entry.item.declaredMime, sniffed, entry.item.origFileName);
        if (refined.mime !== entry.item.mime || refined.ext !== entry.item.ext) {
          entry.item.mime = refined.mime;
          entry.item.ext = refined.ext;
          entry.item.category = refined.category;
          entry.item.filename = sanitizeFilename(entry.item.filename, refined.ext, `${entry.item.storeName}-${i}`);
        }
      }
      entry.blob = null; // Release reference immediately
    }
    blobQueue.length = 0;

    return { items, lastKey, hasMore, recordsScanned };
  }

  function estimateApproxSize(val) {
    try {
      const s = safeStringify(val, { maxStr: 1000, maxArr: 50, maxDepth: 4 });
      return textEncoder.encode(s).byteLength;
    } catch {
      return 0;
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Pure-JS ZIP Writer (STORE method, zero dependencies, Blob-friendly)
  // ---------------------------------------------------------------------------
  const CRC32_TABLE = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    CRC32_TABLE[i] = c >>> 0;
  }

  function crc32Update(crc, u8) {
    let c = crc ^ 0xFFFFFFFF;
    for (let i = 0; i < u8.length; i++) {
      c = CRC32_TABLE[(c ^ u8[i]) & 0xFF] ^ (c >>> 8);
    }
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  async function computeBlobCrc32(blob) {
    const CHUNK = 4 * 1024 * 1024;
    let crc = 0;
    for (let off = 0; off < blob.size; off += CHUNK) {
      const buf = await blob.slice(off, Math.min(off + CHUNK, blob.size)).arrayBuffer();
      crc = crc32Update(crc, new Uint8Array(buf));
    }
    return crc >>> 0;
  }

  function dosDateTime(date = new Date()) {
    const yr = Math.max(1980, date.getFullYear()) - 1980;
    const dosDate = (yr << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
    const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
    return { dosDate, dosTime };
  }

  class ZipBuilder {
    constructor() {
      this.parts = [];
      this.cdParts = [];
      this.offset = 0;
      this.count = 0;
      this.cdSize = 0;
    }

    async addBlob(zipPath, blob) {
      if (this.count >= MAX_ZIP_ENTRIES) {
        throw new Error('ZIP entry limit (65,535) reached. Switch output mode to "Save to Folder".');
      }
      const cleanPath = zipPath
        .split('/')
        .map((s) => sanitizeSegment(s, 'item', 120))
        .filter((s) => s && s !== '.' && s !== '..')
        .join('/');
      const nameBytes = textEncoder.encode(cleanPath);
      const size = blob.size;
      const estimatedEnd = this.offset + 30 + nameBytes.length + size + 46 + nameBytes.length + 22;
      if (estimatedEnd > MAX_ZIP_BYTES) {
        throw new Error('Archive exceeds 4 GB ZIP32 limit. Switch output mode to "Save to Folder".');
      }

      const crc = await computeBlobCrc32(blob);
      const { dosDate, dosTime } = dosDateTime();

      // Local File Header (30 bytes)
      const lfh = new Uint8Array(30);
      const lv = new DataView(lfh.buffer);
      lv.setUint32(0, 0x04034B50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true); // UTF-8 flag
      lv.setUint16(8, 0, true);      // STORE (no compression)
      lv.setUint16(10, dosTime, true);
      lv.setUint16(12, dosDate, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, size, true);
      lv.setUint32(22, size, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);

      // Central Directory Header (46 bytes)
      const cdh = new Uint8Array(46);
      const cv = new DataView(cdh.buffer);
      cv.setUint32(0, 0x02014B50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, dosTime, true);
      cv.setUint16(14, dosDate, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, size, true);
      cv.setUint32(24, size, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, this.offset, true);

      this.parts.push(lfh, nameBytes, blob);
      this.offset += 30 + nameBytes.length + size;
      this.cdParts.push(cdh, nameBytes);
      this.cdSize += 46 + nameBytes.length;
      this.count++;
    }

    build() {
      const eocd = new Uint8Array(22);
      const ev = new DataView(eocd.buffer);
      ev.setUint32(0, 0x06054B50, true);
      ev.setUint16(4, 0, true);
      ev.setUint16(6, 0, true);
      ev.setUint16(8, this.count, true);
      ev.setUint16(10, this.count, true);
      ev.setUint32(12, this.cdSize, true);
      ev.setUint32(16, this.offset, true);
      ev.setUint16(20, 0, true);
      return new Blob([...this.parts, ...this.cdParts, eocd], { type: 'application/zip' });
    }
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // ---------------------------------------------------------------------------
  // 6. Shadow DOM UI Styles (Chrome DevTools Dark Theme)
  // ---------------------------------------------------------------------------
  const CSS = `
    :host {
      all: initial;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #e8eaed;
      font-size: 13px;
      line-height: 1.4;
    }
    *, *::before, *::after { box-sizing: border-box; }

    .backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.45);
      z-index: 2147483646;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .backdrop.hidden { display: none; }

    .win {
      width: min(1240px, 96vw);
      height: min(820px, 92vh);
      background: #202124;
      border: 1px solid #3c4043;
      border-radius: 10px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, 0.65);
      display: flex;
      flex-direction: column;
      overflow: hidden;
      min-width: 680px;
      min-height: 440px;
    }
    .win.maximized {
      width: 100vw;
      height: 100vh;
      border-radius: 0;
      border: none;
    }

    .titlebar {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 9px 14px;
      background: #292a2d;
      border-bottom: 1px solid #3c4043;
      user-select: none;
      flex-shrink: 0;
    }
    .titlebar-dot {
      width: 10px; height: 10px; border-radius: 50%;
      background: #8ab4f8;
      box-shadow: 0 0 8px rgba(138, 180, 248, 0.6);
    }
    .title-text { font-weight: 600; font-size: 13px; color: #e8eaed; }
    .origin-pill {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      color: #9aa0a6;
      background: #202124;
      border: 1px solid #3c4043;
      padding: 2px 8px;
      border-radius: 999px;
      max-width: 340px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .readonly-pill {
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #81c995;
      background: rgba(129, 201, 149, 0.12);
      border: 1px solid rgba(129, 201, 149, 0.35);
      padding: 1px 6px;
      border-radius: 4px;
    }
    .spacer { flex: 1; }
    .win-btn {
      background: transparent;
      border: none;
      color: #9aa0a6;
      width: 28px; height: 24px;
      border-radius: 5px;
      cursor: pointer;
      display: grid;
      place-items: center;
      font-size: 14px;
    }
    .win-btn:hover { background: #3c4043; color: #e8eaed; }
    .win-btn.close:hover { background: #c5221f; color: #fff; }

    .body {
      flex: 1;
      display: flex;
      min-height: 0;
    }

    /* Sidebar */
    .sidebar {
      width: 255px;
      min-width: 200px;
      max-width: 340px;
      background: #242528;
      border-right: 1px solid #3c4043;
      display: flex;
      flex-direction: column;
      flex-shrink: 0;
    }
    .sidebar-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 9px 10px;
      border-bottom: 1px solid #3c4043;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #9aa0a6;
    }
    .manual-open {
      display: flex;
      gap: 4px;
      padding: 8px;
      border-bottom: 1px solid #3c4043;
    }
    .tree {
      flex: 1;
      overflow-y: auto;
      padding: 6px;
    }
    .db-node { margin-bottom: 4px; }
    .db-row {
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 5px 7px;
      border-radius: 5px;
      cursor: pointer;
      font-weight: 500;
      color: #e8eaed;
    }
    .db-row:hover { background: #303134; }
    .db-row.active-db { background: rgba(138, 180, 248, 0.14); color: #8ab4f8; }
    .db-caret { font-size: 10px; width: 12px; color: #9aa0a6; flex-shrink: 0; }
    .db-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .db-ver { font-size: 10px; color: #9aa0a6; font-family: monospace; }
    .store-list { margin-left: 16px; margin-top: 2px; border-left: 1px solid #3c4043; padding-left: 6px; }
    .store-row {
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 4px 7px;
      border-radius: 5px;
      cursor: pointer;
      color: #bdc1c6;
      font-size: 12px;
      margin-bottom: 1px;
    }
    .store-row:hover { background: #303134; color: #e8eaed; }
    .store-row.active { background: #1a73e8; color: #fff; font-weight: 500; }
    .store-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .store-count {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 10px;
      opacity: 0.8;
      background: rgba(255,255,255,0.08);
      padding: 0 5px;
      border-radius: 999px;
    }
    .sidebar-foot {
      padding: 8px;
      border-top: 1px solid #3c4043;
      display: flex;
      flex-direction: column;
      gap: 5px;
    }

    /* Main Pane */
    .main {
      flex: 1;
      display: flex;
      flex-direction: column;
      min-width: 0;
      min-height: 0;
    }
    .toolbar {
      padding: 9px 12px;
      background: #292a2d;
      border-bottom: 1px solid #3c4043;
      display: flex;
      flex-direction: column;
      gap: 7px;
      flex-shrink: 0;
    }
    .toolbar-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .breadcrumb {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #8ab4f8;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 45%;
    }
    .stats {
      font-size: 11px;
      color: #9aa0a6;
    }
    .chips {
      display: flex;
      gap: 5px;
      flex-wrap: wrap;
      align-items: center;
    }
    .chip {
      border: 1px solid #3c4043;
      background: #202124;
      color: #bdc1c6;
      border-radius: 999px;
      padding: 2px 9px;
      font-size: 11px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .chip:hover { border-color: #5f6368; color: #e8eaed; }
    .chip.active { background: #8ab4f8; color: #202124; border-color: #8ab4f8; font-weight: 600; }
    .chip-n { opacity: 0.78; font-family: monospace; font-size: 10px; }

    /* Controls */
    input[type="text"], input[type="number"], select {
      background: #202124;
      color: #e8eaed;
      border: 1px solid #3c4043;
      border-radius: 5px;
      padding: 4px 8px;
      font-size: 12px;
      font-family: inherit;
      outline: none;
    }
    input[type="text"]:focus, input[type="number"]:focus, select:focus { border-color: #8ab4f8; }
    .search-input { flex: 1; min-width: 170px; max-width: 320px; }

    button {
      font-family: inherit;
      font-size: 12px;
      cursor: pointer;
      border-radius: 5px;
      border: 1px solid #3c4043;
      background: #303134;
      color: #e8eaed;
      padding: 4px 10px;
      transition: background 0.12s;
      white-space: nowrap;
    }
    button:hover:not(:disabled) { background: #3c4043; }
    button:disabled { opacity: 0.42; cursor: not-allowed; }
    button.primary { background: #8ab4f8; color: #202124; border-color: #8ab4f8; font-weight: 600; }
    button.primary:hover:not(:disabled) { background: #aecbfa; }
    button.accent { background: #81c995; color: #202124; border-color: #81c995; font-weight: 600; }
    button.accent:hover:not(:disabled) { background: #a8dab5; }
    button.danger { background: #c5221f; color: #fff; border-color: #c5221f; font-weight: 600; }
    button.danger:hover:not(:disabled) { background: #d93025; }
    button.ghost { background: transparent; border-color: transparent; color: #9aa0a6; padding: 3px 6px; }
    button.ghost:hover:not(:disabled) { background: #3c4043; color: #e8eaed; }
    button.sm { font-size: 11px; padding: 2px 7px; }

    /* Table */
    .table-wrap {
      flex: 1;
      overflow: auto;
      position: relative;
      background: #202124;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      table-layout: fixed;
    }
    thead th {
      position: sticky;
      top: 0;
      z-index: 2;
      background: #292a2d;
      border-bottom: 1px solid #3c4043;
      padding: 6px 8px;
      font-size: 11px;
      font-weight: 600;
      color: #9aa0a6;
      text-align: left;
      user-select: none;
    }
    tbody tr { border-bottom: 1px solid #2d2e30; }
    tbody tr:hover { background: #292a2d; }
    tbody tr.selected { background: rgba(138, 180, 248, 0.12); }
    td {
      padding: 5px 8px;
      font-size: 12px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      vertical-align: middle;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; color: #bdc1c6; }
    .badge {
      display: inline-block;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      padding: 1px 6px;
      border-radius: 4px;
      color: #202124;
      letter-spacing: 0.03em;
    }
    .fname-cell { color: #e8eaed; cursor: pointer; }
    .fname-cell:hover { color: #8ab4f8; text-decoration: underline; }
    .empty-state {
      padding: 48px 24px;
      text-align: center;
      color: #9aa0a6;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 10px;
    }
    .load-more-bar {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      padding: 10px;
      border-top: 1px solid #3c4043;
      background: #242528;
    }

    /* Footer / Action Bar */
    .footer {
      border-top: 1px solid #3c4043;
      background: #292a2d;
      padding: 8px 12px;
      display: flex;
      flex-direction: column;
      gap: 7px;
      flex-shrink: 0;
    }
    .footer-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }
    .opt-label {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 11px;
      color: #bdc1c6;
      cursor: pointer;
    }
    .progress-wrap {
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .progress-wrap.hidden { display: none; }
    .progress-track {
      flex: 1;
      height: 7px;
      background: #202124;
      border: 1px solid #3c4043;
      border-radius: 999px;
      overflow: hidden;
    }
    .progress-fill {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, #8ab4f8, #81c995);
      transition: width 0.15s ease;
    }
    .progress-text { font-size: 11px; color: #bdc1c6; min-width: 190px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

    /* Log Drawer */
    .log-box {
      max-height: 120px;
      overflow-y: auto;
      background: #171718;
      border: 1px solid #3c4043;
      border-radius: 5px;
      padding: 6px 8px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      line-height: 1.45;
    }
    .log-box.hidden { display: none; }
    .log-line { white-space: pre-wrap; word-break: break-all; }
    .log-info { color: #bdc1c6; }
    .log-ok { color: #81c995; }
    .log-warn { color: #fdd663; }
    .log-err { color: #f28b82; }

    /* Preview Modal */
    .modal-bg {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.72);
      z-index: 2147483647;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .modal-bg.hidden { display: none; }
    .modal {
      width: min(920px, 92vw);
      height: min(740px, 88vh);
      background: #202124;
      border: 1px solid #5f6368;
      border-radius: 10px;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      box-shadow: 0 24px 64px rgba(0,0,0,0.8);
    }
    .modal-head {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 14px;
      background: #292a2d;
      border-bottom: 1px solid #3c4043;
    }
    .modal-tabs {
      display: flex;
      gap: 4px;
      padding: 6px 14px;
      background: #242528;
      border-bottom: 1px solid #3c4043;
    }
    .modal-body {
      flex: 1;
      overflow: auto;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #171718;
      padding: 12px;
      min-height: 0;
    }
    .modal-body pre {
      width: 100%;
      height: 100%;
      margin: 0;
      padding: 12px;
      background: #171718;
      color: #e8eaed;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
      align-self: stretch;
    }
    .modal-body img { max-width: 100%; max-height: 100%; object-fit: contain; border-radius: 4px; }
    .modal-body video { max-width: 100%; max-height: 100%; background: #000; }
    .modal-body audio { width: min(520px, 90%); }
    .modal-body iframe { width: 100%; height: 100%; border: none; background: #fff; border-radius: 4px; }
    .modal-foot {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 9px 14px;
      background: #292a2d;
      border-top: 1px solid #3c4043;
    }

    /* Minimized Pill */
    .min-pill {
      position: fixed;
      bottom: 18px;
      right: 18px;
      z-index: 2147483647;
      background: #292a2d;
      border: 1px solid #8ab4f8;
      color: #e8eaed;
      padding: 8px 14px;
      border-radius: 999px;
      cursor: pointer;
      box-shadow: 0 8px 24px rgba(0,0,0,0.55);
      display: none;
      align-items: center;
      gap: 8px;
      font-size: 12px;
      font-weight: 600;
    }
    .min-pill.show { display: inline-flex; }
    .min-pill:hover { background: #3c4043; }
  `;

  // ---------------------------------------------------------------------------
  // 7. Application State & Controller
  // ---------------------------------------------------------------------------
  const supportsDirPicker = typeof window.showDirectoryPicker === 'function';

  const state = {
    dbs: [],
    expandedDbs: new Set(),
    activeDb: null,
    activeStore: null,
    items: [],
    selectedUids: new Set(),
    lastKey: undefined,
    hasMore: false,
    recordsScanned: 0,
    totalRecordsInStore: -1,
    scanning: false,
    exporting: false,
    cancelRequested: false,
    category: 'all',
    search: '',
    minSize: 0,
    sortBy: 'order',
    showRawJson: false,
    outputMode: supportsDirPicker ? 'folder' : 'zip',
    delayMs: 350,
    useSubfolders: true,
    includeJsonOnAll: false,
    logOpen: false,
    maximized: false,
    previewItem: null,
    previewTab: 'preview',
    previewObjectUrl: null,
  };

  // Mount Shadow DOM
  const host = el('div', { id: HOST_ID });
  const shadow = host.attachShadow({ mode: 'open' });
  const styleNode = document.createElement('style');
  styleNode.textContent = CSS;
  shadow.appendChild(styleNode);

  // Core Refs
  const logBox = el('div', { class: 'log-box hidden' });
  const progressWrap = el('div', { class: 'progress-wrap hidden' });
  const progressFill = el('div', { class: 'progress-fill' });
  const progressText = el('div', { class: 'progress-text', text: '' });
  const cancelBtn = el('button', {
    class: 'danger sm',
    text: 'Cancel',
    onclick: () => {
      state.cancelRequested = true;
      log('warn', 'Cancellation requested… finishing current item.');
    },
  });
  progressWrap.append(el('div', { class: 'progress-track' }, progressFill), progressText, cancelBtn);

  function log(level, msg) {
    const ts = new Date().toLocaleTimeString([], { hour12: false });
    const line = el('div', { class: `log-line log-${level}`, text: `[${ts}] ${msg}` });
    logBox.appendChild(line);
    while (logBox.childNodes.length > 300) logBox.removeChild(logBox.firstChild);
    logBox.scrollTop = logBox.scrollHeight;
  }

  function setProgress(done, total, label) {
    if (done === null) {
      progressWrap.classList.add('hidden');
      return;
    }
    progressWrap.classList.remove('hidden');
    const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
    progressFill.style.width = `${pct}%`;
    progressText.textContent = `${done}/${total} (${pct}%) — ${label}`;
  }

  function getFilteredItems() {
    const q = state.search.trim().toLowerCase();
    const list = state.items.filter((it) => {
      if (it.category === 'record-json' && !state.showRawJson && state.category !== 'record-json') return false;
      if (state.category !== 'all' && it.category !== state.category) return false;
      if (state.minSize > 0 && it.size < state.minSize) return false;
      if (q) {
        const hay = `${it.filename} ${it.keyDisplay} ${it.pathDisplay} ${it.mime} ${it.ext}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (state.sortBy === 'name-asc') list.sort((a, b) => a.filename.localeCompare(b.filename));
    else if (state.sortBy === 'name-desc') list.sort((a, b) => b.filename.localeCompare(a.filename));
    else if (state.sortBy === 'size-desc') list.sort((a, b) => b.size - a.size);
    else if (state.sortBy === 'size-asc') list.sort((a, b) => a.size - b.size);
    else if (state.sortBy === 'type') list.sort((a, b) => a.mime.localeCompare(b.mime) || a.filename.localeCompare(b.filename));
    return list;
  }

  function getCategoryCounts() {
    const counts = { all: 0 };
    for (const c of CATEGORIES) counts[c.id] = 0;
    for (const it of state.items) {
      counts[it.category] = (counts[it.category] || 0) + 1;
      if (it.category !== 'record-json' || state.showRawJson) counts.all++;
    }
    return counts;
  }

  // ---------------------------------------------------------------------------
  // 8. Export Engine (Folder / ZIP / Individual Downloads)
  // ---------------------------------------------------------------------------
  async function runExport(targets, opts = {}) {
    if (state.exporting) return;
    if (!targets.length) {
      log('warn', 'Nothing to extract.');
      state.logOpen = true;
      renderFooter();
      return;
    }

    // Grab directory handle IMMEDIATELY inside the user click gesture (before any awaits!)
    let rootDirHandle = null;
    if (state.outputMode === 'folder') {
      if (!supportsDirPicker) {
        log('warn', 'Folder picker unavailable in this context. Falling back to ZIP.');
        state.outputMode = 'zip';
      } else {
        try {
          rootDirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
        } catch (err) {
          if (err && err.name === 'AbortError') return;
          log('warn', `Folder picker failed (${err.message}). Falling back to ZIP.`);
          state.outputMode = 'zip';
        }
      }
    }

    state.exporting = true;
    state.cancelRequested = false;
    state.logOpen = true;
    renderFooter();
    setProgress(0, targets.length, 'Preparing…');

    const usedNames = new Set();
    const usedPerFolder = new Map();
    const zip = state.outputMode === 'zip' ? new ZipBuilder() : null;
    let saved = 0;
    let failed = 0;
    let totalBytes = 0;
    const dirCache = new Map();

    async function getSubDir(parts) {
      let cur = rootDirHandle;
      let key = '';
      for (const rawPart of parts) {
        const safe = sanitizeSegment(rawPart, 'folder', 80);
        key = key ? `${key}/${safe}` : safe;
        if (dirCache.has(key)) {
          cur = dirCache.get(key);
        } else {
          cur = await cur.getDirectoryHandle(safe, { create: true });
          dirCache.set(key, cur);
        }
      }
      return cur;
    }

    try {
      for (let i = 0; i < targets.length; i++) {
        if (state.cancelRequested) {
          log('warn', `Stopped at ${i}/${targets.length}.`);
          break;
        }
        const item = targets[i];
        setProgress(i, targets.length, item.filename);

        try {
          const blob = await fetchItemBlob(item);
          const subParts = state.useSubfolders && (state.outputMode === 'folder' || state.outputMode === 'zip')
            ? [item.dbName, item.storeName]
            : [];
          const folderKey = subParts.join('/') || '__root__';
          if (!usedPerFolder.has(folderKey)) usedPerFolder.set(folderKey, new Set());
          const uniqueName = makeUniqueName(
            item.filename,
            subParts.length ? usedPerFolder.get(folderKey) : usedNames
          );

          if (state.outputMode === 'folder' && rootDirHandle) {
            const dir = subParts.length ? await getSubDir(subParts) : rootDirHandle;
            const fh = await dir.getFileHandle(uniqueName, { create: true });
            const ws = await fh.createWritable();
            try {
              await ws.write(blob);
            } finally {
              await ws.close();
            }
          } else if (state.outputMode === 'zip' && zip) {
            const zipEntry = subParts.length ? `${subParts.join('/')}/${uniqueName}` : uniqueName;
            await zip.addBlob(zipEntry, blob);
          } else {
            triggerDownload(blob, uniqueName);
            if (i < targets.length - 1 && state.delayMs > 0) {
              await sleep(state.delayMs);
            }
          }

          saved++;
          totalBytes += blob.size;
          log('ok', `Saved ${uniqueName} (${formatBytes(blob.size)})`);
        } catch (err) {
          failed++;
          log('err', `Failed "${item.filename}" (${item.dbName}/${item.storeName} key=${item.keyDisplay}): ${err.message}`);
          if (state.outputMode === 'zip' && /ZIP32|limit/i.test(err.message)) {
            log('err', 'Aborting ZIP build due to archive limit.');
            break;
          }
        }
      }

      if (state.outputMode === 'zip' && zip && saved > 0) {
        setProgress(targets.length, targets.length, 'Finalizing ZIP archive…');
        const zipBlob = zip.build();
        const label = opts.zipLabel || sanitizeSegment(state.activeStore || state.activeDb || location.hostname, 'indexeddb', 60);
        const zipName = `${label}-${new Date().toISOString().slice(0, 10)}.zip`;
        triggerDownload(zipBlob, zipName);
        log('ok', `ZIP downloaded: ${zipName} (${formatBytes(zipBlob.size)})`);
      }

      setProgress(targets.length, targets.length, `Done: ${saved} saved, ${failed} failed (${formatBytes(totalBytes)})`);
      log('info', `Finished (${state.outputMode}): ${saved} saved, ${failed} failed, total ${formatBytes(totalBytes)}.`);
    } finally {
      state.exporting = false;
      state.cancelRequested = false;
      renderFooter();
    }
  }

  async function scanFullStore(dbName, storeName, includeRawJson) {
    const collected = [];
    let afterKey = undefined;
    let startIndex = 0;
    while (true) {
      if (state.cancelRequested) break;
      const page = await scanStorePage(dbName, storeName, { limit: 1000, afterKey, startIndex });
      for (const it of page.items) {
        if (it.category === 'record-json' && !includeRawJson) continue;
        collected.push(it);
      }
      startIndex += page.recordsScanned;
      if (!page.hasMore || page.recordsScanned === 0) break;
      afterKey = page.lastKey;
    }
    return collected;
  }

  async function exportWholeStore() {
    if (!state.activeDb || !state.activeStore || state.exporting) return;
    // Acquire folder handle synchronously on click gesture if folder mode!
    let preDirHandle = null;
    const mode = state.outputMode;
    if (mode === 'folder' && supportsDirPicker) {
      try {
        preDirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
      } catch (err) {
        if (err && err.name === 'AbortError') return;
        log('warn', `Folder picker unavailable (${err.message}); switching to ZIP.`);
        state.outputMode = 'zip';
      }
    }
    state.logOpen = true;
    renderFooter();
    setProgress(0, 1, `Scanning entire store "${state.activeStore}"…`);
    log('info', `Scanning all records in ${state.activeDb} / ${state.activeStore}…`);
    const allItems = await scanFullStore(state.activeDb, state.activeStore, state.includeJsonOnAll);
    log('info', `Found ${allItems.length} extractable item(s) in ${state.activeStore}.`);
    await runExportWithHandle(allItems, preDirHandle, {
      zipLabel: `${state.activeDb}-${state.activeStore}`,
    });
  }

  async function exportAllDatabases() {
    if (state.exporting || state.dbs.length === 0) return;
    let preDirHandle = null;
    if (state.outputMode === 'folder' && supportsDirPicker) {
      try {
        preDirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
      } catch (err) {
        if (err && err.name === 'AbortError') return;
        log('warn', `Folder picker unavailable (${err.message}); switching to ZIP.`);
        state.outputMode = 'zip';
      }
    }
    state.exporting = true;
    state.cancelRequested = false;
    state.logOpen = true;
    renderFooter();
    const collected = [];
    try {
      const storeJobs = [];
      for (const db of state.dbs) {
        for (const s of db.stores) storeJobs.push({ dbName: db.name, storeName: s.name });
      }
      for (let i = 0; i < storeJobs.length; i++) {
        if (state.cancelRequested) break;
        const job = storeJobs[i];
        setProgress(i, storeJobs.length, `Scanning ${job.dbName} / ${job.storeName}…`);
        try {
          const found = await scanFullStore(job.dbName, job.storeName, state.includeJsonOnAll);
          collected.push(...found);
          log('info', `Scanned ${job.dbName} / ${job.storeName}: ${found.length} item(s).`);
        } catch (err) {
          log('err', `Error scanning ${job.dbName} / ${job.storeName}: ${err.message}`);
        }
      }
    } finally {
      state.exporting = false;
    }
    if (state.cancelRequested || collected.length === 0) {
      const wasCancelled = state.cancelRequested;
      state.cancelRequested = false;
      setProgress(collected.length, collected.length, wasCancelled ? 'Cancelled' : 'No extractable files found');
      renderFooter();
      return;
    }
    await runExportWithHandle(collected, preDirHandle, { zipLabel: `${location.hostname || 'site'}-all-idb` });
  }

  // Internal helper so pre-acquired directory handles don't re-prompt.
  async function runExportWithHandle(targets, preDirHandle, opts = {}) {
    if (!preDirHandle) return runExport(targets, opts);
    state.exporting = true;
    state.cancelRequested = false;
    state.logOpen = true;
    renderFooter();
    setProgress(0, targets.length, 'Starting folder export…');
    const dirCache = new Map();
    const usedPerFolder = new Map();
    let saved = 0;
    let failed = 0;
    let totalBytes = 0;

    async function getSubDir(parts) {
      let cur = preDirHandle;
      let key = '';
      for (const rawPart of parts) {
        const safe = sanitizeSegment(rawPart, 'folder', 80);
        key = key ? `${key}/${safe}` : safe;
        if (dirCache.has(key)) cur = dirCache.get(key);
        else {
          cur = await cur.getDirectoryHandle(safe, { create: true });
          dirCache.set(key, cur);
        }
      }
      return cur;
    }

    try {
      for (let i = 0; i < targets.length; i++) {
        if (state.cancelRequested) {
          log('warn', `Stopped at ${i}/${targets.length}.`);
          break;
        }
        const item = targets[i];
        setProgress(i, targets.length, item.filename);
        try {
          const blob = await fetchItemBlob(item);
          const subParts = state.useSubfolders ? [item.dbName, item.storeName] : [];
          const fk = subParts.join('/') || '__root__';
          if (!usedPerFolder.has(fk)) usedPerFolder.set(fk, new Set());
          const uniqueName = makeUniqueName(item.filename, usedPerFolder.get(fk));
          const dir = subParts.length ? await getSubDir(subParts) : preDirHandle;
          const fh = await dir.getFileHandle(uniqueName, { create: true });
          const ws = await fh.createWritable();
          try { await ws.write(blob); } finally { await ws.close(); }
          saved++;
          totalBytes += blob.size;
          log('ok', `Saved ${subParts.length ? subParts.join('/') + '/' : ''}${uniqueName} (${formatBytes(blob.size)})`);
        } catch (err) {
          failed++;
          log('err', `Failed "${item.filename}": ${err.message}`);
        }
      }
      setProgress(targets.length, targets.length, `Done: ${saved} saved, ${failed} failed (${formatBytes(totalBytes)})`);
      log('info', `Finished (folder): ${saved} saved, ${failed} failed, total ${formatBytes(totalBytes)}.`);
    } finally {
      state.exporting = false;
      state.cancelRequested = false;
      renderFooter();
    }
  }

  // ---------------------------------------------------------------------------
  // 9. Database & Store Loading
  // ---------------------------------------------------------------------------
  let refreshSeq = 0;

  async function refreshDatabases() {
    const seq = ++refreshSeq;
    log('info', `Listing IndexedDB databases for ${location.origin}…`);
    try {
      const { supported, dbs } = await listDatabases();
      if (seq !== refreshSeq) return;
      if (!supported) {
        log('warn', 'indexedDB.databases() is not supported here. Enter a database name manually in the sidebar.');
      }

      // Immediately show discovered database names without waiting for store counts.
      state.dbs = dbs.map((d) => ({
        name: d.name,
        version: d.version ?? '?',
        stores: [],
        loading: true,
        error: null,
      }));
      if (dbs.length === 1 && state.expandedDbs.size === 0) {
        state.expandedDbs.add(dbs[0].name);
      }
      renderTree();
      renderFooter();

      let okCount = 0;
      await Promise.allSettled(
        dbs.map(async (d) => {
          try {
            const meta = await inspectDatabaseMeta(d.name);
            if (seq !== refreshSeq) return;
            const idx = state.dbs.findIndex((item) => item.name === d.name);
            if (idx >= 0) state.dbs[idx] = { ...meta, loading: false, error: null };
            okCount++;
          } catch (err) {
            if (seq !== refreshSeq) return;
            const idx = state.dbs.findIndex((item) => item.name === d.name);
            if (idx >= 0) state.dbs[idx] = { name: d.name, version: d.version ?? '?', stores: [], loading: false, error: err.message };
            log('err', `Could not inspect "${d.name}": ${err.message}`);
          }
          renderTree();
        })
      );
      if (seq !== refreshSeq) return;
      log('info', `Found ${okCount} database(s)${dbs.length > okCount ? ` (${dbs.length - okCount} failed to open)` : ''}.`);
    } catch (err) {
      if (seq !== refreshSeq) return;
      log('err', `Failed to list databases: ${err.message}`);
    }
    renderTree();
    renderFooter();
  }

  async function addManualDatabase(name) {
    const trimmed = name.trim();
    if (!trimmed) return;
    try {
      const meta = await inspectDatabaseMeta(trimmed);
      const idx = state.dbs.findIndex((d) => d.name === meta.name);
      if (idx >= 0) state.dbs[idx] = meta;
      else state.dbs.push(meta);
      state.expandedDbs.add(meta.name);
      log('ok', `Opened "${meta.name}" (${meta.stores.length} store(s)).`);
      renderTree();
      if (meta.stores.length > 0) await openStore(meta.name, meta.stores[0].name);
    } catch (err) {
      log('err', `Could not open "${trimmed}": ${err.message}`);
      state.logOpen = true;
      renderFooter();
    }
  }

  async function openStore(dbName, storeName, append = false) {
    if (state.scanning) return;
    state.scanning = true;
    const dbMeta = state.dbs.find((d) => d.name === dbName);
    const storeMeta = dbMeta?.stores.find((s) => s.name === storeName);

    if (!append) {
      state.activeDb = dbName;
      state.activeStore = storeName;
      state.items = [];
      state.selectedUids.clear();
      state.lastKey = undefined;
      state.hasMore = false;
      state.recordsScanned = 0;
      state.totalRecordsInStore = storeMeta ? storeMeta.count : -1;
      state.category = 'all';
    }
    renderTree();
    renderToolbar();
    renderTable();

    try {
      const page = await scanStorePage(dbName, storeName, {
        limit: DEFAULT_PAGE_SIZE,
        afterKey: append ? state.lastKey : undefined,
        startIndex: append ? state.recordsScanned : 0,
      });
      state.items.push(...page.items);
      state.lastKey = page.lastKey;
      state.hasMore = page.hasMore;
      state.recordsScanned += page.recordsScanned;
      const fileCount = state.items.filter((i) => i.category !== 'record-json').length;
      log('info', `Loaded ${state.recordsScanned} record(s) from ${dbName}/${storeName} (${fileCount} file(s) detected).`);
    } catch (err) {
      log('err', `Scan failed for ${dbName}/${storeName}: ${err.message}`);
      state.logOpen = true;
    } finally {
      state.scanning = false;
      renderToolbar();
      renderTable();
      renderFooter();
    }
  }

  // ---------------------------------------------------------------------------
  // 10. UI Rendering
  // ---------------------------------------------------------------------------
  const backdrop = el('div', { class: 'backdrop' });
  const win = el('div', { class: 'win' });
  const minPill = el('div', {
    class: 'min-pill',
    onclick: () => api.restore(),
  }, [el('span', { class: 'titlebar-dot' }), el('span', { text: 'IDB Extractor (Restore)' })]);

  const treeEl = el('div', { class: 'tree' });
  const toolbarEl = el('div', { class: 'toolbar' });
  const tableWrap = el('div', { class: 'table-wrap' });
  const footerEl = el('div', { class: 'footer' });

  // Title bar
  const titlebar = el('div', { class: 'titlebar' }, [
    el('div', { class: 'titlebar-dot' }),
    el('span', { class: 'title-text', text: 'IndexedDB File Extractor' }),
    el('span', { class: 'origin-pill', text: location.origin, title: location.origin }),
    el('span', { class: 'readonly-pill', text: 'Read-Only' }),
    el('div', { class: 'spacer' }),
    el('button', {
      class: 'win-btn',
      text: '–',
      title: 'Minimize to corner pill',
      onclick: () => {
        backdrop.classList.add('hidden');
        minPill.classList.add('show');
      },
    }),
    el('button', {
      class: 'win-btn',
      text: '□',
      title: 'Maximize / Restore',
      onclick: () => {
        state.maximized = !state.maximized;
        win.classList.toggle('maximized', state.maximized);
      },
    }),
    el('button', {
      class: 'win-btn close',
      text: '×',
      title: 'Close and clean up',
      onclick: () => api.destroy(),
    }),
  ]);

  // Sidebar
  const manualInput = el('input', {
    type: 'text',
    placeholder: 'Open DB by name…',
    style: { flex: '1', minWidth: '0' },
    onkeydown: (e) => {
      if (e.key === 'Enter') {
        addManualDatabase(manualInput.value);
        manualInput.value = '';
      }
    },
  });
  const sidebar = el('div', { class: 'sidebar' }, [
    el('div', { class: 'sidebar-head' }, [
      el('span', { text: 'Databases' }),
      el('button', { class: 'ghost sm', text: '↻ Refresh', onclick: refreshDatabases }),
    ]),
    el('div', { class: 'manual-open' }, [
      manualInput,
      el('button', {
        class: 'sm',
        text: 'Open',
        onclick: () => {
          addManualDatabase(manualInput.value);
          manualInput.value = '';
        },
      }),
    ]),
    treeEl,
    el('div', { class: 'sidebar-foot' }, [
      el('button', {
        class: 'accent',
        text: 'Extract Everything (All DBs)',
        title: 'Scan every database and object store on this origin and save all detected files',
        onclick: exportAllDatabases,
      }),
    ]),
  ]);

  const mainPane = el('div', { class: 'main' }, [toolbarEl, tableWrap, footerEl]);
  win.append(titlebar, el('div', { class: 'body' }, [sidebar, mainPane]));
  backdrop.appendChild(win);

  // Preview Modal
  const modalBg = el('div', {
    class: 'modal-bg hidden',
    onclick: (e) => { if (e.target === modalBg) closePreview(); },
  });
  const modal = el('div', { class: 'modal' });
  modalBg.appendChild(modal);

  shadow.append(backdrop, modalBg, minPill);
  document.documentElement.appendChild(host);

  function closePreview() {
    if (state.previewObjectUrl) {
      URL.revokeObjectURL(state.previewObjectUrl);
      state.previewObjectUrl = null;
    }
    state.previewItem = null;
    modalBg.classList.add('hidden');
    modal.replaceChildren();
  }

  async function openPreview(item, tab = 'preview') {
    if (state.previewObjectUrl) {
      URL.revokeObjectURL(state.previewObjectUrl);
      state.previewObjectUrl = null;
    }
    state.previewItem = item;
    state.previewTab = tab;
    modalBg.classList.remove('hidden');

    const head = el('div', { class: 'modal-head' }, [
      el('span', {
        class: 'badge',
        text: item.ext || item.category,
        style: { background: CATEGORY_COLORS[item.category] || '#9aa0a6' },
      }),
      el('span', { text: item.filename, style: { fontWeight: '600', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }),
      el('span', { class: 'mono', text: `${item.mime} · ${formatBytes(item.size)}` }),
      el('div', { class: 'spacer' }),
      el('button', { class: 'win-btn close', text: '×', onclick: closePreview }),
    ]);

    const tabs = el('div', { class: 'modal-tabs' }, [
      el('button', {
        class: state.previewTab === 'preview' ? 'primary sm' : 'sm',
        text: 'File Preview',
        onclick: () => openPreview(item, 'preview'),
      }),
      el('button', {
        class: state.previewTab === 'json' ? 'primary sm' : 'sm',
        text: 'Raw Record Structure',
        onclick: () => openPreview(item, 'json'),
      }),
    ]);

    const body = el('div', { class: 'modal-body' }, [el('span', { text: 'Loading…', style: { color: '#9aa0a6' } })]);
    const foot = el('div', { class: 'modal-foot' }, [
      el('span', { class: 'mono', text: `${item.dbName} / ${item.storeName} · key=${item.keyDisplay} · ${item.pathDisplay}`, style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }),
      el('div', { class: 'spacer' }),
      el('button', {
        class: 'sm',
        text: 'Save Record JSON',
        onclick: async () => {
          try {
            const raw = await fetchRawRecord(item.dbName, item.storeName, item.primaryKey);
            const json = JSON.stringify(raw, exportableJsonReplacer(new WeakSet()), 2);
            const name = sanitizeFilename(`${item.filename}.record`, 'json', 'record');
            triggerDownload(new Blob([json], { type: 'application/json' }), name);
            log('ok', `Saved ${name}`);
          } catch (err) {
            log('err', `Save JSON failed: ${err.message}`);
          }
        },
      }),
      el('button', {
        class: 'primary sm',
        text: 'Download File',
        onclick: async () => {
          try {
            const blob = await fetchItemBlob(item);
            triggerDownload(blob, item.filename);
            log('ok', `Downloaded ${item.filename} (${formatBytes(blob.size)})`);
          } catch (err) {
            log('err', `Download failed: ${err.message}`);
          }
        },
      }),
    ]);

    modal.replaceChildren(head, tabs, body, foot);

    try {
      if (state.previewTab === 'json') {
        const raw = await fetchRawRecord(item.dbName, item.storeName, item.primaryKey);
        if (state.previewItem !== item || state.previewTab !== 'json') return;
        body.replaceChildren(el('pre', { text: safeStringify(raw, { maxStr: 2000, maxArr: 200, maxDepth: 10 }) }));
        return;
      }

      const blob = await fetchItemBlob(item);
      if (state.previewItem !== item || state.previewTab !== 'preview') return;

      if (item.category === 'image') {
        const url = URL.createObjectURL(blob);
        state.previewObjectUrl = url;
        body.replaceChildren(el('img', { src: url, alt: item.filename }));
      } else if (item.category === 'video') {
        const url = URL.createObjectURL(blob);
        state.previewObjectUrl = url;
        body.replaceChildren(el('video', { src: url, controls: true }));
      } else if (item.category === 'audio') {
        const url = URL.createObjectURL(blob);
        state.previewObjectUrl = url;
        body.replaceChildren(el('audio', { src: url, controls: true }));
      } else if (item.category === 'pdf') {
        const url = URL.createObjectURL(blob);
        state.previewObjectUrl = url;
        body.replaceChildren(el('iframe', { src: url, title: item.filename }));
      } else if (item.category === 'text' || item.category === 'record-json' || item.mime === 'image/svg+xml') {
        const sliceText = await blob.slice(0, 65536).text();
        const suffix = blob.size > 65536 ? `\n\n… [Preview truncated at 64 KB of ${formatBytes(blob.size)}]` : '';
        body.replaceChildren(el('pre', { text: sliceText + suffix }));
      } else {
        const hexHead = new Uint8Array(await blob.slice(0, 256).arrayBuffer());
        const hexDump = Array.from(hexHead).map((b, i) =>
          `${b.toString(16).padStart(2, '0')}${(i + 1) % 16 === 0 ? '\n' : ' '}`
        ).join('');
        body.replaceChildren(el('pre', {
          text: `Binary file — no inline preview (${item.mime}, ${formatBytes(blob.size)}).\n\nFirst ${hexHead.length} bytes (hex):\n${hexDump}`,
        }));
      }
    } catch (err) {
      if (state.previewItem === item) {
        body.replaceChildren(el('span', { text: `Preview error: ${err.message}`, style: { color: '#f28b82' } }));
      }
    }
  }

  function renderTree() {
    treeEl.replaceChildren();
    if (state.dbs.length === 0) {
      treeEl.appendChild(el('div', {
        style: { padding: '16px 10px', color: '#9aa0a6', fontSize: '12px', textAlign: 'center' },
        text: 'No IndexedDB databases found on this origin. Use the box above to open one manually.',
      }));
      return;
    }

    for (const db of state.dbs) {
      const expanded = state.expandedDbs.has(db.name);
      const dbNode = el('div', { class: 'db-node' });
      const dbRow = el('div', {
        class: `db-row ${state.activeDb === db.name ? 'active-db' : ''}`,
        title: db.error ? `${db.name} — ${db.error}` : `${db.name} (v${db.version})`,
        onclick: () => {
          if (state.expandedDbs.has(db.name)) state.expandedDbs.delete(db.name);
          else state.expandedDbs.add(db.name);
          renderTree();
        },
      }, [
        el('span', { class: 'db-caret', text: expanded ? '▼' : '▶' }),
        el('span', { class: 'db-name', text: db.name }),
        el('span', { class: 'db-ver', text: db.loading ? '…' : db.error ? '!' : `v${db.version}` }),
      ]);
      dbNode.appendChild(dbRow);

      if (expanded) {
        const sList = el('div', { class: 'store-list' });
        if (db.loading) {
          sList.appendChild(el('div', { style: { fontSize: '11px', color: '#9aa0a6', padding: '3px 6px' }, text: '(loading stores…)' }));
        } else if (db.error) {
          sList.appendChild(el('div', { style: { fontSize: '11px', color: '#f28b82', padding: '3px 6px' }, text: `(error: ${db.error})` }));
        } else if (db.stores.length === 0) {
          sList.appendChild(el('div', { style: { fontSize: '11px', color: '#9aa0a6', padding: '3px 6px' }, text: '(no object stores)' }));
        } else {
          for (const s of db.stores) {
            const isActive = state.activeDb === db.name && state.activeStore === s.name;
            sList.appendChild(el('div', {
              class: `store-row ${isActive ? 'active' : ''}`,
              title: `${s.name} (${s.count >= 0 ? s.count + ' records' : 'count unknown'})`,
              onclick: () => openStore(db.name, s.name, false),
            }, [
              el('span', { class: 'store-name', text: s.name }),
              el('span', { class: 'store-count', text: s.count >= 0 ? String(s.count) : '?' }),
            ]));
          }
        }
        dbNode.appendChild(sList);
      }
      treeEl.appendChild(dbNode);
    }
  }

  function renderToolbar() {
    toolbarEl.replaceChildren();
    const counts = getCategoryCounts();
    const filtered = getFilteredItems();
    const totalBytes = filtered.reduce((sum, x) => sum + (x.size || 0), 0);

    const searchInput = el('input', {
      type: 'text',
      class: 'search-input',
      placeholder: 'Filter by filename, key, field path, or MIME…',
      value: state.search,
      oninput: (e) => {
        state.search = e.target.value;
        renderTable();
        renderFooter();
      },
    });

    const minSizeSel = el('select', {
      title: 'Minimum file size',
      onchange: (e) => {
        state.minSize = Number(e.target.value) || 0;
        renderToolbar();
        renderTable();
        renderFooter();
      },
    }, [
      { v: 0, l: 'Any size' },
      { v: 100, l: '> 100 B' },
      { v: 1024, l: '> 1 KB' },
      { v: 10240, l: '> 10 KB' },
      { v: 102400, l: '> 100 KB' },
      { v: 1048576, l: '> 1 MB' },
      { v: 10485760, l: '> 10 MB' },
    ].map((o) => el('option', { value: o.v, text: o.l, selected: state.minSize === o.v })));

    const sortSel = el('select', {
      title: 'Sort order',
      onchange: (e) => {
        state.sortBy = e.target.value;
        renderTable();
      },
    }, [
      { v: 'order', l: 'Sort: Store order' },
      { v: 'size-desc', l: 'Sort: Largest first' },
      { v: 'size-asc', l: 'Sort: Smallest first' },
      { v: 'name-asc', l: 'Sort: Name A→Z' },
      { v: 'name-desc', l: 'Sort: Name Z→A' },
      { v: 'type', l: 'Sort: MIME type' },
    ].map((o) => el('option', { value: o.v, text: o.l, selected: state.sortBy === o.v })));

    const row1 = el('div', { class: 'toolbar-row' }, [
      el('span', {
        class: 'breadcrumb',
        text: state.activeStore ? `${state.activeDb} / ${state.activeStore}` : 'Select a database store →',
      }),
      el('span', {
        class: 'stats',
        text: state.activeStore
          ? `${state.scanning ? 'Scanning… ' : ''}${filtered.length} shown · ${formatBytes(totalBytes)} · ${state.recordsScanned}/${state.totalRecordsInStore >= 0 ? state.totalRecordsInStore : '?'} records`
          : '',
      }),
      el('div', { class: 'spacer' }),
      searchInput,
      minSizeSel,
      sortSel,
    ]);

    const chips = el('div', { class: 'chips' });
    for (const c of CATEGORIES) {
      if (c.id === 'record-json' && !counts[c.id] && state.category !== 'record-json') continue;
      chips.appendChild(el('button', {
        class: `chip ${state.category === c.id ? 'active' : ''}`,
        onclick: () => {
          state.category = c.id;
          renderToolbar();
          renderTable();
          renderFooter();
        },
      }, [
        el('span', { text: c.label }),
        el('span', { class: 'chip-n', text: String(counts[c.id] || 0) }),
      ]));
    }
    chips.appendChild(el('div', { class: 'spacer' }));
    chips.appendChild(el('label', { class: 'opt-label' }, [
      el('input', {
        type: 'checkbox',
        checked: state.showRawJson,
        onchange: (e) => {
          state.showRawJson = e.target.checked;
          renderToolbar();
          renderTable();
          renderFooter();
        },
      }),
      el('span', { text: 'Show non-file records as JSON' }),
    ]));

    toolbarEl.append(row1, chips);
  }

  function renderTable() {
    tableWrap.replaceChildren();

    if (!state.activeStore) {
      tableWrap.appendChild(el('div', { class: 'empty-state' }, [
        el('div', { text: 'Choose a database and object store from the left panel.', style: { fontSize: '14px', color: '#e8eaed' } }),
        el('div', { text: 'Or click "Extract Everything (All DBs)" to scan every store on this site automatically.' }),
      ]));
      return;
    }

    if (state.scanning && state.items.length === 0) {
      tableWrap.appendChild(el('div', { class: 'empty-state' }, [
        el('div', { text: `Scanning "${state.activeDb} / ${state.activeStore}"…` }),
      ]));
      return;
    }

    const filtered = getFilteredItems();
    if (filtered.length === 0) {
      tableWrap.appendChild(el('div', { class: 'empty-state' }, [
        el('div', { text: state.items.length === 0 ? 'No records found in this object store.' : 'No items match the current filter.' }),
        state.hasMore
          ? el('button', { class: 'primary', text: `Scan next ${DEFAULT_PAGE_SIZE} records`, onclick: () => openStore(state.activeDb, state.activeStore, true) })
          : null,
      ]));
      return;
    }

    const allFilteredSelected = filtered.every((it) => state.selectedUids.has(it.uid));
    const someSelected = filtered.some((it) => state.selectedUids.has(it.uid));

    const masterCb = el('input', {
      type: 'checkbox',
      checked: allFilteredSelected,
      indeterminate: !allFilteredSelected && someSelected,
      title: 'Select / deselect all visible items',
      onchange: (e) => {
        if (e.target.checked) filtered.forEach((it) => state.selectedUids.add(it.uid));
        else filtered.forEach((it) => state.selectedUids.delete(it.uid));
        renderTable();
        renderFooter();
      },
    });

    const table = el('table');
    const colgroup = el('colgroup', {}, [
      el('col', { style: { width: '34px' } }),
      el('col', { style: { width: '74px' } }),
      el('col', { style: { width: '28%' } }),
      el('col', { style: { width: '22%' } }),
      el('col', { style: { width: '17%' } }),
      el('col', { style: { width: '82px' } }),
      el('col', { style: { width: '112px' } }),
    ]);
    const thead = el('thead', {}, el('tr', {}, [
      el('th', {}, masterCb),
      el('th', { text: 'Type' }),
      el('th', { text: 'Filename' }),
      el('th', { text: 'Key / Field' }),
      el('th', { text: 'MIME Type' }),
      el('th', { text: 'Size' }),
      el('th', { text: 'Actions' }),
    ]));

    const tbody = el('tbody');
    const MAX_RENDER = 1000;
    const displayRows = filtered.slice(0, MAX_RENDER);

    for (const item of displayRows) {
      const checked = state.selectedUids.has(item.uid);
      const tr = el('tr', { class: checked ? 'selected' : '' });
      tr.append(
        el('td', {}, el('input', {
          type: 'checkbox',
          checked,
          onchange: (e) => {
            if (e.target.checked) state.selectedUids.add(item.uid);
            else state.selectedUids.delete(item.uid);
            tr.classList.toggle('selected', e.target.checked);
            const allSel = filtered.every((it) => state.selectedUids.has(it.uid));
            const anySel = filtered.some((it) => state.selectedUids.has(it.uid));
            masterCb.checked = allSel;
            masterCb.indeterminate = !allSel && anySel;
            renderFooter();
          },
        })),
        el('td', {}, el('span', {
          class: 'badge',
          text: (item.ext || item.category).slice(0, 6),
          style: { background: CATEGORY_COLORS[item.category] || '#9aa0a6' },
        })),
        el('td', {
          class: 'fname-cell',
          text: item.filename,
          title: item.filename,
          onclick: () => openPreview(item, 'preview'),
        }),
        el('td', {
          class: 'mono',
          text: `${item.keyDisplay} · ${item.pathDisplay}`,
          title: `key: ${item.keyDisplay}\nfield: ${item.pathDisplay}`,
        }),
        el('td', { class: 'mono', text: item.mime, title: item.mime }),
        el('td', { class: 'mono', text: formatBytes(item.size) }),
        el('td', {}, [
          el('button', {
            class: 'sm',
            text: 'View',
            style: { marginRight: '4px' },
            onclick: () => openPreview(item, 'preview'),
          }),
          el('button', {
            class: 'sm primary',
            text: 'Save',
            onclick: async () => {
              try {
                const blob = await fetchItemBlob(item);
                triggerDownload(blob, item.filename);
                log('ok', `Downloaded ${item.filename} (${formatBytes(blob.size)})`);
              } catch (err) {
                log('err', `Save failed: ${err.message}`);
                state.logOpen = true;
                renderFooter();
              }
            },
          }),
        ])
      );
      tbody.appendChild(tr);
    }

    table.append(colgroup, thead, tbody);
    tableWrap.appendChild(table);

    if (filtered.length > MAX_RENDER) {
      tableWrap.appendChild(el('div', { class: 'load-more-bar' }, [
        el('span', { class: 'stats', text: `Showing first ${MAX_RENDER} of ${filtered.length} filtered rows. "Extract Filtered" still exports all ${filtered.length}.` }),
      ]));
    }
    if (state.hasMore) {
      tableWrap.appendChild(el('div', { class: 'load-more-bar' }, [
        el('span', { class: 'stats', text: `More records available (${state.recordsScanned}/${state.totalRecordsInStore >= 0 ? state.totalRecordsInStore : '?'} loaded).` }),
        el('button', {
          class: 'primary sm',
          text: state.scanning ? 'Loading…' : `Load Next ${DEFAULT_PAGE_SIZE} Records`,
          disabled: state.scanning,
          onclick: () => openStore(state.activeDb, state.activeStore, true),
        }),
        el('button', {
          class: 'sm',
          text: 'Load All Remaining',
          disabled: state.scanning,
          onclick: async () => {
            while (state.hasMore && !state.cancelRequested) {
              await openStore(state.activeDb, state.activeStore, true);
            }
          },
        }),
      ]));
    }
  }

  function renderFooter() {
    footerEl.replaceChildren();
    const filtered = getFilteredItems();
    const selectedItems = state.items.filter((it) => state.selectedUids.has(it.uid));
    const selBytes = selectedItems.reduce((s, x) => s + (x.size || 0), 0);

    const modeSel = el('select', {
      title: 'How extracted files should be saved',
      onchange: (e) => {
        state.outputMode = e.target.value;
        renderFooter();
      },
    }, [
      supportsDirPicker ? el('option', { value: 'folder', text: 'Output: Save to Folder (no popups)', selected: state.outputMode === 'folder' }) : null,
      el('option', { value: 'zip', text: 'Output: Single ZIP Archive', selected: state.outputMode === 'zip' }),
      el('option', { value: 'individual', text: 'Output: Individual Downloads', selected: state.outputMode === 'individual' }),
    ]);

    const delayInput = state.outputMode === 'individual'
      ? el('label', { class: 'opt-label', title: 'Delay between downloads so Chrome does not throttle' }, [
          el('span', { text: 'Delay (ms):' }),
          el('input', {
            type: 'number',
            min: '0',
            max: '5000',
            step: '50',
            value: state.delayMs,
            style: { width: '68px' },
            onchange: (e) => { state.delayMs = Math.max(0, Number(e.target.value) || 0); },
          }),
        ])
      : null;

    const subfolderToggle = (state.outputMode === 'folder' || state.outputMode === 'zip')
      ? el('label', { class: 'opt-label', title: 'Create DB/ObjectStore folders' }, [
          el('input', {
            type: 'checkbox',
            checked: state.useSubfolders,
            onchange: (e) => { state.useSubfolders = e.target.checked; },
          }),
          el('span', { text: 'DB/Store subfolders' }),
        ])
      : null;

    const jsonToggle = el('label', { class: 'opt-label', title: 'Also export non-file records as .json during "Extract Store" / "Extract All DBs"' }, [
      el('input', {
        type: 'checkbox',
        checked: state.includeJsonOnAll,
        onchange: (e) => { state.includeJsonOnAll = e.target.checked; },
      }),
      el('span', { text: 'Include raw JSON' }),
    ]);

    const row = el('div', { class: 'footer-row' }, [
      modeSel,
      delayInput,
      subfolderToggle,
      jsonToggle,
      el('div', { class: 'spacer' }),
      el('button', {
        class: 'sm ghost',
        text: state.logOpen ? 'Hide Log' : 'Show Log',
        onclick: () => {
          state.logOpen = !state.logOpen;
          logBox.classList.toggle('hidden', !state.logOpen);
          renderFooter();
        },
      }),
      el('button', {
        text: `Extract Selected (${selectedItems.length}${selectedItems.length ? ' · ' + formatBytes(selBytes) : ''})`,
        disabled: state.exporting || selectedItems.length === 0,
        onclick: () => runExport(selectedItems, { zipLabel: `${state.activeStore || 'selected'}-items` }),
      }),
      el('button', {
        class: 'primary',
        text: `Extract Filtered (${filtered.length})`,
        disabled: state.exporting || filtered.length === 0,
        onclick: () => runExport(filtered, { zipLabel: `${state.activeStore || 'filtered'}-${state.category}` }),
      }),
      el('button', {
        class: 'accent',
        text: 'Extract Store (All)',
        disabled: state.exporting || !state.activeStore,
        title: 'Scan every page of the current store and export all files',
        onclick: exportWholeStore,
      }),
    ]);

    logBox.classList.toggle('hidden', !state.logOpen);
    footerEl.append(progressWrap, row, logBox);
  }

  // Keyboard listener (Escape closes preview modal only, never nukes the workspace)
  const onKeyDown = (e) => {
    if (e.key === 'Escape' && state.previewItem) {
      e.stopPropagation();
      closePreview();
    }
  };
  document.addEventListener('keydown', onKeyDown, true);

  const api = {
    restore() {
      minPill.classList.remove('show');
      backdrop.classList.remove('hidden');
    },
    destroy() {
      state.cancelRequested = true;
      closePreview();
      document.removeEventListener('keydown', onKeyDown, true);
      host.remove();
      delete window[GLOBAL_KEY];
    },
  };
  window[GLOBAL_KEY] = api;

  // Boot
  renderTree();
  renderToolbar();
  renderTable();
  renderFooter();
  refreshDatabases();
})();
