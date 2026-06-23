import { useState, useRef, useCallback, useEffect } from "react";

const MAX_SIZE = 300 * 1024 * 1024; // 300 MB demo ceiling

/* ---------------------------------------------------------------
   Real, dependency-free ZIP / APK inspection.
   An .apk is a ZIP archive, so we read its End Of Central Directory
   record and walk the central directory to list what's really
   inside the file the person dropped — no fabricated data.
----------------------------------------------------------------*/

function u16(dv, o) {
  return dv.getUint16(o, true);
}
function u32(dv, o) {
  return dv.getUint32(o, true);
}

function formatBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const val = n / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function findEocd(dv) {
  const len = dv.byteLength;
  const back = Math.min(len, 65557); // 22-byte record + max 65535-byte comment
  const floor = Math.max(0, len - back);
  for (let i = len - 22; i >= floor; i--) {
    if (i >= 0 && u32(dv, i) === 0x06054b50) return i;
  }
  return -1;
}

function parseApk(buffer) {
  const dv = new DataView(buffer);
  const len = buffer.byteLength;
  const isZipMagic = len >= 4 && u32(dv, 0) === 0x04034b50;
  const eocd = findEocd(dv);
  if (eocd === -1) return { isZipMagic, eocdFound: false };

  const totalEntries = u16(dv, eocd + 10);
  const cdOffset = u32(dv, eocd + 16);
  const isZip64 = totalEntries === 0xffff || cdOffset === 0xffffffff;
  if (isZip64) return { isZipMagic, eocdFound: true, isZip64: true, totalEntries };

  const decoder = new TextDecoder("utf-8");
  const entries = [];
  let ptr = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (ptr + 46 > len || u32(dv, ptr) !== 0x02014b50) break;
    const compressedSize = u32(dv, ptr + 20);
    const uncompressedSize = u32(dv, ptr + 24);
    const nameLen = u16(dv, ptr + 28);
    const extraLen = u16(dv, ptr + 30);
    const commentLen = u16(dv, ptr + 32);
    const nameStart = ptr + 46;
    if (nameStart + nameLen > len) break;
    const name = decoder.decode(new Uint8Array(buffer, nameStart, nameLen));
    entries.push({ name, compressedSize, uncompressedSize });
    ptr = nameStart + nameLen + extraLen + commentLen;
  }
  return { isZipMagic, eocdFound: true, isZip64: false, totalEntries, entries, cdOffset };
}

function hasSigningBlock(buffer, cdOffset) {
  if (!cdOffset) return false;
  const windowSize = Math.min(cdOffset, 300000);
  const start = cdOffset - windowSize;
  const bytes = new Uint8Array(buffer, start, windowSize);
  const magic = new TextEncoder().encode("APK Sig Block 42");
  for (let i = 0; i <= bytes.length - magic.length; i++) {
    let match = true;
    for (let j = 0; j < magic.length; j++) {
      if (bytes[i + j] !== magic[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function analyzeEntries(entries) {
  const hasManifest = entries.some((e) => e.name === "AndroidManifest.xml");
  const dex = entries.filter((e) => /\.dex$/i.test(e.name));
  const arsc = entries.find((e) => e.name === "resources.arsc");
  const native = entries.filter((e) => e.name.startsWith("lib/"));
  const abis = Array.from(new Set(native.map((e) => e.name.split("/")[1]).filter(Boolean)));
  const signers = entries.filter((e) => e.name.startsWith("META-INF/") && /\.(rsa|dsa|ec|sf)$/i.test(e.name));
  const assets = entries.filter((e) => e.name.startsWith("assets/"));
  const res = entries.filter((e) => e.name.startsWith("res/"));

  const sum = (list) => list.reduce((s, e) => s + e.compressedSize, 0);
  const metaEntries = entries.filter((e) => e.name === "AndroidManifest.xml" || e.name.startsWith("META-INF/"));

  const cats = [
    { key: "dex", label: "Code (.dex)", color: "var(--c-dex)", size: sum(dex) },
    { key: "native", label: "Native libs", color: "var(--c-native)", size: sum(native) },
    { key: "res", label: "Resources", color: "var(--c-res)", size: sum(res) + (arsc ? arsc.compressedSize : 0) },
    { key: "assets", label: "Assets", color: "var(--c-assets)", size: sum(assets) },
    { key: "meta", label: "Manifest & signing", color: "var(--c-meta)", size: sum(metaEntries) },
  ];
  const knownTotal = cats.reduce((s, c) => s + c.size, 0);
  const total = sum(entries);
  cats.push({ key: "other", label: "Other", color: "var(--c-other)", size: Math.max(0, total - knownTotal) });

  return {
    hasManifest,
    dexCount: dex.length,
    hasArsc: !!arsc,
    abis,
    signerCount: signers.length,
    assetsCount: assets.length,
    resCount: res.length,
    categories: cats.filter((c) => c.size > 0),
    total,
    entryCount: entries.length,
  };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function randomSlug() {
  const chars = "abcdefghijkmnopqrstuvwxyz23456789";
  let s = "";
  for (let i = 0; i < 7; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}

/* ---------------------------------------------------------------
   Small inline icons
----------------------------------------------------------------*/

function HangarMark() {
  return (
    <svg className="hangar-mark" width="26" height="26" viewBox="0 0 26 26" fill="none" aria-hidden="true">
      <path d="M2 14 C2 7 7 3 13 3 C19 3 24 7 24 14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <rect className="door door-left" x="2" y="14" width="10" height="9" rx="1" stroke="currentColor" strokeWidth="2" />
      <rect className="door door-right" x="14" y="14" width="10" height="9" rx="1" stroke="currentColor" strokeWidth="2" />
    </svg>
  );
}

function CrateIcon({ size = 40, scanning = false }) {
  return (
    <span className={`crate ${scanning ? "is-scanning" : ""}`} style={{ width: size, height: size }} aria-hidden="true">
      <svg width="100%" height="100%" viewBox="0 0 40 40" fill="none">
        <path
          d="M20 4 L35 11 V29 L20 36 L5 29 V11 Z"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path d="M5 11 L20 18 L35 11" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
        <path d="M20 18 V36" stroke="currentColor" strokeWidth="2" />
      </svg>
      {scanning && <span className="scan-sweep" />}
    </span>
  );
}

function Chip({ ok, children }) {
  return <span className={`chip ${ok ? "chip-ok" : "chip-off"}`}>{children}</span>;
}

/* ---------------------------------------------------------------
   Main component
----------------------------------------------------------------*/

export default function ApkUploader() {
  const [phase, setPhase] = useState("idle"); // idle | processing | done | error
  const [logs, setLogs] = useState([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [fileMeta, setFileMeta] = useState(null);
  const [result, setResult] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [published, setPublished] = useState(false);
  const [shareSlug, setShareSlug] = useState("");
  const [copied, setCopied] = useState(false);
  const [barsReady, setBarsReady] = useState(false);

  const inputRef = useRef(null);
  const logIdRef = useRef(0);

  useEffect(() => {
    if (phase === "done") {
      const t = setTimeout(() => setBarsReady(true), 60);
      return () => clearTimeout(t);
    }
    setBarsReady(false);
    return undefined;
  }, [phase]);

  const pushLog = useCallback((text) => {
    const id = ++logIdRef.current;
    setLogs((prev) => [...prev, { id, text, state: "pending", detail: "" }]);
    return id;
  }, []);

  const resolveLog = useCallback((id, state, detail) => {
    setLogs((prev) => prev.map((l) => (l.id === id ? { ...l, state, detail: detail || "" } : l)));
  }, []);

  const reset = useCallback(() => {
    setPhase("idle");
    setLogs([]);
    setErrorMsg("");
    setFileMeta(null);
    setResult(null);
    setPublished(false);
    setPublishing(false);
    setShareSlug("");
    setCopied(false);
    if (inputRef.current) inputRef.current.value = "";
  }, []);

  const processFile = useCallback(
    async (file) => {
      setPublished(false);
      setShareSlug("");
      setCopied(false);

      if (!file.name.toLowerCase().endsWith(".apk")) {
        setPhase("error");
        setErrorMsg("Hangar only takes .apk files. Find your build and try again.");
        return;
      }
      if (file.size > MAX_SIZE) {
        setPhase("error");
        setErrorMsg(`That build is ${formatBytes(file.size)} — Hangar caps at ${formatBytes(MAX_SIZE)} here.`);
        return;
      }

      setPhase("processing");
      setLogs([]);
      setErrorMsg("");
      setFileMeta({ name: file.name, size: file.size, lastModified: file.lastModified });

      let id = pushLog("Reading container…");
      await delay(280);
      let buffer;
      try {
        buffer = await file.arrayBuffer();
      } catch (e) {
        resolveLog(id, "error", "could not read file");
        setPhase("error");
        setErrorMsg("Hangar couldn't read that file. It may have been moved or removed.");
        return;
      }
      resolveLog(id, "done", formatBytes(buffer.byteLength));

      id = pushLog("Checking the seal…");
      await delay(340);
      const parsed = parseApk(buffer);
      if (!parsed.isZipMagic || !parsed.eocdFound) {
        resolveLog(id, "error", "seal broken");
        setPhase("error");
        setErrorMsg("This file doesn't look like a real APK — the package seal is broken or missing.");
        return;
      }
      resolveLog(id, "done", "intact ZIP container");

      id = pushLog("Opening the manifest…");
      await delay(380);
      if (parsed.isZip64) {
        resolveLog(id, "warn", "large archive — entry list skipped");
        setResult({ parsed, info: null, signed: false });
        setPhase("done");
        return;
      }
      resolveLog(id, "done", `${parsed.totalEntries} items catalogued`);

      id = pushLog("Counting the cargo…");
      await delay(320);
      const info = analyzeEntries(parsed.entries || []);
      resolveLog(id, "done", `${info.categories.length} categories sized`);

      id = pushLog("Checking the signing block…");
      await delay(300);
      const signed = hasSigningBlock(buffer, parsed.cdOffset);
      resolveLog(id, signed ? "done" : "warn", signed ? "v2/v3 block found" : "none found");

      setResult({ parsed, info, signed });
      setPhase("done");
    },
    [pushLog, resolveLog]
  );

  const onInputChange = (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) processFile(file);
  };

  const onDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) processFile(file);
  };

  const onDragOver = (e) => {
    e.preventDefault();
    setDragOver(true);
  };

  const onDragLeave = () => setDragOver(false);

  const onKeyActivate = (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (inputRef.current) inputRef.current.click();
    }
  };

  const clearForTesters = async () => {
    setPublishing(true);
    await delay(550);
    setShareSlug(randomSlug());
    setPublishing(false);
    setPublished(true);
  };

  const copyLink = async () => {
    const link = `https://hangar.app/i/${shareSlug}`;
    try {
      await navigator.clipboard.writeText(link);
    } catch (e) {
      // clipboard may be unavailable in this context — fail quietly
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const statusLabel = { idle: "awaiting cargo", processing: "inspecting", done: "cleared", error: "rejected" }[phase];

  return (
    <div className="hangar-app">
      <style>{CSS}</style>
      <div className="bg-grid" aria-hidden="true" />
      <div className="shell">
        <header className="hdr">
          <div className="wordmark">
            <HangarMark />
            <span>Hangar</span>
          </div>
          <div className="hdr-status">
            <span className={`status-dot state-${phase}`} aria-hidden="true" />
            {statusLabel}
          </div>
        </header>

        <section className="hero">
          <p className="eyebrow">internal distribution · not the Play Store</p>
          <h1 className="headline">
            <span>Ship your</span>
            <span>build.</span>
          </h1>
          <p className="sub">
            Drop a .apk and Hangar opens the manifest, counts the cargo, and checks the seal before it ships to your
            testers.
          </p>
        </section>

        <section className="stage">
          {phase === "idle" ? (
            <div
              className={`dropzone ${dragOver ? "is-drag" : ""}`}
              role="button"
              tabIndex={0}
              aria-label="Upload an APK file. Press Enter to browse, or drag and drop a file here."
              onClick={() => inputRef.current && inputRef.current.click()}
              onKeyDown={onKeyActivate}
              onDrop={onDrop}
              onDragOver={onDragOver}
              onDragLeave={onDragLeave}
            >
              <input
                ref={inputRef}
                type="file"
                accept=".apk"
                tabIndex={-1}
                className="visually-hidden"
                onChange={onInputChange}
              />
              <svg className="dropzone-frame" viewBox="0 0 400 220" preserveAspectRatio="none" aria-hidden="true">
                <rect x="3" y="3" width="394" height="214" rx="14" vectorEffect="non-scaling-stroke" />
              </svg>
              <div className="dropzone-content">
                <CrateIcon size={42} />
                <p className="dz-title">Drop your .apk in the bay</p>
                <p className="dz-sub">or click to browse your files</p>
              </div>
            </div>
          ) : (
            <div className="filebar">
              <CrateIcon size={26} scanning={phase === "processing"} />
              <div className="filebar-text">
                <span className="filebar-name">{fileMeta ? fileMeta.name : ""}</span>
                <span className="filebar-meta">
                  {fileMeta ? formatBytes(fileMeta.size) : ""}
                  {fileMeta ? ` · ${new Date(fileMeta.lastModified).toLocaleDateString()}` : ""}
                </span>
              </div>
              <button type="button" className="btn-ghost" onClick={reset}>
                Drop another build
              </button>
            </div>
          )}

          {phase !== "idle" && (
            <div className="console">
              <div className="console-head">
                <span className="dot" />
                inspection log
              </div>
              <ul className="console-list" aria-live="polite">
                {logs.map((l) => (
                  <li key={l.id} className={`console-line state-${l.state}`}>
                    <span className="line-icon">
                      {l.state === "pending" && <span className="spinner" />}
                      {l.state === "done" && "✓"}
                      {l.state === "warn" && "!"}
                      {l.state === "error" && "✕"}
                    </span>
                    <span className="line-text">{l.text}</span>
                    {l.detail && <span className="line-detail">{l.detail}</span>}
                  </li>
                ))}
              </ul>
              {phase === "error" && <p className="error-msg">{errorMsg}</p>}
            </div>
          )}

          {phase === "done" && (
            <div className="results">
              <div className="results-grid">
                <div className="panel manifest-card">
                  <p className="card-eyebrow">Manifest</p>
                  <dl className="kv">
                    <div className="kv-row">
                      <dt>items</dt>
                      <dd>{result && result.parsed.isZip64 ? "—" : result ? result.parsed.totalEntries : "—"}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>seal</dt>
                      <dd className={result && result.signed ? "ok" : "warn-text"}>
                        {result && result.signed ? "v2/v3 signed" : "no v2/v3 block"}
                      </dd>
                    </div>
                  </dl>
                  {result && result.info ? (
                    <div className="chips">
                      <Chip ok={result.info.hasManifest}>AndroidManifest.xml</Chip>
                      <Chip ok={result.info.dexCount > 0}>
                        {result.info.dexCount} classes.dex
                      </Chip>
                      <Chip ok={result.info.hasArsc}>resources.arsc</Chip>
                      {result.info.abis.length > 0 && <Chip ok>{result.info.abis.join(", ")}</Chip>}
                      <Chip ok={result.info.signerCount > 0}>
                        {result.info.signerCount} signer{result.info.signerCount === 1 ? "" : "s"}
                      </Chip>
                    </div>
                  ) : (
                    <p className="muted">Entry list unavailable for this archive.</p>
                  )}
                </div>

                <div className="panel cargo-card">
                  <p className="card-eyebrow">Cargo breakdown</p>
                  {result && result.info && result.info.categories.length > 0 ? (
                    <>
                      <div className="bar">
                        {result.info.categories.map((c) => (
                          <span
                            key={c.key}
                            className="bar-seg"
                            style={{
                              width: barsReady ? `${((c.size / result.info.total) * 100).toFixed(2)}%` : "0%",
                              background: c.color,
                            }}
                          />
                        ))}
                      </div>
                      <ul className="legend">
                        {result.info.categories.map((c) => (
                          <li key={c.key}>
                            <span className="swatch" style={{ background: c.color }} />
                            {c.label}
                            <span className="legend-pct">{((c.size / result.info.total) * 100).toFixed(0)}%</span>
                          </li>
                        ))}
                      </ul>
                    </>
                  ) : (
                    <p className="muted">Nothing to size yet.</p>
                  )}
                </div>
              </div>

              <div className="publish-row">
                {!published ? (
                  <button type="button" className="btn-primary" disabled={publishing} onClick={clearForTesters}>
                    {publishing ? "Clearing…" : "Clear for testers"}
                  </button>
                ) : (
                  <div className="share">
                    <span className="share-badge">Cleared</span>
                    <code className="share-link">hangar.app/i/{shareSlug}</code>
                    <button type="button" className="btn-ghost" onClick={copyLink}>
                      {copied ? "Copied" : "Copy link"}
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        <footer className="ftr">
          Hangar inspects every build locally in your browser — nothing leaves this tab until you clear it for
          testers.
        </footer>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------
   Styles
----------------------------------------------------------------*/

const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');

.hangar-app {
  --bg: #0b1220;
  --panel: #121b2e;
  --panel-raised: #16213a;
  --grid-line: rgba(108,140,255,0.07);
  --border: rgba(234,240,255,0.09);
  --border-strong: rgba(234,240,255,0.18);
  --text: #eaf0ff;
  --text-dim: #8c99b8;
  --text-faint: #5c6a88;
  --amber: #f2a93b;
  --amber-dim: #b9822e;
  --teal: #4fd1ae;
  --danger: #ff6b6b;
  --c-dex: #f2a93b;
  --c-native: #6c8cff;
  --c-res: #4fd1ae;
  --c-assets: #b98eff;
  --c-meta: #ff8fa3;
  --c-other: #43507a;

  position: relative;
  min-height: 100vh;
  background: var(--bg);
  color: var(--text);
  font-family: 'IBM Plex Sans', system-ui, sans-serif;
  overflow-x: hidden;
}

.hangar-app * { box-sizing: border-box; }

.bg-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(var(--grid-line) 1px, transparent 1px),
    linear-gradient(90deg, var(--grid-line) 1px, transparent 1px);
  background-size: 40px 40px;
  animation: driftGrid 70s linear infinite;
  pointer-events: none;
}

@keyframes driftGrid {
  from { background-position: 0 0, 0 0; }
  to { background-position: 200px 400px, 200px 400px; }
}

.shell {
  position: relative;
  max-width: 760px;
  margin: 0 auto;
  padding: 40px 24px 64px;
}

.hdr {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 56px;
  animation: fadeSlideUp 0.6s ease both;
}

.wordmark {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 600;
  font-size: 18px;
  letter-spacing: 0.02em;
  color: var(--text);
}

.hangar-mark { color: var(--amber); flex-shrink: 0; }
.hangar-mark .door { transition: transform 0.3s ease; transform-origin: center; }
.wordmark:hover .door-left { transform: translateX(-2px); }
.wordmark:hover .door-right { transform: translateX(2px); }

.hdr-status {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  color: var(--text-dim);
  text-transform: lowercase;
}

.status-dot {
  width: 7px; height: 7px; border-radius: 50%;
  background: var(--text-faint);
  box-shadow: 0 0 0 0 transparent;
}
.status-dot.state-idle { background: var(--text-faint); }
.status-dot.state-processing { background: var(--amber); animation: pulseDot 1s ease-in-out infinite; }
.status-dot.state-done { background: var(--teal); }
.status-dot.state-error { background: var(--danger); }

@keyframes pulseDot {
  0%, 100% { box-shadow: 0 0 0 0 rgba(242,169,59,0.5); }
  50% { box-shadow: 0 0 0 4px rgba(242,169,59,0); }
}

.hero { margin-bottom: 40px; }

.eyebrow {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  color: var(--amber);
  letter-spacing: 0.04em;
  margin: 0 0 14px;
  animation: fadeSlideUp 0.6s ease 0.08s both;
}

.headline {
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 700;
  font-size: 52px;
  line-height: 1.04;
  letter-spacing: -0.01em;
  margin: 0 0 18px;
  display: flex;
  flex-direction: column;
}
.headline span:nth-child(1) { animation: fadeSlideUp 0.6s ease 0.16s both; }
.headline span:nth-child(2) { animation: fadeSlideUp 0.6s ease 0.26s both; color: var(--amber); }

.sub {
  font-size: 16px;
  line-height: 1.6;
  color: var(--text-dim);
  max-width: 480px;
  margin: 0;
  animation: fadeSlideUp 0.6s ease 0.36s both;
}

.stage { animation: fadeSlideUp 0.6s ease 0.46s both; }

@keyframes fadeSlideUp {
  from { opacity: 0; transform: translateY(10px); }
  to { opacity: 1; transform: translateY(0); }
}

/* Dropzone */

.dropzone {
  position: relative;
  height: 220px;
  border-radius: 14px;
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  background: var(--panel);
  transition: transform 0.2s ease, box-shadow 0.2s ease;
}
.dropzone:hover, .dropzone:focus-visible { transform: scale(1.005); }
.dropzone:focus-visible { outline: 2px solid var(--amber); outline-offset: 4px; }
.dropzone.is-drag {
  box-shadow: 0 0 0 1px rgba(242,169,59,0.4), 0 0 40px rgba(242,169,59,0.12);
}

.dropzone-frame {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  fill: none;
}
.dropzone-frame rect {
  stroke: var(--border-strong);
  stroke-width: 1.5;
  stroke-dasharray: 6 6;
  stroke-dashoffset: 1216;
  animation: drawFrame 1s ease forwards;
}
.dropzone.is-drag .dropzone-frame rect { stroke: var(--amber); }

@keyframes drawFrame {
  from { stroke-dashoffset: 1216; }
  to { stroke-dashoffset: 0; }
}

.dropzone-content {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  color: var(--text-dim);
}
.dropzone-content .crate { color: var(--amber); }

.dz-title {
  font-size: 16px;
  color: var(--text);
  margin: 4px 0 0;
  font-weight: 500;
}
.dz-sub {
  font-size: 13px;
  color: var(--text-faint);
  margin: 0;
}

.visually-hidden {
  position: absolute;
  width: 1px; height: 1px;
  padding: 0; margin: -1px;
  overflow: hidden;
  clip: rect(0,0,0,0);
  white-space: nowrap;
  border: 0;
}

/* File bar */

.filebar {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 16px 18px;
  background: var(--panel);
  border-radius: 12px;
  border: 1px solid var(--border);
}
.filebar .crate { color: var(--amber); flex-shrink: 0; }
.filebar-text { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.filebar-name {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 13px;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.filebar-meta { font-size: 12px; color: var(--text-faint); }

.crate { position: relative; display: inline-flex; overflow: hidden; border-radius: 4px; }
.crate.is-scanning .scan-sweep {
  position: absolute;
  left: 0; right: 0; height: 40%;
  background: linear-gradient(to bottom, transparent, rgba(242,169,59,0.55), transparent);
  animation: sweep 1.1s ease-in-out infinite;
}
@keyframes sweep {
  0% { top: -40%; }
  100% { top: 100%; }
}

/* Buttons */

.btn-ghost, .btn-primary {
  font-family: 'IBM Plex Sans', sans-serif;
  font-size: 13px;
  font-weight: 500;
  border-radius: 8px;
  cursor: pointer;
  white-space: nowrap;
  transition: transform 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
}
.btn-ghost {
  background: transparent;
  border: 1px solid var(--border-strong);
  color: var(--text-dim);
  padding: 9px 14px;
}
.btn-ghost:hover { color: var(--text); border-color: var(--text-dim); }
.btn-ghost:focus-visible { outline: 2px solid var(--amber); outline-offset: 2px; }

.btn-primary {
  background: var(--amber);
  border: none;
  color: #16130a;
  padding: 12px 20px;
  font-weight: 600;
}
.btn-primary:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 6px 18px rgba(242,169,59,0.25); }
.btn-primary:focus-visible { outline: 2px solid var(--amber); outline-offset: 3px; }
.btn-primary:disabled { opacity: 0.6; cursor: default; }

/* Console */

.console {
  margin-top: 18px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px 14px;
  animation: fadeSlideUp 0.4s ease both;
}
.console-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 11px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--text-faint);
  margin-bottom: 10px;
}
.console-head .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--text-faint); }

.console-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 7px; }
.console-line {
  display: flex;
  align-items: baseline;
  gap: 9px;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 13px;
  animation: fadeSlideUp 0.35s ease both;
}
.line-icon { width: 14px; flex-shrink: 0; text-align: center; color: var(--text-faint); }
.console-line.state-done .line-icon { color: var(--teal); }
.console-line.state-warn .line-icon { color: var(--amber); }
.console-line.state-error .line-icon { color: var(--danger); }
.line-text { color: var(--text-dim); }
.console-line.state-done .line-text, .console-line.state-warn .line-text { color: var(--text); }
.line-detail { color: var(--text-faint); font-size: 12px; }
.line-detail::before { content: "— "; }

.spinner {
  display: inline-block;
  width: 9px; height: 9px;
  border-radius: 50%;
  border: 1.5px solid var(--border-strong);
  border-top-color: var(--amber);
  animation: spin 0.7s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

.error-msg {
  margin: 12px 0 0;
  padding-top: 10px;
  border-top: 1px solid var(--border);
  font-size: 13px;
  color: var(--danger);
}

/* Results */

.results { margin-top: 18px; animation: fadeSlideUp 0.4s ease both; }
.results-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}
.panel {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px;
}
.card-eyebrow {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-faint);
  margin: 0 0 14px;
}

.kv { margin: 0 0 14px; }
.kv-row { display: flex; justify-content: space-between; padding: 5px 0; border-bottom: 1px dashed var(--border); font-size: 13px; }
.kv-row:last-child { border-bottom: none; }
.kv-row dt { color: var(--text-faint); font-family: 'IBM Plex Mono', monospace; }
.kv-row dd { margin: 0; font-family: 'IBM Plex Mono', monospace; color: var(--text); }
.kv-row dd.ok { color: var(--teal); }
.kv-row dd.warn-text { color: var(--amber); }

.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 11px;
  padding: 4px 9px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
}
.chip-ok { color: var(--teal); border-color: rgba(79,209,174,0.35); background: rgba(79,209,174,0.07); }
.chip-off { color: var(--text-faint); }

.bar {
  display: flex;
  height: 10px;
  border-radius: 6px;
  overflow: hidden;
  background: var(--panel-raised);
  margin-bottom: 14px;
}
.bar-seg { height: 100%; transition: width 0.7s cubic-bezier(0.2,0.7,0.2,1); }

.legend { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 7px; }
.legend li { display: flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--text-dim); }
.legend .swatch { width: 8px; height: 8px; border-radius: 2px; flex-shrink: 0; }
.legend-pct { margin-left: auto; font-family: 'IBM Plex Mono', monospace; color: var(--text-faint); }

.muted { color: var(--text-faint); font-size: 13px; }

.publish-row { margin-top: 16px; display: flex; }

.share { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.share-badge {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--teal);
  border: 1px solid rgba(79,209,174,0.35);
  background: rgba(79,209,174,0.08);
  padding: 5px 10px;
  border-radius: 999px;
}
.share-link {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 13px;
  color: var(--text);
  background: var(--panel-raised);
  border: 1px solid var(--border);
  padding: 7px 12px;
  border-radius: 8px;
}

.ftr {
  margin-top: 48px;
  font-size: 12px;
  color: var(--text-faint);
  line-height: 1.6;
  max-width: 460px;
}

@media (max-width: 640px) {
  .headline { font-size: 38px; }
  .results-grid { grid-template-columns: 1fr; }
  .hdr { margin-bottom: 40px; }
  .hero { margin-bottom: 28px; }
}

@media (prefers-reduced-motion: reduce) {
  .hangar-app *, .hangar-app *::before, .hangar-app *::after {
    animation-duration: 0.001ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.001ms !important;
  }
}
`;