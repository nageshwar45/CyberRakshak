import React, { useState, useRef, useCallback, useEffect } from "react";

const MAX_SIZE = 300 * 1024 * 1024; // 300 MB demo ceiling

/* --------------------------------------------------------------
   Real, dependency-free ZIP / APK inspection.
----------------------------------------------------------------*/
function u16(dv, o) { return dv.getUint16(o, true); }
function u32(dv, o) { return dv.getUint32(o, true); }
function formatBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const val = n / Math.pow(1024, i);
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function findEocd(dv) {
  const len = dv.byteLength;
  const back = Math.min(len, 65557); 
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
      if (bytes[i + j] !== magic[j]) { match = false; break; }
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
  
  return { hasManifest, dexCount: dex.length, hasArsc: !!arsc, abis, signerCount: signers.length, assetsCount: assets.length, resCount: res.length, categories: cats.filter((c) => c.size > 0), total, entryCount: entries.length };
}

function delay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
function randomSlug() {
  const chars = "abcdefghijkmnopqrstuvwxyz23456789";
  let s = "";
  for (let i = 0; i < 7; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}

/* --------------------------------------------------------------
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
        <path d="M20 4 L35 11 V29 L20 36 L5 29 V11 Z" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
        <path d="M5 11 L20 18 L35 11" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
        <path d="M20 18 V36" stroke="currentColor" strokeWidth="2" />
      </svg>
      {scanning && <span className="scan-sweep" />}
    </span>
  );
}

/* --------------------------------------------------------------
   Main component
----------------------------------------------------------------*/
export default function ApkUploader() {
  const [phase, setPhase] = useState("idle"); 
  const [logs, setLogs] = useState([]);
  const [errorMsg, setErrorMsg] = useState("");
  const [fileMeta, setFileMeta] = useState(null);
  const [result, setResult] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [published, setPublished] = useState(false);
  const [shareSlug, setShareSlug] = useState("");
  const [copied, setCopied] = useState(false);
  
  const inputRef = useRef(null);
  const logIdRef = useRef(0);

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
    if (inputRef.current) inputRef.current.value = "";
  }, []);

  // Centralized Upload Function
  const uploadToBackend = async (file) => {
    const formData = new FormData();
    formData.append("file", file);
    const response = await fetch("http://localhost:5000/api/scan", {
      method: "POST",
      body: formData,
    });
    if (!response.ok) throw new Error("Upload Failed");
    return await response.json();
  };

  const processFile = useCallback(async (file) => {
    setPublished(false);
    setShareSlug("");
    setCopied(false);

    if (!file.name.toLowerCase().endsWith(".apk")) {
      setPhase("error");
      setErrorMsg("Hangar only takes .apk files. Find your build and try again.");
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
      setErrorMsg("Hangar couldn't read that file.");
      return;
    }
    resolveLog(id, "done", formatBytes(buffer.byteLength));
    
    id = pushLog("Checking the seal…");
    await delay(340);
    const parsed = parseApk(buffer);
    if (!parsed.isZipMagic || !parsed.eocdFound) {
      resolveLog(id, "error", "seal broken");
      setPhase("error");
      setErrorMsg("This file doesn't look like a real APK — the package seal is broken.");
      return;
    }
    resolveLog(id, "done", "intact ZIP container");
    
    id = pushLog("Opening the manifest…");
    await delay(380);
    if (!parsed.isZip64) {
      resolveLog(id, "done", `${parsed.totalEntries} items catalogued`);
    } else {
      resolveLog(id, "warn", "ZIP64 format detected");
    }
    
    id = pushLog("Counting the cargo…");
    await delay(320);
    const info = analyzeEntries(parsed.entries || []);
    resolveLog(id, "done", `${info.categories.length} categories sized`);
    
    id = pushLog("Checking the signing block…");
    await delay(300);
    const signed = hasSigningBlock(buffer, parsed.cdOffset);
    resolveLog(id, signed ? "done" : "warn", signed ? "v2/v3 block found" : "none found");

    // --- CYBERRAKSHAK BACKEND UPLOAD ---
    id = pushLog("Uploading APK to CyberRakshak server...");
    await delay(300);
    try {
      const backendResult = await uploadToBackend(file);
      resolveLog(id, "done", "scan completed");
      
      setResult({ parsed, info, signed, backend: backendResult });
      setPhase("done");
    } catch (error) {
      resolveLog(id, "error", "server error");
      setPhase("error");
      setErrorMsg("Failed to connect to the Python backend on port 5000.");
    }
  }, [pushLog, resolveLog]);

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

  const onDragOver = (e) => { e.preventDefault(); setDragOver(true); };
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
    try { await navigator.clipboard.writeText(link); } catch (e) {}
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
            <span>CyberRakshak</span>
          </div>
          <div className="hdr-status">
            <span className={`status-dot state-${phase}`} aria-hidden="true" />
            {statusLabel}
          </div>
        </header>

        <section className="hero">
          <p className="eyebrow">Enterprise Security • Threat Intelligence</p>
          <h1 className="headline">
            <span>Analyze your</span>
            <span>build.</span>
          </h1>
          <p className="sub">
            Drop an .apk. We'll inspect the manifest locally, then send it to the Python AI engine for deep Static and Dynamic scoring.
          </p>
        </section>

        <section className="stage">
          {phase === "idle" ? (
            <div
              className={`dropzone ${dragOver ? "is-drag" : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => inputRef.current && inputRef.current.click()}
              onKeyDown={onKeyActivate}
              onDrop={onDrop}
              onDragOver={onDragOver}
              onDragLeave={onDragLeave}
            >
              <input ref={inputRef} type="file" accept=".apk" className="visually-hidden" onChange={onInputChange} />
              <svg className="dropzone-frame" viewBox="0 0 400 220" preserveAspectRatio="none">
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
              <button type="button" className="btn-ghost" onClick={reset}>Drop another build</button>
            </div>
          )}

          {phase !== "idle" && (
            <div className="console">
              <div className="console-head">
                <span className="dot" /> inspection log
              </div>
              <ul className="console-list">
                {logs.map((l) => (
                  <li key={l.id} className={`console-line state-${l.state}`}>
                    <span className="line-icon">
                      {l.state === "pending" && <span className="spinner" />}
                      {l.state === "done" && "✓"}
                      {l.state === "warn" && "!"}
                      {l.state === "error" && "✗"}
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
              {result?.backend && (
                <div className="panel" style={{ marginTop: "15px" }}>
                  <p className="card-eyebrow">CyberRakshak AI Scan Results</p>
                  <div className="kv-row">
                    <dt>Filename</dt>
                    <dd>{result.backend.filename}</dd>
                  </div>
                  <div className="kv-row">
                    <dt>Static Score (Brain 1)</dt>
                    <dd className={result.backend.static_score > 50 ? "error-msg" : "ok"}>
                      {result.backend.static_score}%
                    </dd>
                  </div>
                  <div className="kv-row">
                    <dt>Dynamic Score (Brain 2)</dt>
                    <dd className={result.backend.dynamic_score > 50 ? "error-msg" : "ok"}>
                      {result.backend.dynamic_score}%
                    </dd>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

/* --------------------------------------------------------------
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
}
.wordmark {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 600;
  font-size: 18px;
  color: var(--text);
}
.hangar-mark { color: var(--amber); flex-shrink: 0; }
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
}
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
.headline span:nth-child(2) { color: var(--amber); }
.sub { font-size: 16px; line-height: 1.6; color: var(--text-dim); max-width: 480px; margin: 0; }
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
.dropzone:hover { transform: scale(1.005); }
.dropzone.is-drag { box-shadow: 0 0 0 1px rgba(242,169,59,0.4), 0 0 40px rgba(242,169,59,0.12); }
.dropzone-frame { position: absolute; inset: 0; width: 100%; height: 100%; fill: none; }
.dropzone-frame rect {
  stroke: var(--border-strong); stroke-width: 1.5; stroke-dasharray: 6 6;
}
.dropzone.is-drag .dropzone-frame rect { stroke: var(--amber); }
.dropzone-content { display: flex; flex-direction: column; align-items: center; gap: 10px; color: var(--text-dim); }
.dropzone-content .crate { color: var(--amber); }
.dz-title { font-size: 16px; color: var(--text); margin: 4px 0 0; font-weight: 500; }
.dz-sub { font-size: 13px; color: var(--text-faint); margin: 0; }
.visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); border: 0; }
/* File bar */
.filebar { display: flex; align-items: center; gap: 14px; padding: 16px 18px; background: var(--panel); border-radius: 12px; border: 1px solid var(--border); }
.filebar .crate { color: var(--amber); flex-shrink: 0; }
.filebar-text { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.filebar-name { font-family: 'IBM Plex Mono', monospace; font-size: 13px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.filebar-meta { font-size: 12px; color: var(--text-faint); }
.crate { position: relative; display: inline-flex; overflow: hidden; border-radius: 4px; }
.crate.is-scanning .scan-sweep {
  position: absolute; left: 0; right: 0; height: 40%;
  background: linear-gradient(to bottom, transparent, rgba(242,169,59,0.55), transparent);
  animation: sweep 1.1s ease-in-out infinite;
}
@keyframes sweep { 0% { top: -40%; } 100% { top: 100%; } }
/* Buttons */
.btn-ghost {
  font-family: 'IBM Plex Sans', sans-serif; font-size: 13px; font-weight: 500; border-radius: 8px; cursor: pointer;
  background: transparent; border: 1px solid var(--border-strong); color: var(--text-dim); padding: 9px 14px;
}
.btn-ghost:hover { color: var(--text); border-color: var(--text-dim); }
/* Console */
.console { margin-top: 18px; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px 14px; }
.console-head { display: flex; align-items: center; gap: 8px; font-family: 'IBM Plex Mono', monospace; font-size: 11px; text-transform: uppercase; color: var(--text-faint); margin-bottom: 10px; }
.console-head .dot { width: 6px; height: 6px; border-radius: 50%; background: var(--text-faint); }
.console-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 7px; }
.console-line { display: flex; align-items: baseline; gap: 9px; font-family: 'IBM Plex Mono', monospace; font-size: 13px; }
.line-icon { width: 14px; flex-shrink: 0; text-align: center; color: var(--text-faint); }
.console-line.state-done .line-icon { color: var(--teal); }
.console-line.state-warn .line-icon { color: var(--amber); }
.console-line.state-error .line-icon { color: var(--danger); }
.line-text { color: var(--text-dim); }
.console-line.state-done .line-text, .console-line.state-warn .line-text { color: var(--text); }
.line-detail { color: var(--text-faint); font-size: 12px; }
.line-detail::before { content: "— "; }
.spinner { display: inline-block; width: 9px; height: 9px; border-radius: 50%; border: 1.5px solid var(--border-strong); border-top-color: var(--amber); animation: spin 0.7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
.error-msg { color: var(--danger); }
/* Results */
.panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
.card-eyebrow { font-family: 'IBM Plex Mono', monospace; font-size: 11px; text-transform: uppercase; color: var(--text-faint); margin: 0 0 14px; }
.kv-row { display: flex; justify-content: space-between; padding: 5px 0; border-bottom: 1px dashed var(--border); font-size: 13px; }
.kv-row:last-child { border-bottom: none; }
.kv-row dt { color: var(--text-faint); font-family: 'IBM Plex Mono', monospace; }
.kv-row dd { margin: 0; font-family: 'IBM Plex Mono', monospace; font-weight: bold; }
.ok { color: var(--teal) !important; }
`;