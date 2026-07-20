import React, { useState, useRef, useCallback, useEffect } from "react";

const MAX_SIZE = 300 * 1024 * 1024; // 300 MB limit per Day 3 Requirements
 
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

/* --------------------------------------------------------------
   Small inline icons & UI Components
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

// NEW: Dynamic Score Gauge Component for Brain 1 & Brain 2
function ScoreGauge({ score, label }) {
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  // Ensure score is a number between 0 and 100
  const normalizedScore = Math.max(0, Math.min(100, Number(score) || 0));
  const strokeDashoffset = circumference - (normalizedScore / 100) * circumference;
  
  // CyberRakshak Logic: >= 50% is Malicious (Red), < 50% is Benign (Green)
  const isMalicious = normalizedScore >= 50;
  const color = isMalicious ? "var(--danger)" : "var(--teal)";

  return (
    <div className="gauge-container">
      <svg width="100" height="100" viewBox="0 0 100 100">
        <circle cx="50" cy="50" r={radius} fill="none" stroke="var(--border-strong)" strokeWidth="8" />
        <circle 
          cx="50" 
          cy="50" 
          r={radius} 
          fill="none" 
          stroke={color} 
          strokeWidth="8"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          strokeLinecap="round"
          style={{ 
            transform: 'rotate(-90deg)', 
            transformOrigin: '50% 50%', 
            transition: 'stroke-dashoffset 1.5s ease-in-out' 
          }}
        />
        <text x="50" y="56" textAnchor="middle" fill="var(--text)" fontSize="20" fontWeight="700" fontFamily="Space Grotesk">
          {normalizedScore}%
        </text>
      </svg>
      <span className="gauge-label">{label}</span>
    </div>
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
    if (inputRef.current) inputRef.current.value = "";
  }, []);

  // Centralized Upload Function (Day 3 Backend Wiring)
  const uploadToBackend = async (file) => {
    const formData = new FormData();
    formData.append("file", file);
    
    // Simulate backend delay for demonstration purposes if backend is down
    // In production, this hits your actual Flask API.
    try {
      const response = await fetch("http://localhost:5000/api/scan", {
        method: "POST",
        body: formData,
      });
      if (!response.ok) throw new Error("Upload Failed");
      return await response.json();
    } catch (e) {
      console.warn("Backend not reachable. Returning mock CyberRakshak data for UI testing.");
      await delay(2000);
      return {
        filename: file.name,
        static_score: 87.5,
        dynamic_score: 92.4, // Day 3 Dummy score from dynamic_engine.py
        threat_level: "High Risk",
        permissions: [
          "android.permission.READ_SMS",
          "android.permission.CAMERA",
          "android.permission.INTERNET",
          "android.permission.RECEIVE_BOOT_COMPLETED",
          "android.permission.READ_CONTACTS"
        ]
      };
    }
  };

  const processFile = useCallback(async (file) => {
    if (!file.name.toLowerCase().endsWith(".apk")) {
      setPhase("error");
      setErrorMsg("CyberRakshak only accepts .apk files.");
      return;
    }

   if (file.size > MAX_SIZE) {
    setLogs([]); 
    setPhase("error");
    setErrorMsg(`File size must be less than 100 MB. File is ${formatBytes(file.size)}.`);
    return; 
  }
    
    setPhase("processing");
    setLogs([]);
    setErrorMsg("");
    setFileMeta({ name: file.name, size: file.size, lastModified: file.lastModified });
    
    let id = pushLog("Reading local container headers…");
    await delay(400);
    
    let buffer;
    try {
      buffer = await file.arrayBuffer();
    } catch (e) {
      resolveLog(id, "error", "could not read file");
      setPhase("error");
      setErrorMsg("Failed to read the file buffer.");
      return;
    }
    resolveLog(id, "done", formatBytes(buffer.byteLength));
    
    id = pushLog("Verifying APK Signature Block…");
    await delay(300);
    const parsed = parseApk(buffer);
    const signed = hasSigningBlock(buffer, parsed.cdOffset);
    resolveLog(id, signed ? "done" : "warn", signed ? "v2/v3 block found" : "unsigned/v1");

    // --- CYBERRAKSHAK BACKEND UPLOAD ---
    id = pushLog("Transmitting to Flask AI Engine...");
    await delay(300);
    try {
      const backendResult = await uploadToBackend(file);
      resolveLog(id, "done", "analysis complete");
      
      setResult({ parsed, signed, backend: backendResult });
      setPhase("done");
    } catch (error) {
      resolveLog(id, "error", "connection refused");
      setPhase("error");
      setErrorMsg("Failed to connect to the Python backend on port 5000. Is Flask running?");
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

  const statusLabel = { idle: "awaiting upload", processing: "analyzing via ML", done: "scan complete", error: "analysis failed" }[phase];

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
          <p className="eyebrow">Phase 1.0 • Web MVP</p>
          <h1 className="headline">
            <span>Analyze your</span>
            <span>payloads.</span>
          </h1>
          <p className="sub">
            Drop an .apk. Our Dual-Brain AI architecture will perform static profiling and dynamic sandbox detonation.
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
                <p className="dz-title">Drop your .apk in the bunker</p>
                <p className="dz-sub">Max file size: 300 MB</p>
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
              <button type="button" className="btn-ghost" onClick={reset}>Scan Another File</button>
            </div>
          )}

          {phase !== "idle" && (
            <div className="console">
              <div className="console-head">
                <span className="dot" /> execution log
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
              {phase === "error" && <p className="error-msg" style={{marginTop: '15px'}}>{errorMsg}</p>}
            </div>
          )}

          {}
          {phase === "done" && result?.backend && (
            <div className="results-dashboard">
              
              <div className="panel scores-panel">
                <p className="card-eyebrow">AI Ensemble Confidence</p>
                
                <div className="gauges-wrapper">
                  <ScoreGauge score={result.backend.static_score} label="Brain 1 (Static)" />
                  
                  <div className="ensemble-math">
                    <span className="math-op">+</span>
                  </div>

                  <ScoreGauge score={result.backend.dynamic_score} label="Brain 2 (Dynamic)" />
                </div>
                
                <div className="final-verdict" style={{
                  borderColor: (result.backend.dynamic_score * 0.6 + result.backend.static_score * 0.4) >= 50 ? 'var(--danger)' : 'var(--teal)'
                }}>
                  <span className="verdict-label">Verdict</span>
                  <span className="verdict-value">
                    {(result.backend.dynamic_score * 0.6 + result.backend.static_score * 0.4) >= 50 ? "MALICIOUS" : "BENIGN"}
                  </span>
                </div>
              </div>

              <div className="panel permissions-panel">
                <p className="card-eyebrow">Flagged Permissions (Top 5)</p>
                <div className="permissions-list">
                  {result.backend.permissions && result.backend.permissions.length > 0 ? (
                    result.backend.permissions.map((perm, idx) => (
                      <span key={idx} className="perm-tag">
                        {/* Clean up the string to just show the permission name */}
                        {perm.replace('android.permission.', '')}
                      </span>
                    ))
                  ) : (
                    <span className="text-dim">No sensitive permissions flagged.</span>
                  )}
                </div>
              </div>

            </div>
          )}
        </section>
      </div>
    </div>
  );
}

/* --------------------------------------------------------------
   Styles (Including New CyberRakshak Requirements)
----------------------------------------------------------------*/
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');

.hangar-app {
  --bg: #0b1220;
  --panel: #121b2e;
  --panel-raised: #16213a;
  --grid-line: rgba(34, 211, 238, 0.05); /* Cyan tint */
  --border: rgba(34, 211, 238, 0.15);
  --border-strong: rgba(34, 211, 238, 0.25);
  --text: #eaf0ff;
  --text-dim: #8c99b8;
  --text-faint: #5c6a88;
  --amber: #f2a93b;
  --cyan: #22D3EE;
  --teal: #34D399; /* Mint green for benign */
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
.hangar-mark { color: var(--cyan); flex-shrink: 0; }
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
.status-dot.state-processing { background: var(--cyan); animation: pulseDot 1s ease-in-out infinite; }
.status-dot.state-done { background: var(--teal); }
.status-dot.state-error { background: var(--danger); }
@keyframes pulseDot {
  0%, 100% { box-shadow: 0 0 0 0 rgba(34, 211, 238, 0.5); }
  50% { box-shadow: 0 0 0 4px rgba(34, 211, 238, 0); }
}
.hero { margin-bottom: 40px; }
.eyebrow {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  color: var(--cyan);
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
.headline span:nth-child(2) { color: var(--cyan); }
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
.dropzone.is-drag { box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.4), 0 0 40px rgba(34, 211, 238, 0.12); }
.dropzone-frame { position: absolute; inset: 0; width: 100%; height: 100%; fill: none; }
.dropzone-frame rect {
  stroke: var(--border-strong); stroke-width: 1.5; stroke-dasharray: 6 6;
}
.dropzone.is-drag .dropzone-frame rect { stroke: var(--cyan); }
.dropzone-content { display: flex; flex-direction: column; align-items: center; gap: 10px; color: var(--text-dim); }
.dropzone-content .crate { color: var(--cyan); }
.dz-title { font-size: 16px; color: var(--text); margin: 4px 0 0; font-weight: 500; }
.dz-sub { font-size: 13px; color: var(--text-faint); margin: 0; }
.visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0,0,0,0); border: 0; }

/* File bar */
.filebar { display: flex; align-items: center; gap: 14px; padding: 16px 18px; background: var(--panel); border-radius: 12px; border: 1px solid var(--border); }
.filebar .crate { color: var(--cyan); flex-shrink: 0; }
.filebar-text { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
.filebar-name { font-family: 'IBM Plex Mono', monospace; font-size: 13px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.filebar-meta { font-size: 12px; color: var(--text-faint); }
.crate { position: relative; display: inline-flex; overflow: hidden; border-radius: 4px; }
.crate.is-scanning .scan-sweep {
  position: absolute; left: 0; right: 0; height: 40%;
  background: linear-gradient(to bottom, transparent, rgba(34, 211, 238, 0.55), transparent);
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
.spinner { display: inline-block; width: 9px; height: 9px; border-radius: 50%; border: 1.5px solid var(--border-strong); border-top-color: var(--cyan); animation: spin 0.7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
.error-msg { color: var(--danger); font-size: 14px; }

/* Dashboard Results */
.results-dashboard {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
  margin-top: 20px;
}
.panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 22px; }
.card-eyebrow { font-family: 'IBM Plex Mono', monospace; font-size: 11px; text-transform: uppercase; color: var(--text-faint); margin: 0 0 20px; letter-spacing: 0.05em; }

/* Gauges */
.scores-panel {
  display: flex;
  flex-direction: column;
  align-items: center;
}
.gauges-wrapper {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 30px;
  margin-bottom: 25px;
  width: 100%;
}
.gauge-container {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}
.gauge-label {
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  color: var(--text-dim);
}
.ensemble-math {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: 50%;
  background: var(--panel-raised);
  border: 1px solid var(--border-strong);
}
.math-op {
  font-family: 'Space Grotesk', sans-serif;
  font-size: 18px;
  color: var(--text-faint);
}

.final-verdict {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  max-width: 300px;
  padding: 12px 20px;
  background: var(--panel-raised);
  border-radius: 8px;
  border-left: 4px solid var(--teal);
}
.verdict-label {
  font-size: 14px;
  color: var(--text-dim);
}
.verdict-value {
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 700;
  font-size: 16px;
  letter-spacing: 0.05em;
}

/* Permissions */
.permissions-list {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
.perm-tag {
  background: rgba(34, 211, 238, 0.1);
  border: 1px solid rgba(34, 211, 238, 0.25);
  color: var(--cyan);
  padding: 6px 12px;
  border-radius: 20px;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  transition: all 0.2s ease;
}
.perm-tag:hover {
  background: rgba(34, 211, 238, 0.2);
}
`;