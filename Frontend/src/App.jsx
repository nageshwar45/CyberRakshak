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
   Brain 3: LLM Threat Intelligence Report Component (gemma4:12b)
----------------------------------------------------------------*/
function LlmAnalysisReport({ text, prompt, isStreaming }) {
  const [showRawPrompt, setShowRawPrompt] = useState(false);
  const contentRef = useRef(null);
  if (!text) return null;

  const renderFormattedText = (rawText) => {
    const lines = rawText.split("\n");
    return lines.map((line, idx) => {
      const trimmed = line.trim();
      if (!trimmed) {
        return <div key={idx} className="llm-spacer" />;
      }

      // Format headers (1. What is..., ### Header, **Header**)
      const isHeader = /^(?:\d+\.|\#\#\#|\#\#|\*\*).*$/.test(trimmed);

      // Markdown bold conversion (**text** -> <strong>text</strong>)
      const parts = line.split(/(\*\*.*?\*\*)/g);
      const formattedContent = parts.map((part, pIdx) => {
        if (part.startsWith("**") && part.endsWith("**")) {
          return <strong key={pIdx} className="llm-bold">{part.slice(2, -2)}</strong>;
        }
        return part;
      });

      if (isHeader) {
        return (
          <h4 key={idx} className="llm-section-header">
            {formattedContent}
          </h4>
        );
      }

      if (trimmed.startsWith("* ") || trimmed.startsWith("- ")) {
        return (
          <li key={idx} className="llm-bullet">
            {formattedContent}
          </li>
        );
      }

      return (
        <p key={idx} className="llm-paragraph">
          {formattedContent}
        </p>
      );
    });
  };

  return (
    <div className="panel llm-panel">
      <div className="llm-panel-header">
        <div className="llm-panel-title">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/>
          </svg>
          <span>Brain 3 • LLM Threat Intelligence</span>
        </div>
        <div className="llm-model-badge">
          <span className={isStreaming ? "live-dot" : "live-dot-static"} />
          <span>{isStreaming ? "Streaming..." : "Ollama (gemma4:12b)"}</span>
        </div>
      </div>
      <div className="llm-content" ref={contentRef}>
        {renderFormattedText(text)}
        {isStreaming && <span className="llm-cursor">▌</span>}
      </div>

      {prompt && (
        <div className="raw-prompt-box">
          <button 
            type="button" 
            className="raw-prompt-toggle" 
            onClick={() => setShowRawPrompt(!showRawPrompt)}
          >
            {showRawPrompt ? "▼ Hide Extracted Blueprint (Sent to Ollama)" : "▶ View Extracted Blueprint (Sent to Ollama)"}
          </button>
          {showRawPrompt && (
            <pre className="raw-prompt-content">
              {prompt}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}

/* --------------------------------------------------------------
   Deep App Blueprint Panel Component
----------------------------------------------------------------*/
function AppBlueprintPanel({ blueprint }) {
  if (!blueprint || Object.keys(blueprint).length === 0) return null;

  const { framework, screens, buttons, features_claimed, features_actual,
          ui_labels, mismatches, suspicion_flags } = blueprint;

  const hasContent = (screens && screens.length > 0) || 
                     (buttons && buttons.length > 0) || 
                     (features_claimed && features_claimed.length > 0) ||
                     (features_actual && features_actual.length > 0);

  if (!hasContent && (!mismatches || mismatches.length === 0)) return null;

  // Feature icons mapping
  const featureIcons = {
    "Leaf / Plant Scanner": "\u{1F33F}",
    "Weather Detector": "\u{1F326}",
    "QR / Barcode Scanner": "\u{1F4F7}",
    "Payment / Banking": "\u{1F4B3}",
    "Social Media / Chat": "\u{1F4AC}",
    "E-Commerce / Shopping": "\u{1F6D2}",
    "Health / Fitness": "\u{1F3CB}",
    "Education / Learning": "\u{1F4DA}",
    "News / Media": "\u{1F4F0}",
    "File Manager": "\u{1F4C2}",
    "Calculator": "\u{1F522}",
    "Flashlight / Torch": "\u{1F526}",
    "Photo Editor": "\u{1F3A8}",
    "Video Player": "\u{1F3AC}",
    "Music Player": "\u{1F3B5}",
    "Maps / Navigation": "\u{1F5FA}",
    "Notes / Todo": "\u{1F4DD}",
    "VPN / Proxy": "\u{1F510}",
    "Cleaner / Booster": "\u{1F9F9}",
    "Antivirus / Security": "\u{1F6E1}",
    "Wallpaper / Theme": "\u{1F5BC}",
    "Alarm / Clock": "\u{23F0}",
    "Camera": "\u{1F4F8}",
    "Microphone / Audio Record": "\u{1F3A4}",
    "GPS Location Tracking": "\u{1F4CD}",
    "SMS / Text Messages": "\u{1F4E9}",
    "Phone Calls / Telephony": "\u{1F4DE}",
    "Contacts / Address Book": "\u{1F4D2}",
    "Accessibility / Keylogger": "\u{26A0}",
    "Root Access / Superuser": "\u{1F6A8}",
    "Network Exfiltration": "\u{1F310}",
    "Device Admin / Lock": "\u{1F512}",
    "Clipboard Reader": "\u{1F4CB}",
    "Overlay / Screen Overlay": "\u{1F5A5}",
    "Account Access": "\u{1F464}",
    "Bluetooth": "\u{1F4F6}",
    "Biometrics / Fingerprint": "\u{1F91A}",
    "Screen Capture / Screenshot": "\u{1F4F1}",
    "NFC": "\u{1F4E1}",
  };

  const frameworkColors = {
    "React Native": "#61dafb",
    "Flutter": "#02569B",
    "Java/Kotlin": "#F89820",
  };

  return (
    <div className="panel blueprint-panel">
      <div className="blueprint-header">
        <div className="blueprint-title">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="7" />
            <rect x="14" y="3" width="7" height="7" />
            <rect x="14" y="14" width="7" height="7" />
            <rect x="3" y="14" width="7" height="7" />
          </svg>
          <span>Deep App Blueprint</span>
        </div>
        <div className="blueprint-badges">
          <span className="framework-badge" style={{ borderColor: frameworkColors[framework] || 'var(--cyan)', color: frameworkColors[framework] || 'var(--cyan)' }}>
            {framework}
          </span>
          {suspicion_flags > 0 && (
            <span className="suspicion-badge">
              {suspicion_flags} Alert{suspicion_flags > 1 ? 's' : ''}
            </span>
          )}
        </div>
      </div>

      {/* Screens Section */}
      {screens && screens.length > 0 && (
        <div className="blueprint-section">
          <div className="section-label">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="5" y="2" width="14" height="20" rx="2" />
              <line x1="12" y1="18" x2="12" y2="18" />
            </svg>
            Screens ({screens.length})
          </div>
          <div className="blueprint-tags">
            {screens.map((s, i) => (
              <span key={i} className={`blueprint-tag ${s.includes('(Home)') ? 'tag-home' : ''}`}>
                {s.includes('(Home)') && <span className="home-dot" />}
                {s}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Buttons Section */}
      {buttons && buttons.length > 0 && (
        <div className="blueprint-section">
          <div className="section-label">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="8" width="18" height="8" rx="3" />
            </svg>
            Buttons & Actions ({buttons.length})
          </div>
          <div className="blueprint-tags">
            {buttons.map((b, i) => (
              <span key={i} className="blueprint-tag tag-button">{b}</span>
            ))}
          </div>
        </div>
      )}

      {/* UI Labels Section */}
      {ui_labels && ui_labels.length > 0 && (
        <div className="blueprint-section">
          <div className="section-label">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <line x1="17" y1="10" x2="3" y2="10" />
              <line x1="21" y1="6" x2="3" y2="6" />
              <line x1="14" y1="14" x2="3" y2="14" />
            </svg>
            Visible Text & Labels
          </div>
          <div className="blueprint-tags">
            {ui_labels.map((l, i) => (
              <span key={i} className="blueprint-tag tag-label">{l}</span>
            ))}
          </div>
        </div>
      )}

      {/* Feature Match: What it SHOWS vs What it DOES */}
      {((features_claimed && features_claimed.length > 0) || (features_actual && features_actual.length > 0)) && (
        <div className="blueprint-section feature-match-section">
          <div className="section-label" style={{ marginBottom: 12 }}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            Feature Match Analysis
          </div>
          <div className="feature-match-grid">
            {/* Left: What app shows */}
            <div className="feature-col">
              <div className="feature-col-header feature-col-claimed">
                <span className="col-icon">{"\u{1F441}"}</span> What App SHOWS
              </div>
              <div className="feature-items">
                {features_claimed && features_claimed.length > 0 ? features_claimed.map((f, i) => (
                  <div key={i} className="feature-item claimed">
                    <span className="feature-icon">{featureIcons[f] || "\u{1F4E6}"}</span>
                    <span>{f}</span>
                  </div>
                )) : (
                  <div className="feature-item empty">No features detected in UI</div>
                )}
              </div>
            </div>

            {/* Divider */}
            <div className="feature-divider">
              <span className="vs-badge">VS</span>
            </div>

            {/* Right: What app actually does */}
            <div className="feature-col">
              <div className="feature-col-header feature-col-actual">
                <span className="col-icon">{"\u{1F50D}"}</span> What App DOES
              </div>
              <div className="feature-items">
                {features_actual && features_actual.length > 0 ? features_actual.map((f, i) => {
                  const isSuspicious = ["Accessibility / Keylogger", "Root Access / Superuser",
                    "Device Admin / Lock", "Screen Capture / Screenshot"].includes(f);
                  return (
                    <div key={i} className={`feature-item actual ${isSuspicious ? 'suspicious' : ''}`}>
                      <span className="feature-icon">{featureIcons[f] || "\u{2699}"}</span>
                      <span>{f}</span>
                      {isSuspicious && <span className="sus-badge">!</span>}
                    </div>
                  );
                }) : (
                  <div className="feature-item empty">No capabilities detected</div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Mismatch Alerts */}
      {mismatches && mismatches.length > 0 && (
        <div className="blueprint-section mismatch-section">
          <div className="section-label mismatch-label">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--danger)" strokeWidth="2">
              <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
              <line x1="12" y1="9" x2="12" y2="13" />
              <line x1="12" y1="17" x2="12.01" y2="17" />
            </svg>
            Suspicion Alerts ({mismatches.length})
          </div>
          <div className="mismatch-list">
            {mismatches.map((m, i) => (
              <div key={i} className="mismatch-card">
                <span className="mismatch-text">{m}</span>
              </div>
            ))}
          </div>
        </div>
      )}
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
  const [llmStreamText, setLlmStreamText] = useState("");
  const [isLlmStreaming, setIsLlmStreaming] = useState(false);
  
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
    setLlmStreamText("");
    setIsLlmStreaming(false);
    if (inputRef.current) inputRef.current.value = "";
  }, []);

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
    setLlmStreamText("");
    setIsLlmStreaming(false);
    setResult(null);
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

    // --- SSE STREAMING SCAN ---
    const transmitLogId = pushLog("Streaming to CyberRakshak AI Engine...");
    await delay(200);

    const formData = new FormData();
    formData.append("file", file);

    let brain1LogId = null;
    let brain2LogId = null;
    let brain3LogId = null;

    // Accumulate partial backend data as events arrive
    const backendData = {
      static_score: 0,
      dynamic_score: 0,
      permissions: [],
      llm_analysis: "",
      llm_summary: "",
      llm_prompt: "",
      app_blueprint: {},
      timings: {},
    };

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 30 * 60 * 1000);

      const response = await fetch("http://localhost:5000/api/scan-stream", {
        method: "POST",
        body: formData,
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        const errText = await response.text();
        throw new Error(`Server Error ${response.status}: ${errText}`);
      }

      resolveLog(transmitLogId, "done", "connected");

      // Read the SSE stream
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let sseBuffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        sseBuffer += decoder.decode(value, { stream: true });

        // Parse SSE events from the buffer
        const parts = sseBuffer.split("\n\n");
        sseBuffer = parts.pop(); // Keep incomplete event in buffer

        for (const part of parts) {
          if (!part.trim()) continue;

          let eventType = "message";
          let dataStr = "";

          for (const line of part.split("\n")) {
            if (line.startsWith("event: ")) {
              eventType = line.slice(7).trim();
            } else if (line.startsWith("data: ")) {
              dataStr += line.slice(6);
            }
          }

          if (!dataStr) continue;
          let data;
          try {
            data = JSON.parse(dataStr);
          } catch {
            continue;
          }

          // Handle each event type
          switch (eventType) {
            case "phase":
              if (data.phase === "brain1") {
                brain1LogId = pushLog("Brain 1: Static Analysis running...");
              } else if (data.phase === "brain2") {
                brain2LogId = pushLog("Brain 2: Dynamic Sandbox Detonation...");
              } else if (data.phase === "brain3_extract") {
                brain3LogId = pushLog("Brain 3: Extracting APK Blueprint...");
              } else if (data.phase === "brain3_stream") {
                if (brain3LogId) resolveLog(brain3LogId, "done", "blueprint extracted");
                brain3LogId = pushLog("Brain 3: LLM generating report...");
                setIsLlmStreaming(true);
              }
              break;

            case "brain1":
              backendData.static_score = data.static_score;
              backendData.permissions = data.permissions || [];
              if (brain1LogId) resolveLog(brain1LogId, "done", `score: ${data.static_score}% • ${data.time_sec}s`);
              // Show partial results immediately
              setResult((prev) => ({
                parsed, signed,
                backend: { ...backendData },
              }));
              break;

            case "brain2":
              backendData.dynamic_score = data.dynamic_score;
              if (brain2LogId) resolveLog(brain2LogId, "done", `score: ${data.dynamic_score}% • ${data.time_sec}s`);
              setResult((prev) => ({
                parsed, signed,
                backend: { ...backendData },
              }));
              break;

            case "brain3_context":
              backendData.app_blueprint = data.app_blueprint || {};
              backendData.llm_prompt = data.llm_prompt || "";
              if (data.error) {
                backendData.llm_analysis = data.error;
                backendData.llm_summary = data.error;
              }
              setResult((prev) => ({
                parsed, signed,
                backend: { ...backendData },
              }));
              break;

            case "llm_token":
              setLlmStreamText((prev) => prev + data.token);
              break;

            case "brain3_done":
              if (brain3LogId) resolveLog(brain3LogId, "done", `LLM complete • ${data.time_sec}s`);
              setIsLlmStreaming(false);
              break;

            case "done":
              backendData.timings = data.timings || {};
              // Final update with the accumulated LLM text
              setLlmStreamText((prev) => {
                backendData.llm_analysis = prev;
                backendData.llm_summary = prev;
                setResult({
                  parsed, signed,
                  backend: { ...backendData },
                });
                return prev;
              });
              setPhase("done");
              break;

            case "error":
              throw new Error(data.message || "Analysis failed");
          }
        }
      }

    } catch (error) {
      resolveLog(transmitLogId, "error", error.message || "connection failed");
      setPhase("error");
      setIsLlmStreaming(false);
      setErrorMsg(error.message || "Failed to connect to the Python backend on port 5000. Is Flask running?");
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
          {(phase === "done" || phase === "processing") && result?.backend && (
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
                    {(result.backend.dynamic_score * 0.6 + result.backend.static_score * 0.4) >= 50 ? "MALICIOUS" : "SAFE"}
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

              {/* DEEP APP BLUEPRINT PANEL */}
              {result.backend.app_blueprint && (
                <AppBlueprintPanel blueprint={result.backend.app_blueprint} />
              )}

              {/* BRAIN 3 LLM THREAT INTELLIGENCE (OLLAMA GEMMA4:12B) - STREAMING */}
              {(llmStreamText || result.backend.llm_analysis || result.backend.llm_summary) && (
                <LlmAnalysisReport 
                  text={llmStreamText || result.backend.llm_analysis || result.backend.llm_summary} 
                  prompt={result.backend.llm_prompt} 
                  isStreaming={isLlmStreaming}
                />
              )}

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
  animation: driftGrid 25s linear infinite;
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

/* Brain 3 LLM Panel Styles */
.llm-panel {
  grid-column: 1 / -1;
  display: flex;
  flex-direction: column;
  gap: 16px;
  background: var(--panel);
  border: 1px solid var(--border-strong);
  border-radius: 12px;
  padding: 24px;
  margin-top: 16px;
  box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
}
.llm-panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--border);
  padding-bottom: 14px;
}
.llm-panel-title {
  display: flex;
  align-items: center;
  gap: 10px;
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 600;
  font-size: 16px;
  color: var(--text);
}
.llm-model-badge {
  display: flex;
  align-items: center;
  gap: 8px;
  background: rgba(34, 211, 238, 0.08);
  border: 1px solid rgba(34, 211, 238, 0.25);
  color: var(--cyan);
  padding: 4px 12px;
  border-radius: 16px;
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
}
.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--teal);
  box-shadow: 0 0 8px var(--teal);
  animation: pulseDot 1.5s ease-in-out infinite;
}
.live-dot-static {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--text-faint);
}
.llm-cursor {
  display: inline-block;
  color: var(--cyan);
  font-weight: 700;
  animation: blink 0.8s step-end infinite;
  margin-left: 2px;
}
@keyframes blink {
  0%, 100% { opacity: 1; }
  50% { opacity: 0; }
}
.llm-content {
  font-family: 'IBM Plex Sans', sans-serif;
  font-size: 14px;
  line-height: 1.65;
  color: #c9d6f0;
}
.llm-section-header {
  font-family: 'Space Grotesk', sans-serif;
  font-size: 15px;
  font-weight: 600;
  color: var(--cyan);
  margin-top: 14px;
  margin-bottom: 6px;
}
.llm-paragraph {
  margin-bottom: 8px;
}
.llm-bullet {
  margin-left: 20px;
  margin-bottom: 4px;
  list-style-type: disc;
}
.llm-bold {
  color: #ffffff;
  font-weight: 600;
}
.llm-spacer {
  height: 6px;
}
.raw-prompt-box {
  margin-top: 20px;
  border-top: 1px solid var(--border);
  padding-top: 14px;
}
.raw-prompt-toggle {
  background: transparent;
  border: none;
  color: var(--cyan);
  font-family: 'IBM Plex Mono', monospace;
  font-size: 12px;
  cursor: pointer;
  padding: 0;
  display: flex;
  align-items: center;
  gap: 6px;
}
.raw-prompt-toggle:hover {
  text-decoration: underline;
}
.raw-prompt-content {
  margin-top: 12px;
  padding: 14px;
  background: rgba(0, 0, 0, 0.35);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text-dim);
  font-family: 'IBM Plex Mono', monospace;
  font-size: 11px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 400px;
  overflow-y: auto;
}

/* =============================================================
   DEEP APP BLUEPRINT PANEL
   ============================================================= */
.blueprint-panel {
  background: linear-gradient(135deg, rgba(18, 27, 46, 0.95), rgba(22, 33, 58, 0.9));
  border: 1px solid rgba(34, 211, 238, 0.2);
  border-radius: 14px;
  padding: 0;
  overflow: hidden;
}
.blueprint-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px;
  border-bottom: 1px solid rgba(34, 211, 238, 0.12);
  background: rgba(34, 211, 238, 0.04);
}
.blueprint-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: 'Space Grotesk', sans-serif;
  font-weight: 600;
  font-size: 14px;
  color: var(--text);
}
.blueprint-badges {
  display: flex;
  align-items: center;
  gap: 8px;
}
.framework-badge {
  padding: 3px 10px;
  border-radius: 20px;
  border: 1px solid;
  font-size: 11px;
  font-weight: 600;
  font-family: 'IBM Plex Mono', monospace;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}
.suspicion-badge {
  padding: 3px 10px;
  border-radius: 20px;
  background: rgba(255, 107, 107, 0.15);
  border: 1px solid rgba(255, 107, 107, 0.4);
  color: var(--danger);
  font-size: 11px;
  font-weight: 600;
  font-family: 'IBM Plex Mono', monospace;
  animation: pulseAlert 2s ease-in-out infinite;
}
@keyframes pulseAlert {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.7; }
}

.blueprint-section {
  padding: 14px 20px;
  border-bottom: 1px solid rgba(34, 211, 238, 0.08);
}
.blueprint-section:last-child {
  border-bottom: none;
}
.section-label {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 600;
  color: var(--text-dim);
  text-transform: uppercase;
  letter-spacing: 0.8px;
  margin-bottom: 10px;
  font-family: 'IBM Plex Mono', monospace;
}

.blueprint-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.blueprint-tag {
  padding: 4px 10px;
  border-radius: 6px;
  font-size: 12px;
  font-family: 'IBM Plex Sans', sans-serif;
  font-weight: 500;
  background: rgba(34, 211, 238, 0.08);
  border: 1px solid rgba(34, 211, 238, 0.15);
  color: var(--text);
  transition: all 0.2s ease;
}
.blueprint-tag:hover {
  background: rgba(34, 211, 238, 0.15);
  border-color: rgba(34, 211, 238, 0.3);
}
.tag-home {
  background: rgba(34, 211, 153, 0.12);
  border-color: rgba(34, 211, 153, 0.3);
  color: var(--teal);
  font-weight: 600;
}
.home-dot {
  display: inline-block;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--teal);
  margin-right: 5px;
  animation: pulse 2s ease-in-out infinite;
}
@keyframes pulse {
  0%, 100% { transform: scale(1); opacity: 1; }
  50% { transform: scale(1.3); opacity: 0.7; }
}
.tag-button {
  background: rgba(242, 169, 59, 0.1);
  border-color: rgba(242, 169, 59, 0.25);
  color: var(--amber);
}
.tag-label {
  background: rgba(140, 153, 184, 0.08);
  border-color: rgba(140, 153, 184, 0.2);
  color: var(--text-dim);
  font-style: italic;
}

/* Feature Match Grid */
.feature-match-section {
  padding-bottom: 18px;
}
.feature-match-grid {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  gap: 0;
  border-radius: 10px;
  overflow: hidden;
  border: 1px solid rgba(34, 211, 238, 0.12);
}
.feature-col {
  background: rgba(0, 0, 0, 0.2);
}
.feature-col-header {
  padding: 10px 14px;
  font-size: 11px;
  font-weight: 600;
  font-family: 'IBM Plex Mono', monospace;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  display: flex;
  align-items: center;
  gap: 6px;
}
.feature-col-claimed {
  background: rgba(34, 211, 238, 0.08);
  color: var(--cyan);
  border-bottom: 1px solid rgba(34, 211, 238, 0.15);
}
.feature-col-actual {
  background: rgba(242, 169, 59, 0.08);
  color: var(--amber);
  border-bottom: 1px solid rgba(242, 169, 59, 0.15);
}
.col-icon {
  font-size: 13px;
}
.feature-items {
  padding: 8px 10px;
}
.feature-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 6px;
  font-size: 12px;
  font-family: 'IBM Plex Sans', sans-serif;
  color: var(--text);
  transition: background 0.2s;
}
.feature-item:hover {
  background: rgba(255, 255, 255, 0.04);
}
.feature-item.suspicious {
  color: var(--danger);
  font-weight: 600;
}
.feature-item.empty {
  color: var(--text-faint);
  font-style: italic;
  font-size: 11px;
}
.feature-icon {
  font-size: 15px;
  width: 20px;
  text-align: center;
  flex-shrink: 0;
}
.sus-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: var(--danger);
  color: white;
  font-size: 10px;
  font-weight: 700;
  margin-left: auto;
  flex-shrink: 0;
}
.feature-divider {
  display: flex;
  align-items: center;
  justify-content: center;
  background: rgba(0, 0, 0, 0.35);
  width: 40px;
}
.vs-badge {
  padding: 4px 6px;
  border-radius: 4px;
  font-size: 10px;
  font-weight: 700;
  font-family: 'Space Grotesk', sans-serif;
  color: var(--text-dim);
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.1);
}

/* Mismatch Alerts */
.mismatch-section {
  padding-top: 16px;
}
.mismatch-label {
  color: var(--danger) !important;
}
.mismatch-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.mismatch-card {
  padding: 10px 14px;
  border-radius: 8px;
  background: rgba(255, 107, 107, 0.06);
  border: 1px solid rgba(255, 107, 107, 0.2);
  border-left: 3px solid var(--danger);
  transition: all 0.2s ease;
}
.mismatch-card:hover {
  background: rgba(255, 107, 107, 0.1);
  border-color: rgba(255, 107, 107, 0.35);
}
.mismatch-text {
  font-size: 12px;
  color: var(--text);
  line-height: 1.5;
  font-family: 'IBM Plex Sans', sans-serif;
}
`;