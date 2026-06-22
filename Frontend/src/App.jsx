import React, { useState, useEffect, useRef, useCallback } from 'react';

/* ─── Inline SVG icons (no external libs) ─── */
function ShieldIcon({ className = 'w-6 h-6' }) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
      <path
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="2"
        d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"
      />
    </svg>
  );
}

function UploadIcon({ className = 'w-12 h-12' }) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
      <path
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="1.5"
        d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12"
      />
    </svg>
  );
}

function RadarIcon({ className = 'w-16 h-16' }) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="9" strokeWidth="1.5" opacity="0.35" />
      <circle cx="12" cy="12" r="5" strokeWidth="1.5" opacity="0.5" />
      <path strokeLinecap="round" strokeWidth="1.5" d="M12 12L12 3" className="origin-center animate-spin" style={{ transformOrigin: '12px 12px' }} />
      <circle cx="12" cy="12" r="1.5" fill="currentColor" stroke="none" />
    </svg>
  );
}

/* ─── Mock threat scores (deterministic per filename) ─── */
function hashFilename(name) {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h << 5) - h + name.charCodeAt(i);
  return Math.abs(h);
}

function mockThreatScores(filename) {
  const h = hashFilename(filename || 'unknown.apk');
  const staticScore = 12 + (h % 76);
  const dynamicScore = 8 + ((h * 7) % 82);
  return { staticScore, dynamicScore };
}

function threatLabel(pct) {
  if (pct >= 70) return { text: 'High Risk', color: 'text-red-400', bar: 'from-red-500 to-orange-500' };
  if (pct >= 40) return { text: 'Moderate', color: 'text-orange-400', bar: 'from-orange-500 to-amber-400' };
  return { text: 'Low Risk', color: 'text-blue-400', bar: 'from-blue-500 to-cyan-400' };
}

/* ─── Upload Zone ─── */
function UploadZone({ onFileAccepted, error, setError }) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isHovered, setIsHovered] = useState(false);

  const validateAndEmit = useCallback(
    (file) => {
      if (!file) return;
      if (!file.name.toLowerCase().endsWith('.apk')) {
        setError('Only Android Application Package (.apk) files are supported.');
        return;
      }
      setError('');
      onFileAccepted(file.name);
    },
    [onFileAccepted, setError]
  );

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    validateAndEmit(e.dataTransfer.files?.[0]);
  };

  return (
    <div className="w-full">
      <div
        role="button"
        tabIndex={0}
        aria-label="Upload APK file for security analysis"
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
        }}
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        onMouseEnter={() => setIsHovered(true)}
        onMouseLeave={() => setIsHovered(false)}
        className={[
          'group relative cursor-pointer rounded-2xl border-2 border-dashed p-10 sm:p-14',
          'bg-slate-900/40 backdrop-blur-xl transition-all duration-500 ease-out',
          'hover:scale-[1.02] focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/60',
          isDragging
            ? 'scale-[1.03] border-orange-400 shadow-[0_0_40px_rgba(249,115,22,0.45)]'
            : isHovered
              ? 'border-blue-500/80 shadow-[0_0_35px_rgba(59,130,246,0.4)]'
              : 'border-white/10 shadow-[0_0_20px_rgba(59,130,246,0.08)]',
        ].join(' ')}
      >
        {/* glass highlight */}
        <div className="pointer-events-none absolute inset-0 rounded-2xl bg-gradient-to-br from-blue-500/5 via-transparent to-orange-500/5" />

        <div className="relative flex flex-col items-center text-center">
          <div
            className={[
              'mb-6 rounded-full p-5 transition-all duration-500',
              'bg-blue-500/10 border border-blue-500/30',
              isDragging || isHovered ? 'animate-float text-orange-400' : 'text-blue-500',
            ].join(' ')}
          >
            <UploadIcon className="w-12 h-12 sm:w-14 sm:h-14" />
          </div>

          <h3 className="text-xl sm:text-2xl font-bold text-white mb-2">
            Deploy APK for Security Analysis
          </h3>
          <p className="text-sm sm:text-base text-slate-400 max-w-md">
            Requires Android Application Package (.apk)
          </p>
          <p className="mt-4 text-xs uppercase tracking-widest text-slate-500">
            Drag &amp; drop · or click to browse
          </p>
        </div>

        <input
          ref={inputRef}
          type="file"
          accept=".apk,application/vnd.android.package-archive"
          className="hidden"
          onChange={(e) => validateAndEmit(e.target.files?.[0])}
        />
      </div>

      {error && (
        <p className="mt-4 text-center text-sm text-orange-400 animate-pulse" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

/* ─── Scanning Progress ─── */
function ScannerProgress({ filename, progress }) {
  return (
    <div className="w-full py-6 sm:py-10">
      <div className="flex flex-col items-center text-center mb-10">
        <div className="relative mb-6">
          <div className="absolute inset-0 rounded-full bg-blue-500/20 blur-xl animate-pulse" />
          <div className="relative rounded-full border border-blue-500/40 bg-slate-900/60 p-6 text-blue-500 animate-pulse-glow">
            <RadarIcon />
          </div>
        </div>
        <h3 className="text-xl sm:text-2xl font-bold text-white mb-1">Analyzing Threat Surface</h3>
        <p className="text-slate-400 text-sm truncate max-w-full px-4">{filename}</p>
      </div>

      <div className="space-y-3">
        <div className="flex justify-between text-xs uppercase tracking-wider font-semibold">
          <span className="text-blue-400">Static Engine</span>
          <span className="text-orange-400">{Math.min(progress, 100)}%</span>
        </div>
        <div className="h-3 w-full rounded-full bg-slate-800/80 overflow-hidden border border-white/5">
          <div
            className="h-full rounded-full bg-gradient-to-r from-blue-600 via-blue-400 to-orange-500 transition-all duration-300 ease-out shadow-[0_0_20px_rgba(59,130,246,0.5)]"
            style={{ width: `${Math.min(progress, 100)}%` }}
          />
        </div>
        <p className="text-center text-xs text-slate-500 animate-pulse pt-2">
          Running Random Forest + XGBoost pipelines…
        </p>
      </div>
    </div>
  );
}

/* ─── Results Dashboard ─── */
function ResultsDashboard({ filename, onReset }) {
  const { staticScore, dynamicScore } = mockThreatScores(filename);
  const staticMeta = threatLabel(staticScore);
  const dynamicMeta = threatLabel(dynamicScore);
  const overall = Math.round((staticScore + dynamicScore) / 2);

  return (
    <div className="w-full py-4 sm:py-6">
      <div className="text-center mb-8">
        <div className="inline-flex items-center gap-2 rounded-full border border-blue-500/30 bg-blue-500/10 px-4 py-1.5 text-xs font-semibold uppercase tracking-widest text-blue-400 mb-4">
          <ShieldIcon className="w-4 h-4" />
          Scan Complete
        </div>
        <h3 className="text-2xl font-bold text-white">Threat Intelligence Report</h3>
        <p className="text-slate-400 text-sm mt-1 truncate px-4">{filename}</p>
        <p className="mt-3 text-3xl font-extrabold text-white">
          Overall Risk:{' '}
          <span className={overall >= 70 ? 'text-orange-500' : overall >= 40 ? 'text-orange-400' : 'text-blue-500'}>
            {overall}%
          </span>
        </p>
      </div>

      <div className="grid sm:grid-cols-2 gap-4 sm:gap-6 mb-8">
        {/* Card 1 */}
        <div className="rounded-xl border border-white/10 bg-slate-900/50 backdrop-blur-md p-6 transition-all hover:border-blue-500/40 hover:shadow-[0_0_25px_rgba(59,130,246,0.15)]">
          <div className="flex items-start justify-between mb-4">
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500 mb-1">Pipeline 01</p>
              <h4 className="text-lg font-bold text-white">Static Engine</h4>
              <p className="text-xs text-blue-400 font-mono">Random Forest</p>
            </div>
            <div className="rounded-lg bg-blue-500/10 p-2 text-blue-500 border border-blue-500/20">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
              </svg>
            </div>
          </div>
          <p className={`text-4xl font-extrabold ${staticMeta.color} mb-1`}>{staticScore}%</p>
          <p className={`text-sm font-semibold ${staticMeta.color} mb-3`}>{staticMeta.text}</p>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
            <div className={`h-full rounded-full bg-gradient-to-r ${staticMeta.bar}`} style={{ width: `${staticScore}%` }} />
          </div>
        </div>

        {/* Card 2 */}
        <div className="rounded-xl border border-white/10 bg-slate-900/50 backdrop-blur-md p-6 transition-all hover:border-orange-500/40 hover:shadow-[0_0_25px_rgba(249,115,22,0.15)]">
          <div className="flex items-start justify-between mb-4">
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500 mb-1">Pipeline 02</p>
              <h4 className="text-lg font-bold text-white">Dynamic Sandbox</h4>
              <p className="text-xs text-orange-400 font-mono">XGBoost</p>
            </div>
            <div className="rounded-lg bg-orange-500/10 p-2 text-orange-500 border border-orange-500/20">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z" />
              </svg>
            </div>
          </div>
          <p className={`text-4xl font-extrabold ${dynamicMeta.color} mb-1`}>{dynamicScore}%</p>
          <p className={`text-sm font-semibold ${dynamicMeta.color} mb-3`}>{dynamicMeta.text}</p>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
            <div className={`h-full rounded-full bg-gradient-to-r ${dynamicMeta.bar}`} style={{ width: `${dynamicScore}%` }} />
          </div>
        </div>
      </div>

      <button
        type="button"
        onClick={onReset}
        className="w-full sm:w-auto sm:mx-auto sm:flex rounded-xl px-8 py-3.5 font-bold text-white
          bg-gradient-to-r from-blue-600 to-orange-500
          hover:from-blue-500 hover:to-orange-400
          shadow-[0_0_30px_rgba(59,130,246,0.25)]
          hover:shadow-[0_0_40px_rgba(249,115,22,0.35)]
          transition-all duration-300 hover:scale-[1.02] active:scale-[0.98]"
      >
        Initialize New Scan
      </button>
    </div>
  );
}

/* ─── Main App ─── */
export default function App() {
  const [scanStatus, setScanStatus] = useState('idle'); // 'idle' | 'scanning' | 'complete'
  const [selectedFile, setSelectedFile] = useState(null);
  const [progress, setProgress] = useState(0);
  const [uploadError, setUploadError] = useState('');

  const startScan = (filename) => {
    setSelectedFile(filename);
    setScanStatus('scanning');
    setProgress(0);
    setUploadError('');
  };

  const resetScanner = () => {
    setScanStatus('idle');
    setSelectedFile(null);
    setProgress(0);
    setUploadError('');
  };

  /* Simulated scan progress */
  useEffect(() => {
    if (scanStatus !== 'scanning') return;

    const interval = setInterval(() => {
      setProgress((prev) => {
        const next = prev + Math.floor(Math.random() * 10) + 4;
        if (next >= 100) {
          clearInterval(interval);
          setScanStatus('complete');
          return 100;
        }
        return next;
      });
    }, 450);

    return () => clearInterval(interval);
  }, [scanStatus]);

  return (
    <>
      {/* Custom keyframes — keeps everything paste-ready without tailwind.config changes */}
      <style>{`
        @keyframes float {
          0%, 100% { transform: translateY(0); }
          50% { transform: translateY(-10px); }
        }
        @keyframes pulse-glow {
          0%, 100% { box-shadow: 0 0 20px rgba(59,130,246,0.3), 0 0 40px rgba(249,115,22,0.1); }
          50% { box-shadow: 0 0 35px rgba(59,130,246,0.55), 0 0 55px rgba(249,115,22,0.25); }
        }
        .animate-float { animation: float 2s ease-in-out infinite; }
        .animate-pulse-glow { animation: pulse-glow 2s ease-in-out infinite; }
      `}</style>

      <div className="min-h-screen bg-slate-950 text-slate-300 font-sans selection:bg-blue-500/30 overflow-x-hidden">
        {/* ambient glow */}
        <div className="pointer-events-none fixed -top-32 -left-32 h-96 w-96 rounded-full bg-blue-600/15 blur-[120px]" />
        <div className="pointer-events-none fixed -bottom-32 -right-32 h-[28rem] w-[28rem] rounded-full bg-orange-500/10 blur-[140px]" />

        {/* ── Header ── */}
        <header className="fixed top-0 z-50 w-full border-b border-white/5 bg-slate-950/80 backdrop-blur-md">
          <nav className="mx-auto flex h-16 sm:h-20 max-w-6xl items-center justify-between px-4 sm:px-6">
            <div className="flex items-center gap-3">
              {/* circular logo placeholder */}
              <div className="flex h-10 w-10 sm:h-11 sm:w-11 items-center justify-center rounded-full border-2 border-blue-500/50 bg-slate-900/80 shadow-[0_0_15px_rgba(59,130,246,0.35)]">
                <ShieldIcon className="h-5 w-5 text-blue-500" />
              </div>
              <span className="text-xl sm:text-2xl font-bold tracking-wide text-white">
                Cyber<span className="text-blue-500">Rakshak</span>
                <span className="hidden sm:inline">
                  <span className="text-white/30 mx-1">|</span>
                  <span className="text-orange-500">Rakshak</span>
                </span>
              </span>
            </div>
            <a
              href="#scanner"
              className="rounded-lg border border-blue-500/40 bg-blue-500/10 px-4 py-2 text-sm font-semibold text-blue-400 transition-all hover:bg-blue-500 hover:text-white"
            >
              Launch Scanner
            </a>
          </nav>
        </header>

        {/* Fix branding: Cyber blue, Rakshak orange — corrected in hero title below */}
        <main className="relative z-10">
          {/* ── Hero ── */}
          <section className="mx-auto max-w-4xl px-4 pt-28 sm:pt-36 pb-10 text-center">
            <p className="mb-4 text-xs sm:text-sm font-bold uppercase tracking-[0.25em] text-blue-500">
              DETECT • PROTECT • SECURE
            </p>
            <h1 className="mb-3 text-4xl sm:text-5xl md:text-6xl font-extrabold leading-tight">
              <span className="text-blue-500">Cyber</span>
              <span className="text-orange-500">Rakshak</span>
            </h1>
            <p className="mb-2 text-base sm:text-lg text-slate-300">
              AI-Powered Android Malware Detection
            </p>
            <p className="text-sm sm:text-base text-slate-400 font-medium">
              सुरक्षित डिजिटल • सक्षम भारत
            </p>
            <p className="mx-auto mt-6 max-w-2xl text-sm sm:text-base text-slate-400 leading-relaxed">
              Upload any APK to our dual-engine pipeline — static Random Forest analysis and dynamic XGBoost sandbox evaluation — for instant threat intelligence.
            </p>
          </section>

          {/* ── Core Scanner ── */}
          <section id="scanner" className="mx-auto max-w-2xl px-4 pb-20">
            <div className="rounded-3xl border border-white/10 bg-white/5 p-1.5 shadow-2xl backdrop-blur-sm">
              <div className="rounded-[1.35rem] border border-white/5 bg-slate-900/60 p-6 sm:p-10 backdrop-blur-xl">
                {scanStatus === 'idle' && (
                  <UploadZone
                    onFileAccepted={startScan}
                    error={uploadError}
                    setError={setUploadError}
                  />
                )}
                {scanStatus === 'scanning' && (
                  <ScannerProgress filename={selectedFile} progress={progress} />
                )}
                {scanStatus === 'complete' && (
                  <ResultsDashboard filename={selectedFile} onReset={resetScanner} />
                )}
              </div>
            </div>
          </section>
        </main>

        <footer className="border-t border-white/5 py-6 text-center text-xs text-slate-500">
          © 2026 CyberRakshak · React + Vite + Tailwind CSS
        </footer>
      </div>
    </>
  );
}