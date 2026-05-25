import { useState, useCallback } from 'react'
import { useDropzone } from 'react-dropzone'
import {
  ShieldAlert, Upload, FileText, Radar,
  AlertTriangle, CheckCircle, RefreshCw, Lock
} from 'lucide-react'
import KeyResultCard from './components/KeyResultCard'
import { scanENV } from './utils/api'

const DEMO_ENV = `# Production .env
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz12
OPENAI_API_KEY=sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz
STRIPE_SECRET_KEY=sk_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
GOOGLE_API_KEY=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345678
SLACK_BOT_TOKEN=xoxb-0000000000-0000000000-xxxxxxxxxxxxxxxxxxxxxxxx
DATABASE_PASSWORD=s3cr3t-Production-DB-P@ssw0rd
JWT_SECRET=myJWTSuperSecretKeyUsedForSigning2024`

const SCAN_STAGES = [
  'Parsing keys and detecting formats…',
  'Querying GitHub code search…',
  'Scanning grep.app repository index…',
  'Checking public cloud storage…',
  'Compiling leak report…',
]

export default function App() {
  const [view, setView] = useState('upload')
  const [content, setContent] = useState('')
  const [results, setResults] = useState(null)
  const [scanStage, setScanStage] = useState(0)
  const [error, setError] = useState(null)

  const onDrop = useCallback((files) => {
    const file = files[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (e) => setContent(e.target.result)
    reader.readAsText(file)
  }, [])

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: { 'text/plain': ['.env', '.txt'] },
    multiple: false,
    noClick: true,
  })

  const handleScan = async () => {
    if (!content.trim()) return
    setError(null)
    setView('scanning')
    setScanStage(0)

    const interval = setInterval(() => {
      setScanStage(s => Math.min(s + 1, SCAN_STAGES.length - 1))
    }, 800)

    try {
      const data = await scanENV(content)
      clearInterval(interval)
      setResults(data)
      setView('results')
    } catch (err) {
      clearInterval(interval)
      setError(err.response?.data?.detail || 'Scan failed. Is the backend running?')
      setView('upload')
    }
  }

  const reset = () => {
    setView('upload')
    setResults(null)
    setContent('')
    setError(null)
  }

  // ── Upload view ──────────────────────────────────────────────
  if (view === 'upload') {
    return (
      <div className="min-h-screen bg-gray-950 text-white">
        <nav className="border-b border-gray-800 px-6 py-4 flex items-center gap-3">
          <ShieldAlert size={22} className="text-red-500" />
          <span className="font-semibold text-lg">KeyGuard</span>
          <span className="text-xs text-gray-600 bg-gray-900 border border-gray-800 px-2 py-0.5 rounded-full">
            v1.0
          </span>
        </nav>

        <main className="max-w-2xl mx-auto px-6 py-12">
          <h1 className="text-3xl font-semibold mb-3 leading-tight">
            Are your API keys{' '}
            <span className="text-red-500">already out there?</span>
          </h1>
          <p className="text-gray-400 text-base leading-relaxed mb-8">
            Paste your <code className="font-mono text-sm bg-gray-900 px-1.5 py-0.5 rounded">.env</code> file
            and KeyGuard will scan GitHub and grep.app for leaked secrets — then give
            you AI-powered remediation steps.
          </p>

          {/* Feature pills */}
          <div className="flex flex-wrap gap-2 mb-8">
            {[
              { icon: <Radar size={13} />, label: 'Real GitHub scan' },
              { icon: <ShieldAlert size={13} />, label: '10 key types detected' },
              { icon: <CheckCircle size={13} />, label: 'AI remediation via Claude' },
            ].map(f => (
              <div key={f.label} className="flex items-center gap-1.5 text-xs text-gray-400 bg-gray-900 border border-gray-800 px-3 py-1.5 rounded-full">
                {f.icon}{f.label}
              </div>
            ))}
          </div>

          {/* Error */}
          {error && (
            <div className="flex items-center gap-2 bg-red-950 border border-red-900 rounded-xl px-4 py-3 mb-4 text-sm text-red-400">
              <AlertTriangle size={15} className="shrink-0" />
              {error}
            </div>
          )}

          {/* Textarea card */}
          <div
            {...getRootProps()}
            className={`bg-gray-900 border rounded-xl overflow-hidden mb-3 ${isDragActive ? 'border-blue-500' : 'border-gray-800'}`}
          >
            <input {...getInputProps()} />
            <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-800">
              <div className="flex items-center gap-2 text-xs text-gray-500">
                <FileText size={13} />
                <span className="font-mono">.env</span>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => setContent(DEMO_ENV)}
                  className="text-xs text-gray-400 hover:text-white bg-gray-800 hover:bg-gray-700 px-3 py-1 rounded-lg transition-colors"
                >
                  Load demo
                </button>
                <label className="text-xs text-gray-400 hover:text-white bg-gray-800 hover:bg-gray-700 px-3 py-1 rounded-lg transition-colors cursor-pointer flex items-center gap-1.5">
                  <Upload size={12} /> Upload file
                  <input
                    type="file"
                    accept=".env,.txt"
                    className="hidden"
                    onChange={e => onDrop([...e.target.files])}
                  />
                </label>
              </div>
            </div>

            {isDragActive && (
              <div className="p-8 text-center text-blue-400 font-medium">
                Drop your .env file here
              </div>
            )}

            {!isDragActive && (
              <textarea
                value={content}
                onChange={e => setContent(e.target.value)}
                placeholder={'# Paste your .env content here\nAPI_KEY=your_key_here\nSECRET=another_secret'}
                className="w-full min-h-48 p-4 bg-transparent font-mono text-sm text-gray-300 placeholder-gray-700 resize-y outline-none"
                spellCheck={false}
              />
            )}
          </div>

          {/* Privacy note */}
          <div className="flex items-center gap-2 text-xs text-gray-600 mb-5">
            <Lock size={12} />
            Pattern detection runs locally. Raw key values are never logged or stored.
          </div>

          <button
            onClick={handleScan}
            disabled={!content.trim()}
            className="w-full flex items-center justify-center gap-2 bg-red-600 hover:bg-red-500 disabled:opacity-40 disabled:cursor-not-allowed text-white font-medium py-3 rounded-xl transition-colors text-base"
          >
            <Radar size={18} />
            Scan for leaks
          </button>
        </main>
      </div>
    )
  }

  // ── Scanning view ────────────────────────────────────────────
  if (view === 'scanning') {
    return (
      <div className="min-h-screen bg-gray-950 text-white flex flex-col items-center justify-center px-6">
        <div className="w-16 h-16 rounded-full bg-red-950 border border-red-900 flex items-center justify-center mb-6">
          <Radar size={28} className="text-red-400 animate-spin" />
        </div>
        <h2 className="text-xl font-semibold mb-2">Scanning the internet…</h2>
        <p className="font-mono text-sm text-gray-500 mb-8 text-center">
          {SCAN_STAGES[scanStage]}
        </p>
        <div className="w-full max-w-sm h-1 bg-gray-800 rounded-full overflow-hidden">
          <div
            className="h-full bg-red-500 rounded-full transition-all duration-700"
            style={{ width: `${((scanStage + 1) / SCAN_STAGES.length) * 100}%` }}
          />
        </div>
      </div>
    )
  }

  // ── Results view ─────────────────────────────────────────────
  const leaked = results.results.filter(r => r.leaked)
  const clean = results.results.filter(r => !r.leaked)

  return (
    <div className="min-h-screen bg-gray-950 text-white">
      <nav className="border-b border-gray-800 px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <ShieldAlert size={22} className="text-red-500" />
          <span className="font-semibold text-lg">KeyGuard</span>
        </div>
        <button
          onClick={reset}
          className="flex items-center gap-2 text-sm text-gray-400 hover:text-white bg-gray-900 border border-gray-800 hover:bg-gray-800 px-4 py-2 rounded-lg transition-colors"
        >
          <RefreshCw size={14} /> Scan again
        </button>
      </nav>

      <main className="max-w-3xl mx-auto px-6 py-8">

        {/* Summary cards */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-6">
          {[
            { label: 'Keys scanned', value: results.keys_detected, color: 'text-white' },
            { label: 'Leaks found', value: results.leaks_found, color: results.leaks_found > 0 ? 'text-red-400' : 'text-emerald-400' },
            { label: 'Critical', value: results.critical_count, color: results.critical_count > 0 ? 'text-red-400' : 'text-gray-500' },
            { label: 'Clean', value: clean.length, color: 'text-emerald-400' },
          ].map(s => (
            <div key={s.label} className="bg-gray-900 border border-gray-800 rounded-xl p-4">
              <div className="text-xs text-gray-500 mb-1">{s.label}</div>
              <div className={`text-2xl font-semibold ${s.color}`}>{s.value}</div>
            </div>
          ))}
        </div>

        {/* Alert banner */}
        {leaked.length > 0 ? (
          <div className="flex items-start gap-3 bg-red-950 border border-red-900 rounded-xl px-4 py-3 mb-6">
            <AlertTriangle size={18} className="text-red-400 shrink-0 mt-0.5" />
            <div>
              <div className="text-sm font-medium text-red-400 mb-0.5">
                {leaked.length} key{leaked.length !== 1 ? 's' : ''} found on the public internet
              </div>
              <div className="text-xs text-red-500">
                Treat all leaked keys as compromised. Revoke and rotate immediately.
              </div>
            </div>
          </div>
        ) : (
          <div className="flex items-center gap-3 bg-emerald-950 border border-emerald-900 rounded-xl px-4 py-3 mb-6">
            <CheckCircle size={18} className="text-emerald-500 shrink-0" />
            <div className="text-sm text-emerald-400">
              No leaks detected. Keep rotating keys regularly as good practice.
            </div>
          </div>
        )}

        {/* Leaked keys */}
        {leaked.length > 0 && (
          <div className="mb-6">
            <h3 className="text-sm font-medium text-red-400 mb-3 flex items-center gap-2">
              <AlertTriangle size={14} /> Leaked keys ({leaked.length})
            </h3>
            {leaked.map(r => <KeyResultCard key={r.var_name} result={r} />)}
          </div>
        )}

        {/* Clean keys */}
        {clean.length > 0 && (
          <div>
            <h3 className="text-sm font-medium text-gray-500 mb-3 flex items-center gap-2">
              <CheckCircle size={14} /> Clean keys ({clean.length})
            </h3>
            {clean.map(r => <KeyResultCard key={r.var_name} result={r} />)}
          </div>
        )}
      </main>
    </div>
  )
}