import { useState } from 'react'
import {
  AlertTriangle, CheckCircle, ChevronDown, ChevronUp,
  ExternalLink, Sparkles, RefreshCw, Shield, Copy, Check
} from 'lucide-react'
import SeverityBadge from './SeverityBadge'
import { getRemediation } from '../utils/api'

export default function KeyResultCard({ result }) {
  const [expanded, setExpanded] = useState(result.leaked)
  const [remediation, setRemediation] = useState(null)
  const [loadingRem, setLoadingRem] = useState(false)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState(null)

  const handleRemediation = async () => {
    setLoadingRem(true)
    setError(null)
    try {
      const data = await getRemediation(result)
      setRemediation(data.remediation)
    } catch (e) {
      setError('Failed to get remediation advice. Check your Anthropic API key.')
    }
    setLoadingRem(false)
  }

  const copyMasked = () => {
    navigator.clipboard.writeText(result.masked_value)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <div className={`bg-gray-900 border rounded-xl mb-3 overflow-hidden ${result.leaked ? 'border-red-900' : 'border-gray-800'}`}>

      {/* Header row */}
      <button
        onClick={() => setExpanded(e => !e)}
        className="w-full flex items-center gap-3 p-4 text-left hover:bg-gray-800 transition-colors"
      >
        {result.leaked
          ? <AlertTriangle size={18} className="text-red-400 shrink-0" />
          : <CheckCircle size={18} className="text-emerald-500 shrink-0" />
        }

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className="font-mono text-sm font-medium text-white">
              {result.var_name}
            </span>
            <SeverityBadge severity={result.severity} />
            {result.leaked && (
              <span className="text-xs bg-red-950 text-red-400 border border-red-900 px-2 py-0.5 rounded-md">
                ⚠ {result.leak_count} source{result.leak_count !== 1 ? 's' : ''}
              </span>
            )}
          </div>
          <div className="text-xs text-gray-500">
            {result.key_name} — {result.service}
          </div>
        </div>

        {expanded
          ? <ChevronUp size={16} className="text-gray-500 shrink-0" />
          : <ChevronDown size={16} className="text-gray-500 shrink-0" />
        }
      </button>

      {/* Expanded detail */}
      {expanded && (
        <div className="border-t border-gray-800 p-4 space-y-4">

          {/* Masked value + entropy */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <div className="text-xs text-gray-500 mb-1">Masked value</div>
              <div className="flex items-center gap-2">
                <code className="font-mono text-xs bg-gray-950 px-3 py-1.5 rounded-lg text-gray-300 flex-1 truncate">
                  {result.masked_value}
                </code>
                <button
                  onClick={copyMasked}
                  className="p-1.5 bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
                >
                  {copied
                    ? <Check size={13} className="text-emerald-400" />
                    : <Copy size={13} className="text-gray-400" />
                  }
                </button>
              </div>
            </div>
            <div>
              <div className="text-xs text-gray-500 mb-1">
                Entropy — {result.entropy > 4 ? '(high — likely real)' : '(low — may be placeholder)'}
              </div>
              <div className="flex items-center gap-2">
                <div className="flex-1 h-1.5 bg-gray-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-gradient-to-r from-blue-500 to-red-500 rounded-full"
                    style={{ width: `${Math.min((result.entropy / 6) * 100, 100)}%` }}
                  />
                </div>
                <span className="font-mono text-xs text-gray-400">{result.entropy}</span>
              </div>
            </div>
          </div>

          {/* Description */}
          <div className="text-xs text-gray-500 bg-gray-950 px-3 py-2 rounded-lg">
            {result.description}
          </div>

          {/* Leak sources */}
          {result.leaked ? (
            <div>
              <div className="text-xs font-medium text-gray-400 mb-2 flex items-center gap-1.5">
                <AlertTriangle size={12} className="text-red-400" />
                Found on {result.leak_count} public source{result.leak_count !== 1 ? 's' : ''}
              </div>
              <div className="space-y-2">
                {result.leak_sources.map((src, i) => (
                  <div key={i} className="flex items-start gap-3 bg-gray-950 rounded-lg px-3 py-2.5">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-0.5">
                        <span className="text-sm font-medium text-white">{src.site}</span>
                        {src.found_at && (
                          <span className="text-xs text-gray-600">
                            {src.found_at.split('T')[0]}
                          </span>
                        )}
                      </div>
                      {src.file_path && (
                        <div className="font-mono text-xs text-gray-500 truncate">
                          {src.file_path}
                        </div>
                      )}
                    </div>
                    {src.url && (
                      
                        <a href={src.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-gray-500 hover:text-white transition-colors shrink-0"
                        >
                        <ExternalLink size={14} />
                      </a>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 bg-emerald-950 border border-emerald-900 rounded-lg px-3 py-2.5">
              <Shield size={14} className="text-emerald-500 shrink-0" />
              <span className="text-sm text-emerald-400">
                No public leaks detected. Keep rotating keys regularly.
              </span>
            </div>
          )}

          {/* Remediation section */}
          {result.leaked && (
            <div>
              {result.revoke_url && (
                
                <a href={result.revoke_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs text-red-400 hover:text-red-300 mb-3 transition-colors"
                >
                  <ExternalLink size={11} />
                  Revoke at {new URL(result.revoke_url).hostname}
                </a>
              )}

              <button
                onClick={handleRemediation}
                disabled={loadingRem}
                className="w-full flex items-center justify-center gap-2 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-sm font-medium px-4 py-2.5 rounded-lg transition-colors disabled:opacity-50"
              >
                {loadingRem
                  ? <><RefreshCw size={14} className="animate-spin" /> Getting advice…</>
                  : remediation
                  ? <><RefreshCw size={14} /> Refresh AI advice</>
                  : <><Sparkles size={14} className="text-yellow-400" /> Get AI remediation steps</>
                }
              </button>

              {error && (
                <div className="mt-3 text-xs text-red-400 bg-red-950 border border-red-900 rounded-lg px-3 py-2">
                  {error}
                </div>
              )}

              {remediation && (
                <div className="mt-3 bg-gray-950 border border-gray-800 rounded-lg p-4 text-sm text-gray-300 leading-relaxed whitespace-pre-wrap font-mono text-xs">
                  {remediation}
                </div>
              )}
            </div>
          )}

          {/* Sources checked */}
          {result.sources_checked?.length > 0 && (
            <div className="text-xs text-gray-600 flex items-center gap-1.5">
              <CheckCircle size={11} />
              Checked: {result.sources_checked.join(', ')}
            </div>
          )}

        </div>
      )}
    </div>
  )
}