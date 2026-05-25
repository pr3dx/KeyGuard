export default function SeverityBadge({ severity }) {
    const styles = {
        critical: 'bg-red-950 text-red-400 border border-red-900',
        high: 'bg-orange-950 text-orange-400 border border-orange-900',
        medium: 'bg-yellow-950 text-yellow-400 border border-yellow-900',
        low: 'bg-blue-950 text-blue-400 border border-blue-900',
    }
    
    return (
        <span className={`${styles[severity] || styles.low} text-xs px-2 py-0.5 rounded-md font-mono`}>
            {severity}
        </span>
  )
}