import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'

const PAGE_SIZE = 10
const labels = { pending_review: 'Awaiting review', approved: 'Approved', rejected: 'Rejected' }
const hypotheses = {
  credential_phishing: 'Possible credential phishing',
  payment_fraud: 'Possible payment fraud',
  suspicious_link: 'Suspicious link',
  inconclusive: 'Inconclusive',
}
const date = (value) => new Date(value).toLocaleString(undefined, {
  dateStyle: 'medium', timeStyle: 'short',
})

async function request(path, data) {
  const response = await fetch(path, data && {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  })
  const result = await response.json()
  if (!response.ok) {
    const message = Array.isArray(result.detail) ? result.detail[0]?.msg : result.detail
    throw new Error(message || 'The request could not be completed.')
  }
  return result
}

function Report({ report, onReview, busy }) {
  const [note, setNote] = useState('')
  return (
    <article className="panel report">
      <div className="report-heading">
        <div><h2>Investigation report</h2><p className="muted">{date(report.created_at)}</p></div>
        <span className={`risk risk-${report.risk_level}`}>{report.risk_level} risk</span>
      </div>
      <p>{report.message}</p>
      {report.assessment && <p><strong>Hosted assessment</strong> · {hypotheses[report.assessment.hypothesis]}
        {report.assessment.indicators.length > 0 && <span className="muted"> · {report.assessment.indicators.join(', ')}</span>}</p>}
      {report.evidence.length > 0 && (
        <ul className="evidence">
          {report.evidence.map((item) => (
            <li key={item.indicator}>
              <strong>{item.indicator}</strong>
              <blockquote>{item.quote}</blockquote>
              <p>{item.guidance}</p>
            </li>
          ))}
        </ul>
      )}
      <p className="recommendation">{report.recommendation}</p>
      {report.input_type === 'email' && (
        <div className="baseline">
          <strong>{report.baseline
            ? `Dataset-positive score · ${(report.baseline.dataset_positive_score * 100).toFixed(1)}%`
            : 'Email baseline unavailable'}</strong>
          {report.baseline && <p className="muted">{report.baseline.limitation}</p>}
        </div>
      )}
      <section className="review">
        <h3>Analyst decision</h3>
        {report.review ? (
          <><p><strong>{labels[report.status]}</strong> · {date(report.review.reviewed_at)}</p>
            <p className="note">{report.review.note}</p></>
        ) : (
          <>
            <label htmlFor="review-note">Review note</label>
            <textarea id="review-note" rows="3" maxLength="1000" value={note}
              onChange={(event) => setNote(event.target.value)} />
            <div className="actions">
              <button disabled={busy || !note.trim()} onClick={() => onReview('approve', note)}>Approve finding</button>
              <button className="secondary" disabled={busy || !note.trim()}
                onClick={() => onReview('reject', note)}>Reject finding</button>
            </div>
          </>
        )}
      </section>
    </article>
  )
}

function App() {
  const [type, setType] = useState('email')
  const [content, setContent] = useState('')
  const [reports, setReports] = useState([])
  const [selected, setSelected] = useState(null)
  const [offset, setOffset] = useState(0)
  const [revision, setRevision] = useState(0)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    setLoading(true)
    request(`/investigations?limit=${PAGE_SIZE + 1}&offset=${offset}`)
      .then((items) => { if (active) setReports(items) })
      .catch((failure) => { if (active) setError(failure.message) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [offset, revision])

  async function run(action) {
    setBusy(true)
    setError('')
    try {
      await action()
    } catch (failure) {
      setError(failure.message)
    } finally {
      setBusy(false)
    }
  }

  function submit(event) {
    event.preventDefault()
    run(async () => {
      setSelected(await request('/analyze', { input_type: type, content }))
      setContent('')
      setOffset(0)
      setRevision((value) => value + 1)
    })
  }

  function review(decision, note) {
    run(async () => {
      setSelected(await request(`/investigations/${selected.investigation_id}/review`, { decision, note }))
      setRevision((value) => value + 1)
    })
  }

  return (
    <>
      <header><div className="brand"><span aria-hidden="true">S</span> Sentinel AI</div></header>
      <main>
        <h1>Investigations</h1>
        {error && <div className="error" role="alert">{error}</div>}
        <div className="workspace">
          <div className="stack">
            <form className="panel" onSubmit={submit}>
              <h2>New investigation</h2>
              <label htmlFor="input-type">Input type</label>
              <select id="input-type" value={type} onChange={(event) => setType(event.target.value)}>
                <option value="email">Email</option><option value="url">URL text</option><option value="alert">Security alert</option>
              </select>
              <label htmlFor="content">Content</label>
              <textarea id="content" rows="7" required minLength="10" maxLength="10000" value={content}
                onChange={(event) => setContent(event.target.value)} />
              <button disabled={busy || content.trim().length < 10}>{busy ? 'Working…' : 'Analyze submission'}</button>
            </form>
            <section className="panel">
              <h2>History</h2>
              {loading ? <p role="status">Loading investigations…</p> : reports.length === 0 && <p className="muted">No investigations on this page.</p>}
              <ul className="history">
                {reports.slice(0, PAGE_SIZE).map((item) => (
                  <li key={item.investigation_id}>
                    <button className="history-item" disabled={busy || loading}
                      aria-current={selected?.investigation_id === item.investigation_id ? 'true' : undefined}
                      onClick={() => run(async () => setSelected(await request(`/investigations/${item.investigation_id}`)))}>
                      <span><strong>{item.input_type}</strong><small>{date(item.created_at)}</small></span>
                      <span>{labels[item.status]}</span>
                    </button>
                  </li>
                ))}
              </ul>
              {(offset > 0 || reports.length > PAGE_SIZE) && (
                <div className="actions">
                  <button className="secondary" disabled={loading || offset === 0} onClick={() => setOffset(offset - PAGE_SIZE)}>Previous</button>
                  <button className="secondary" disabled={loading || reports.length <= PAGE_SIZE} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
                </div>
              )}
            </section>
          </div>
          {selected ? <Report key={selected.investigation_id} report={selected} onReview={review} busy={busy} />
            : <section className="panel empty"><h2>Investigation report</h2><p>Submit content or select an investigation from history.</p></section>}
        </div>
      </main>
    </>
  )
}

createRoot(document.getElementById('root')).render(<App />)
