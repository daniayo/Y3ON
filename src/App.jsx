import { useState } from 'react'
import './App.css'

const API_BASE = import.meta.env.VITE_API_URL || ''

async function analyzeGitHub(url) {
  let res
  try {
    res = await fetch(`${API_BASE}/api/analyze/github`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url.trim() }),
    })
  } catch (e) {
    const msg = e?.message || String(e)
    if (msg.includes('Failed to fetch') || msg.includes('NetworkError') || msg.includes('ECONNREFUSED')) {
      throw new Error('분석 API에 연결할 수 없습니다. 터미널에서 "npm run api"로 백엔드를 먼저 실행하세요.')
    }
    throw e
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.detail || res.statusText || '분석 요청 실패')
  }
  let data
  try {
    data = await res.json()
  } catch {
    throw new Error('API 응답 오류. 백엔드 서버(포트 8000)가 실행 중인지 확인하세요.')
  }
  return {
    id: Date.now(),
    site: data.site,
    analyzedAt: data.analyzedAt,
    sourceType: data.source_type || 'github',
    severity: data.severity,
    summary: data.summary,
    executive_summary: data.executive_summary ?? null,
    severity_counts: data.severity_counts ?? null,
    model: data.severity ? 'Trivy+Semgrep+AI' : 'Trivy+Semgrep',
    findings: data.findings || [],
    rf_report: data.rf_report ?? null,
    catboost_report: data.catboost_report ?? null,
    no_findings_report: data.no_findings_report ?? null,
    error: data.error ?? null,
  }
}

async function analyzeLocal(file) {
  const form = new FormData()
  form.append('file', file)
  let res
  try {
    res = await fetch(`${API_BASE}/api/analyze/local`, { method: 'POST', body: form })
  } catch (e) {
    const msg = e?.message || String(e)
    if (msg.includes('Failed to fetch') || msg.includes('NetworkError') || msg.includes('ECONNREFUSED')) {
      throw new Error('분석 API에 연결할 수 없습니다. 터미널에서 "npm run api"로 백엔드를 먼저 실행하세요.')
    }
    throw e
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.detail || res.statusText || '분석 요청 실패')
  }
  const data = await res.json()
  return {
    id: Date.now(),
    site: data.site || file.name,
    analyzedAt: data.analyzedAt,
    sourceType: data.source_type || 'local',
    severity: data.severity,
    summary: data.summary,
    model: data.severity ? 'Trivy+Semgrep+AI' : 'Trivy+Semgrep',
    findings: data.findings || [],
    executive_summary: data.executive_summary ?? null,
    severity_counts: data.severity_counts ?? null,
    rf_report: data.rf_report ?? null,
    catboost_report: data.catboost_report ?? null,
    no_findings_report: data.no_findings_report ?? null,
    error: data.error ?? null,
  }
}

const SEVERITY_LABELS = {
  critical: '치명',
  high: '높음',
  medium: '중간',
  low: '낮음',
  info: '정보',
}

function App() {
  const [view, setView] = useState('dashboard')
  const [url, setUrl] = useState('')
  const [localFile, setLocalFile] = useState(null)
  const [status, setStatus] = useState('idle')
  const [report, setReport] = useState(null)
  const [history, setHistory] = useState([])

  const handleAnalyzeGitHub = async () => {
    const site = url.trim() || ''
    if (!site) return
    setStatus('loading')
    try {
      const result = await analyzeGitHub(site)
      setReport(result)
      setHistory((prev) => [result, ...prev].slice(0, 10))
      setStatus('report')
    } catch (err) {
      setReport({ error: err.message, site, analyzedAt: new Date().toLocaleString('ko-KR') })
      setStatus('report')
    }
  }

  const handleAnalyzeLocal = async () => {
    if (!localFile) return
    setStatus('loading')
    try {
      const result = await analyzeLocal(localFile)
      setReport(result)
      setHistory((prev) => [result, ...prev].slice(0, 10))
      setStatus('report')
      setView('local')
      setLocalFile(null)
    } catch (err) {
      setReport({ error: err.message, site: localFile?.name ?? '파일', analyzedAt: new Date().toLocaleString('ko-KR') })
      setStatus('report')
      setView('local')
    }
  }

  const handleReset = () => {
    setStatus('idle')
    setReport(null)
    setView('dashboard')
  }

  const totalFindings = history.reduce((acc, r) => acc + (r.findings?.length ?? 0), 0)
  const criticalCount = history.reduce(
    (acc, r) => acc + (r.findings?.filter((f) => f.severity === 'critical').length ?? 0),
    0
  )

  const showReport = status === 'report' && report && (view === 'report' || view === 'analyze' || view === 'local')

  return (
    <div className="app">
      {status === 'loading' && (
        <div className="loading-overlay">
          <div className="loading-spinner" />
          <p className="loading-text">Loading..</p>
          <p className="loading-sub">Trivy · Semgrep 분석 및 AI 보고서 생성 중입니다.</p>
        </div>
      )}

      {status !== 'loading' && (
        <>
          <aside className="sidebar">
            <h1 className="sidebar-logo">Y3ON</h1>
            <nav className="sidebar-nav">
              <button
                type="button"
                className={`nav-item ${view === 'dashboard' ? 'active' : ''}`}
                onClick={() => setView('dashboard')}
              >
                대시보드
              </button>
              <button
                type="button"
                className={`nav-item ${view === 'analyze' ? 'active' : ''}`}
                onClick={() => setView('analyze')}
              >
                URL 분석
              </button>
              <button
                type="button"
                className={`nav-item ${view === 'local' ? 'active' : ''}`}
                onClick={() => setView('local')}
              >
                로컬 파일 분석
              </button>
            </nav>
            <div className="sidebar-footer">
              <span className="sidebar-version">v0.2</span>
            </div>
          </aside>

          <div className="main-wrap">
            {view === 'dashboard' && (
              <main className="dashboard">
                <header className="page-header">
                  <h2>대시보드</h2>
                  <p className="page-desc">취약점 분석 현황을 한눈에 확인하세요.</p>
                </header>

                <div className="stats-row">
                  <div className="stat-card">
                    <span className="stat-value">{history.length}</span>
                    <span className="stat-label">총 스캔 수</span>
                  </div>
                  <div className="stat-card">
                    <span className="stat-value">{totalFindings}</span>
                    <span className="stat-label">발견된 항목</span>
                  </div>
                  <div className="stat-card stat-card--warning">
                    <span className="stat-value">{criticalCount}</span>
                    <span className="stat-label">치명적</span>
                  </div>
                </div>

                <section className="recent-section">
                  <h3 className="section-title">최근 스캔</h3>
                  {history.length === 0 ? (
                    <div className="empty-state">
                      <p>아직 스캔 기록이 없습니다.</p>
                      <div className="empty-cta-row">
                        <button type="button" className="empty-cta" onClick={() => setView('analyze')}>
                          URL 분석
                        </button>
                        <button type="button" className="empty-cta empty-cta--outline" onClick={() => setView('local')}>
                          로컬 파일 분석
                        </button>
                      </div>
                    </div>
                  ) : (
                    <ul className="recent-list">
                      {history.map((r) => (
                        <li key={r.id} className="recent-item">
                          <div className="recent-site">
                            {r.sourceType === 'local' ? '📁 ' : ''}{r.site}
                          </div>
                          <div className="recent-meta">
                            <span>{r.analyzedAt}</span>
                            <span className="recent-count">{r.findings?.length ?? 0}건</span>
                          </div>
                          <button
                            type="button"
                            className="recent-view"
                            onClick={() => {
                              setReport(r)
                              setView('report')
                              setStatus('report')
                            }}
                          >
                            보기
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              </main>
            )}

            {view === 'analyze' && (
              <>
                <header className="header">
                  <h2 className="page-title">URL 분석 (GitHub)</h2>
                  <div className="search-row">
                    <input
                      type="text"
                      className="search-input"
                      placeholder="GitHub 저장소 URL 또는 파일 blob URL 입력"
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleAnalyzeGitHub()}
                    />
                    <button type="button" className="analyze-btn" onClick={handleAnalyzeGitHub} disabled={!url.trim()}>
                      분석
                    </button>
                  </div>
                </header>

                {!showReport && (
                  <main className="report report--empty">
                    <div className="empty-state">
                      <p>GitHub 저장소 URL 또는 파일(blob) URL을 입력한 뒤 「분석」을 누르세요.</p>
                      <p className="empty-hint">예: https://github.com/user/repo/blob/main/docker-compose.yaml</p>
                    </div>
                  </main>
                )}
              </>
            )}

            {view === 'local' && (
              <>
                <header className="header">
                  <h2 className="page-title">로컬 파일 분석</h2>
                  <div className="upload-row">
                    <label className="file-label">
                      <input
                        type="file"
                        className="file-input"
                        onChange={(e) => setLocalFile(e.target.files?.[0] || null)}
                        accept="*"
                      />
                      <span className="file-button">파일 선택</span>
                      <span className="file-name">{localFile ? localFile.name : '선택된 파일 없음'}</span>
                    </label>
                    <button
                      type="button"
                      className="analyze-btn"
                      onClick={handleAnalyzeLocal}
                      disabled={!localFile}
                    >
                      분석
                    </button>
                  </div>
                </header>

                {!showReport && (
                  <main className="report report--empty">
                    <div className="empty-state">
                      <p>분석할 파일을 선택한 뒤 「분석」을 누르세요.</p>
                      <p className="empty-hint">Trivy · Semgrep으로 취약점·설정·시크릿 스캔 후 AI 보고서를 생성합니다.</p>
                    </div>
                  </main>
                )}
              </>
            )}

            {showReport && report && (
              <main className="report">
                <div className="report-header">
                  <h2>취약점 분석 보고서</h2>
                  <button type="button" className="reset-btn" onClick={handleReset}>
                    새 분석
                  </button>
                </div>
                <>
                  <section className="report-target">
                    <h4 className="report-target-title">
                      {report.sourceType === 'local' ? '업로드한 파일' : '분석 대상'}
                    </h4>
                    <p className="report-target-name">{report.site}</p>
                    <div className="report-meta">
                      <span>분석 시각: {report.analyzedAt}</span>
                      {report.severity && report.severity !== 'NONE' && (
                        <span className="severity-badge">위험도: {report.severity}</span>
                      )}
                      {!report.error && (
                        <span className="model-status">{report.model || 'Trivy+Semgrep'}</span>
                      )}
                    </div>
                  </section>
                  {report.error && (
                    <div className="report-error-block">
                      <p className="report-error">{report.error}</p>
                    </div>
                  )}
                  {!report.error && (
                    <>
                      {report.executive_summary && (
                        <section className="report-section report-executive">
                          <h3 className="report-section-title">1. 요약</h3>
                          <p className="report-executive-text">{report.executive_summary}</p>
                        </section>
                      )}
                      {report.severity_counts && (
                        <section className="report-section">
                          <h3 className="report-section-title">2. 위험도 현황</h3>
                          <div className="severity-cards">
                            {['critical', 'high', 'medium', 'low', 'info'].map((sev) => (
                              <div key={sev} className={`severity-card severity-card--${sev}`}>
                                <span className="severity-card-value">{report.severity_counts[sev] ?? 0}</span>
                                <span className="severity-card-label">{SEVERITY_LABELS[sev] ?? sev}</span>
                              </div>
                            ))}
                          </div>
                        </section>
                      )}
                      {report.summary && (
                        <section className="report-section">
                          <h3 className="report-section-title">분석 개요</h3>
                          <p className="report-summary">{report.summary}</p>
                        </section>
                      )}
                      {(report.no_findings_report || report.findings?.length === 0) && (
                        <section className="report-block report-block--success">
                          <h3 className="report-section-title">AI 분석 보고서</h3>
                          <div className="report-pre report-pre--multiline">
                            {(report.no_findings_report || '취약점 발견 없음').split('\n\n').map((p, i) => (
                              <p key={i} className="report-para">{p}</p>
                            ))}
                          </div>
                        </section>
                      )}
                      {report.findings?.length > 0 && (
                        <section className="report-section">
                          <h3 className="report-section-title">3. 상세 탐지 목록 ({report.findings.length}건)</h3>
                          <div className="findings-table-wrap">
                            <table className="findings-table">
                              <thead>
                                <tr>
                                  <th>심각도</th>
                                  <th>도구</th>
                                  <th>CVE / 규칙</th>
                                  <th>파일</th>
                                  <th>설명</th>
                                </tr>
                              </thead>
                              <tbody>
                                {report.findings.map((f) => (
                                  <tr key={f.id} className={`finding-row severity-${f.severity}`}>
                                    <td><span className={`badge severity-${f.severity}`}>{SEVERITY_LABELS[f.severity] ?? f.severity}</span></td>
                                    <td>{f.tool || '—'}</td>
                                    <td className="finding-title-cell">{f.title}</td>
                                    <td className="finding-file-cell">{f.file_path || '—'}</td>
                                    <td className="finding-desc-cell">{f.description}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </section>
                      )}
                      {report.rf_report && (
                        <section className="report-block">
                          <h3 className="report-section-title">4. RF + OpenAI 종합 보고서</h3>
                          <div className="report-pre report-pre--multiline">
                            {report.rf_report.split('\n\n').map((p, i) => (
                              <p key={i} className="report-para">{p}</p>
                            ))}
                          </div>
                        </section>
                      )}
                      {report.catboost_report && (
                        <section className="report-block">
                          <h3 className="report-section-title">5. CatBoost + OpenAI 종합 보고서</h3>
                          <div className="report-pre report-pre--multiline">
                            {report.catboost_report.split('\n\n').map((p, i) => (
                              <p key={i} className="report-para">{p}</p>
                            ))}
                          </div>
                        </section>
                      )}
                    </>
                  )}
                </>
              </main>
            )}
          </div>
        </>
      )}
    </div>
  )
}

export default App
