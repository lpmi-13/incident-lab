import {CircleHelp, ExternalLink, KeyRound, LifeBuoy, ScrollText, SquareTerminal, Workflow} from 'lucide-react'
import {useCallback, useEffect, useState} from 'react'
import {ModalOverlay} from '../components/ModalOverlay'
import {room} from '../lib/api'
import {formatRelative} from '../lib/format'
import type {Preflight, RoomStatus} from '../lib/types'
import {Debrief} from './Debrief'
import {Guide} from './Guide'
import {Notice} from './Notice'
import {SystemMap} from './SystemMap'
import {summarize} from './text'

const HINTS = 5
const CHECK_LABEL: Record<string, string> = {
    customer_journey: 'Customer requests',
    key_api: 'Key service',
    business_api: 'Business APIs',
    edge_agent: 'Edge host',
    log_ingestion: 'Log indexing',
    service_bindings: 'Services and pipeline',
    ci: 'CI server',
    dependencies: 'Service checks',
}

/** The log browser's own relative ranges, shortest first: minutes, duration and preset name. */
const RANGES: Array<[number, string, string]> = [
    [30, '30m', 'last_30_minutes'], [60, '1h', 'last_1_hour'], [180, '3h', 'last_3_hours'],
    [360, '6h', 'last_6_hours'], [720, '12h', 'last_12_hours'], [1440, '24h', 'last_24_hours'],
]
/** How far before the report the search must reach, so the lead-up to the incident stays in view. */
const LEAD_UP_MINUTES = 5

/** A filtered search in the log browser that reaches back past `since`, opened in a new tab. */
export function logsHref(query: string, since: string | null, now = Date.now()): string {
    const url = new URL('/select/vmui/', window.location.href)
    if (url.hostname.endsWith('.iximiuz.com')) url.protocol = 'https:'
    const minutes = since ? (now - Date.parse(since)) / 60_000 + LEAD_UP_MINUTES : 0
    const [, duration, preset] = RANGES.find(([length]) => length >= minutes) ?? RANGES[RANGES.length - 1]
    url.hash = '/?' + new URLSearchParams({
        query, 'g0.range_input': duration, 'g0.relative_time': preset, view: 'table',
    })
    return url.href
}

export function RoomApp() {
    const [status, setStatus] = useState<RoomStatus | null>(null)
    const [reachable, setReachable] = useState(true)
    const [health, setHealth] = useState<{result: Preflight | null; at: string} | null>(null)
    const [hints, setHints] = useState<string[]>([])
    const [dialog, setDialog] = useState<'end' | 'new' | null>(null)
    const [busy, setBusy] = useState(false)
    const [notice, setNotice] = useState<string | null>(null)

    const refresh = useCallback(async () => {
        try {
            setStatus(await room.status())
            setReachable(true)
        } catch {
            setReachable(false)
        }
    }, [])

    const checkHealth = useCallback(async () => {
        try {
            setHealth({result: await room.preflight(), at: new Date().toISOString()})
        } catch {
            setHealth({result: null, at: new Date().toISOString()})
        }
    }, [])

    useEffect(() => {
        void refresh()
        void checkHealth()
        const statusTimer = window.setInterval(refresh, 5000)
        const healthTimer = window.setInterval(checkHealth, 30000)
        return () => {
            window.clearInterval(statusTimer)
            window.clearInterval(healthTimer)
        }
    }, [refresh, checkHealth])

    const phase = status?.phase ?? null
    const inProgress = phase === 'ready' || phase === 'baseline' || phase === 'incident'
    const logsReady = Boolean(status?.logs_ready) && phase !== 'provisioning' && phase !== 'ready' && phase !== 'baseline'
    const flagged = status && logsReady ? logsHref(status.lead.query, status.incident_at) : null
    const summary = status ? summarize(status) : null

    async function nextHint() {
        try {
            const {hint} = await room.hint(hints.length + 1)
            setHints((shown) => [...shown, hint])
        } catch {
            setNotice("The hint didn't load. Try again.")
        }
    }

    async function endRun() {
        setBusy(true)
        try {
            setStatus(await room.end())
            setDialog(null)
        } catch {
            setNotice("The scenario didn't end. Try again.")
            setDialog(null)
        } finally {
            setBusy(false)
        }
    }

    async function startNew() {
        setBusy(true)
        try {
            setStatus(await room.newScenario())
            setHints([])
            setNotice(null)
            setDialog(null)
        } catch {
            setNotice("The new scenario didn't start. Try again.")
            setDialog(null)
        } finally {
            setBusy(false)
        }
    }

    return (
        <div className="room">
            <header className="room-bar">
                <div className="brand">
                    <span className="brand-mark"><LifeBuoy size={16} aria-hidden="true"/></span>
                    <div><strong>Incident Lab</strong><span>Room</span></div>
                </div>
                <div className="room-bar-end">
                    {!reachable && <span className="connection"><span className="dot unavailable"/>Room status unavailable, retrying</span>}
                    {status && <span className="muted">Scenario {status.scenario_number}</span>}
                </div>
            </header>

            <div className="room-grid">
                <main className="room-main">
                    <Notice notice={status?.notice ?? null} phase={phase}/>
                    {status?.debrief ? (
                        <Debrief debrief={status.debrief} customer={status.notice?.customer ?? null}
                                 onNewScenario={() => setDialog('new')} busy={busy || phase === 'provisioning'}/>
                    ) : null}
                    <section className="toolkit" aria-labelledby="tools-title">
                        <h2 id="tools-title">Investigation tools</h2>
                        <div className="tool-grid">
                            {flagged ? (
                                <a className="tool" href={flagged} target="_blank" rel="noopener">
                                    <ScrollText size={22} aria-hidden="true"/>
                                    <span><strong>Flagged activity</strong><span>The log search for this report</span></span>
                                    <ExternalLink size={15} className="external" aria-label="opens in a new tab"/>
                                </a>
                            ) : (
                                <div className="tool disabled" aria-disabled="true">
                                    <ScrollText size={22} aria-hidden="true"/>
                                    <span><strong>Flagged activity</strong><span>{phase === 'incident' ? 'Indexing the logs…' : 'Opens when a report arrives'}</span></span>
                                </div>
                            )}
                            <a className="tool" href="/console/" target="_blank" rel="noopener">
                                <KeyRound size={22} aria-hidden="true"/>
                                <span><strong>Key console</strong><span>Find, roll and revoke keys</span></span>
                                <ExternalLink size={15} className="external" aria-label="opens in a new tab"/>
                            </a>
                            {status?.ci_url ? (
                                <a className="tool" href={status.ci_url} target="_blank" rel="noopener">
                                    <Workflow size={22} aria-hidden="true"/>
                                    <span><strong>CI</strong><span>Pipelines, their runs and secrets</span></span>
                                    <ExternalLink size={15} className="external" aria-label="opens in a new tab"/>
                                </a>
                            ) : (
                                <div className="tool disabled" aria-disabled="true">
                                    <Workflow size={22} aria-hidden="true"/>
                                    <span><strong>CI</strong><span>Unavailable in this scenario</span></span>
                                </div>
                            )}
                            <div className="tool static">
                                <SquareTerminal size={22} aria-hidden="true"/>
                                <span><strong>Terminal</strong><span>Use the edge-01 tab for command line tools</span></span>
                            </div>
                        </div>
                    </section>
                    <SystemMap/>
                    {status && !status.debrief && (
                        <section className="hint-panel" aria-labelledby="hints-title">
                            <div className="hint-panel-head">
                                <div>
                                    <h2 id="hints-title">Hints</h2>
                                    <p>Reveal guidance as you investigate the report.</p>
                                </div>
                                {hints.length < HINTS ? (
                                    <button type="button" className="button" onClick={nextHint} disabled={phase !== 'incident'}>
                                        <CircleHelp size={14} aria-hidden="true"/>Get a hint ({hints.length + 1} of {HINTS})
                                    </button>
                                ) : <p className="muted">That's every hint.</p>}
                            </div>
                            {hints.length > 0 && <Guide logsHref={flagged} ciUrl={status.ci_url} hints={hints}
                                                        rules={status.rules}/>}
                        </section>
                    )}
                    <p className="room-footnote">
                        All identities, keys, traffic and addresses in this exercise are synthetic and stay inside the playground.
                    </p>
                </main>

                <aside className="room-rail" aria-label="Incident status and session">

                    {summary && (
                        <section className={'rail-panel outcome ' + summary.tone} aria-labelledby="outcome-title" aria-live="polite">
                            <h2 id="outcome-title"><span className={'dot ' + summary.tone}/>{summary.title}</h2>
                            {summary.lines.map((line) => <p key={line}>{line}</p>)}
                        </section>
                    )}

                    <section className="rail-panel" aria-labelledby="health-title">
                        <h2 id="health-title">Service health</h2>
                        {!health ? <p className="muted">Checking services…</p> : !health.result ? (
                            <p className="muted">The service check is unavailable.</p>
                        ) : (
                            <ul className="health">
                                {Object.entries(health.result.checks).map(([name, ok]) => (
                                    <li key={name}>
                                        <span className={'dot ' + (ok ? 'healthy' : 'unavailable')}/>
                                        {CHECK_LABEL[name] ?? name}
                                        <span className="visually-hidden">{ok ? ', healthy' : ', failing'}</span>
                                    </li>
                                ))}
                            </ul>
                        )}
                        {health && <p className="muted small">Checked {formatRelative(health.at)}</p>}
                    </section>

                    <section className="rail-panel" aria-labelledby="session-title">
                        <h2 id="session-title">Session</h2>
                        {status && <p className="muted small">{status.session_notice}</p>}
                        {notice && <p className="error-text" role="alert">{notice}</p>}
                        <div className="session-actions">
                            <button type="button" className="button" onClick={() => setDialog('end')}
                                    disabled={!inProgress || busy}>
                                End and show the debrief
                            </button>
                            <button type="button" className="button" onClick={() => setDialog('new')}
                                    disabled={phase === 'provisioning' || busy}>
                                Start a new scenario
                            </button>
                        </div>
                    </section>
                </aside>
            </div>

            {dialog === 'end' && (
                <ModalOverlay onClose={() => setDialog(null)}>
                    <div className="modal">
                        <h2>End this scenario?</h2>
                        <p>The debrief shows which keys were exposed and how. You can't change keys after this.</p>
                        <div className="modal-footer">
                            <button type="button" className="button" onClick={() => setDialog(null)}>Cancel</button>
                            <button type="button" className="button primary" onClick={endRun} disabled={busy}>
                                End and show the debrief
                            </button>
                        </div>
                    </div>
                </ModalOverlay>
            )}
            {dialog === 'new' && (
                <ModalOverlay onClose={() => setDialog(null)}>
                    <div className="modal">
                        <h2>{inProgress ? 'Discard this scenario?' : 'Start a new scenario?'}</h2>
                        <p>
                            {inProgress
                                ? "A new scenario starts with a fresh seed, and this one's debrief won't be shown."
                                : "Its report, keys and logs replace this one's."}
                        </p>
                        <div className="modal-footer">
                            <button type="button" className="button" onClick={() => setDialog(null)}>Cancel</button>
                            <button type="button" className="button primary" onClick={startNew} disabled={busy}>
                                Start a new scenario
                            </button>
                        </div>
                    </div>
                </ModalOverlay>
            )}
        </div>
    )
}
