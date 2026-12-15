import {History, X} from 'lucide-react'
import {useEffect, useState} from 'react'
import {DateTime} from '../components/DateTime'
import {EmptyState} from '../components/EmptyState'
import {StatusBadge} from '../components/StatusBadge'
import {Tabs} from '../components/Tabs'
import {api} from '../lib/api'
import {ENV_LABEL, formatDateTime, formatRelative} from '../lib/format'
import type {KeyEvent, KeyRow} from '../lib/types'

type Tab = 'details' | 'audit'

function actorLabel(event: KeyEvent): string {
    if (event.actor_kind === 'learner') return 'You'
    if (event.actor_kind === 'engineer') return event.actor_name ?? 'An engineer'
    return 'System'
}

function eventLabel(event: KeyEvent): string {
    const details = event.details
    switch (event.event) {
        case 'key_created':
            return details.replaces_id ? 'Created as a replacement' : 'Key created'
        case 'key_rolled': {
            const expires = typeof details.expires_at === 'string' ? formatDateTime(details.expires_at) : null
            return expires ? `Rolled; this key expires ${expires}` : 'Rolled; this key stays active until revoked'
        }
        case 'key_revoked':
            return 'Key revoked'
        case 'scope_granted':
            return `Scope granted: ${String(details.scope)}`
        case 'scope_confirmed':
            return `Scope confirmed: ${String(details.scope)}`
        default:
            return event.event.replace(/_/g, ' ')
    }
}

export function KeyInspector({row, rows, actionsEnabled, onClose, onSelect, onRoll, onRevoke, refreshToken}: {
    row: KeyRow
    rows: KeyRow[]
    actionsEnabled: boolean
    onClose: () => void
    onSelect: (id: string) => void
    onRoll: () => void
    onRevoke: () => void
    refreshToken: number
}) {
    const [tab, setTab] = useState<Tab>('details')
    const [events, setEvents] = useState<KeyEvent[] | null>(null)
    const [eventsError, setEventsError] = useState(false)
    const replacedBy = rows.filter((candidate) => candidate.replaces_id === row.credential_id)

    useEffect(() => {
        let cancelled = false
        api.key(row.credential_id)
            .then((result) => {
                if (!cancelled) {
                    setEvents(result.events)
                    setEventsError(false)
                }
            })
            .catch(() => !cancelled && setEventsError(true))
        return () => {
            cancelled = true
        }
    }, [row.credential_id, refreshToken])

    return (
        <aside className="inspector" aria-label="Key details">
            <div className="inspector-header">
                <div>
                    <h2>{row.name}</h2>
                    <p>{row.owner}</p>
                </div>
                <button type="button" className="icon-btn" onClick={onClose} aria-label="Close key details">
                    <X size={15} aria-hidden="true"/>
                </button>
            </div>
            <Tabs idPrefix="key" label="Key views" active={tab} onChange={setTab}
                  tabs={[{id: 'details', label: 'Details'}, {id: 'audit', label: 'Audit'}]}/>
            {tab === 'details' ? (
                <div id="key-panel-details" role="tabpanel" aria-labelledby="key-tab-details">
                    <div className="inspector-section">
                        <dl className="facts">
                            <dt>Status</dt>
                            <dd>
                                <StatusBadge status={row.status}/>
                                {row.status === 'expiring' && <span className="muted"> {formatRelative(row.expires_at)}</span>}
                                {row.status === 'expired' && <span className="muted"> <DateTime value={row.expires_at}/></span>}
                                {row.status === 'revoked' && <span className="muted"> <DateTime value={row.revoked_at}/></span>}
                            </dd>
                            <dt>Environment</dt>
                            <dd><span className={'env-tag ' + row.env}>{ENV_LABEL[row.env]}</span></dd>
                            <dt>Owner</dt>
                            <dd>{row.owner} <span className="muted">({row.kind === 'service' ? 'service' : 'person'})</span></dd>
                            <dt>Scopes</dt>
                            <dd>{row.scopes.join(', ') || 'None'}</dd>
                            <dt>Last used</dt>
                            <dd><DateTime value={row.last_used_at} relative/></dd>
                            <dt>Created</dt>
                            <dd><DateTime value={row.created_at}/></dd>
                            <dt>Key ID</dt>
                            <dd className="mono">{row.credential_id}</dd>
                            <dt>SHA-256</dt>
                            <dd className="mono hash">{row.key_hash}</dd>
                            {row.replaces_id && <>
                                <dt>Replaces</dt>
                                <dd><button type="button" className="link mono" onClick={() => onSelect(row.replaces_id!)}>{row.replaces_id}</button></dd>
                            </>}
                            {replacedBy.length > 0 && <>
                                <dt>Replaced by</dt>
                                <dd>{replacedBy.map((next) => (
                                    <button key={next.credential_id} type="button" className="link mono"
                                            onClick={() => onSelect(next.credential_id)}>{next.credential_id}</button>
                                ))}</dd>
                            </>}
                        </dl>
                    </div>
                    <div className="inspector-section actions">
                        {actionsEnabled ? (
                            <>
                                <button type="button" className="button primary" onClick={onRoll}>Roll key</button>
                                {row.status !== 'revoked' &&
                                    <button type="button" className="button danger" onClick={onRevoke}>Revoke key</button>}
                            </>
                        ) : (
                            <p className="muted">Keys can be changed only while an incident is under way.</p>
                        )}
                    </div>
                </div>
            ) : (
                <div id="key-panel-audit" role="tabpanel" aria-labelledby="key-tab-audit" className="inspector-section">
                    {eventsError && <p className="error-text">The key's history is unavailable. It refreshes automatically.</p>}
                    {events && events.length === 0 && <EmptyState icon={History} title="No changes recorded"/>}
                    {events && events.length > 0 && (
                        <ol className="audit">
                            {[...events].reverse().map((event) => (
                                <li key={event.event_id}>
                                    <span className="audit-what">{eventLabel(event)}</span>
                                    <span className="audit-who">{actorLabel(event)}</span>
                                    <span className="audit-when"><DateTime value={event.occurred_at}/></span>
                                </li>
                            ))}
                        </ol>
                    )}
                </div>
            )}
        </aside>
    )
}
