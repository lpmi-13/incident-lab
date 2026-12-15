import {ExternalLink, FlaskConical, KeyRound, LayoutDashboard, ScrollText, Search, SearchX, X} from 'lucide-react'
import {useCallback, useEffect, useMemo, useState} from 'react'
import {DateTime} from '../components/DateTime'
import {EmptyState} from '../components/EmptyState'
import {StatusBadge} from '../components/StatusBadge'
import {api} from '../lib/api'
import {ENV_LABEL, hashPrefix} from '../lib/format'
import type {Env, KeyList, KeyRow, KeyStatus, RolledKey} from '../lib/types'
import {KeyInspector} from './KeyInspector'
import {NewKeyPanel, RevokeDialog, RollDialog} from './dialogs'

const STATUS_FILTERS: Array<{id: KeyStatus | 'all'; label: string}> = [
    {id: 'all', label: 'All'}, {id: 'active', label: 'Active'}, {id: 'expiring', label: 'Expiring'},
    {id: 'expired', label: 'Expired'}, {id: 'revoked', label: 'Revoked'},
]

function initialEnv(): Env {
    return new URLSearchParams(window.location.search).get('env') === 'test' ? 'test' : 'prod'
}

function matches(row: KeyRow, query: string): boolean {
    if (!query) return true
    const q = query.toLowerCase()
    return row.key_hash.includes(q) || row.credential_id.includes(q) ||
        row.owner.toLowerCase().includes(q) || row.name.toLowerCase().includes(q)
}

export function ConsoleApp() {
    const [env, setEnvState] = useState<Env>(initialEnv)
    const [list, setList] = useState<KeyList | null>(null)
    const [reachable, setReachable] = useState<boolean | null>(null)
    const [query, setQuery] = useState('')
    const [statusFilter, setStatusFilter] = useState<KeyStatus | 'all'>('all')
    const [selectedId, setSelectedId] = useState<string | null>(null)
    const [dialog, setDialog] = useState<'roll' | 'revoke' | null>(null)
    const [rolled, setRolled] = useState<{row: KeyRow; rolled: RolledKey} | null>(null)
    const [refreshToken, setRefreshToken] = useState(0)

    const load = useCallback(async () => {
        try {
            setList(await api.keys())
            setReachable(true)
        } catch {
            setReachable(false)
        }
    }, [])

    useEffect(() => {
        void load()
        const timer = window.setInterval(() => void load(), 5000)
        return () => window.clearInterval(timer)
    }, [load])

    function setEnv(next: Env) {
        setEnvState(next)
        setSelectedId(null)
        const url = new URL(window.location.href)
        if (next === 'test') url.searchParams.set('env', 'test')
        else url.searchParams.delete('env')
        window.history.replaceState(null, '', url)
    }

    const rows = useMemo(() => list?.keys ?? [], [list])
    const trimmed = query.trim()
    const inEnv = rows.filter((row) => row.env === env)
    const searched = inEnv.filter((row) => matches(row, trimmed))
    const shown = searched.filter((row) => statusFilter === 'all' || row.status === statusFilter)
    const otherEnv: Env = env === 'prod' ? 'test' : 'prod'
    const elsewhere: KeyRow[] = trimmed !== '' && searched.length === 0
        ? rows.filter((row) => row.env === otherEnv && matches(row, trimmed)) : [] as KeyRow[]
    const selected = rows.find((row) => row.credential_id === selectedId) ?? null
    const replacement = selected ? rows.find((row) => row.replaces_id === selected.credential_id) ?? null : null
    const counts = Object.fromEntries(STATUS_FILTERS.map(({id}) =>
        [id, searched.filter((row) => id === 'all' || row.status === id).length]))

    function select(id: string) {
        const row = rows.find((candidate) => candidate.credential_id === id)
        if (row && row.env !== env) setEnv(row.env)
        setSelectedId(id)
    }

    function afterChange() {
        setDialog(null)
        setRefreshToken((token) => token + 1)
        void load()
    }

    return (
        <div className={'app env-' + env}>
            <a className="skip-link" href="#main-content">Skip to content</a>
            <aside className="sidebar">
                <div className="brand">
                    <span className="brand-mark"><KeyRound size={16} aria-hidden="true"/></span>
                    <div><strong>Incident Lab</strong><span>Key console</span></div>
                </div>
                <nav className="nav" aria-label="Console">
                    <span className="nav-label">Keys</span>
                    <a className="nav-link active" href={window.location.pathname + window.location.search} aria-current="page">
                        <KeyRound size={14} aria-hidden="true"/><span>API keys</span>
                    </a>
                    <span className="nav-label">Elsewhere</span>
                    <a className="nav-link" href="/" target="_blank" rel="noopener">
                        <LayoutDashboard size={14} aria-hidden="true"/><span>Room</span>
                        <ExternalLink size={12} className="external" aria-label="opens in a new tab"/>
                    </a>
                    <a className="nav-link" href="/select/vmui/" target="_blank" rel="noopener">
                        <ScrollText size={14} aria-hidden="true"/><span>Logs</span>
                        <ExternalLink size={12} className="external" aria-label="opens in a new tab"/>
                    </a>
                </nav>
                <div className="sidebar-footer">Keys are stored as SHA-256 hashes. The console never shows a key except once, right after you roll it.</div>
            </aside>

            <div className="shell">
                <header className="topbar">
                    <div className="env-switch" role="radiogroup" aria-label="Environment">
                        {(['prod', 'test'] as Env[]).map((option) => (
                            <button key={option} type="button" role="radio" aria-checked={env === option}
                                    className={'env-option ' + option} onClick={() => setEnv(option)}>
                                {option === 'test' && <FlaskConical size={13} aria-hidden="true"/>}
                                {ENV_LABEL[option]}
                            </button>
                        ))}
                    </div>
                    <div className="search">
                        <Search size={14} aria-hidden="true"/>
                        <input value={query} onChange={(event) => setQuery(event.target.value)}
                               placeholder="Search by SHA-256 hash, key ID, owner or key name"
                               aria-label="Search keys" spellCheck={false}/>
                        {query && <button type="button" className="icon-btn clear" onClick={() => setQuery('')}
                                          aria-label="Clear search"><X size={14} aria-hidden="true"/></button>}
                    </div>
                    <div className="connection" role="status">
                        <span className={'dot ' + (reachable === null ? '' : reachable ? 'healthy' : 'unavailable')} aria-hidden="true"/>
                        {reachable === false ? 'Key service unreachable' : 'Key service'}
                    </div>
                </header>
                {env === 'test' && (
                    <div className="test-band" role="note">
                        <FlaskConical size={14} aria-hidden="true"/>
                        <span>You are viewing <strong>test</strong> keys. They start with <code>nw_test_</code> and work only on the test gateway.</span>
                    </div>
                )}
                <main id="main-content" className="main" tabIndex={-1}>
                    <div className="page-header">
                        <h1>API keys</h1>
                        <div className="filters" role="group" aria-label="Filter by status">
                            {STATUS_FILTERS.map(({id, label}) => (
                                <button key={id} type="button" className="filter" aria-pressed={statusFilter === id}
                                        onClick={() => setStatusFilter(id)}>
                                    {label} <span className="count">{counts[id]}</span>
                                </button>
                            ))}
                        </div>
                    </div>
                    <div className="content">
                        {elsewhere.length > 0 && (
                            <div className="notice" role="status">
                                <span>No {ENV_LABEL[env].toLowerCase()} key matches. {elsewhere.length === 1 ? 'One key' : `${elsewhere.length} keys`} in {ENV_LABEL[otherEnv].toLowerCase()} {elsewhere.length === 1 ? 'matches' : 'match'}.</span>
                                <button type="button" className="button" onClick={() => setEnv(otherEnv)}>Show {ENV_LABEL[otherEnv].toLowerCase()} keys</button>
                            </div>
                        )}
                        <div className={'workbench' + (selected ? ' with-inspector' : '')}>
                            <div className="table-panel">
                                {list === null ? (
                                    <EmptyState icon={KeyRound} title={reachable === false ? 'The key service is unreachable' : 'Loading keys'}>
                                        {reachable === false ? 'The console retries every few seconds.' : undefined}
                                    </EmptyState>
                                ) : shown.length === 0 ? (
                                    <EmptyState icon={SearchX} title="No keys match">
                                        Search takes a full or partial SHA-256 hash, a key ID, an owner or a key name.
                                    </EmptyState>
                                ) : (
                                    <div className="table-scroll">
                                        <table className="table">
                                            <thead>
                                            <tr>
                                                <th scope="col">Owner</th>
                                                <th scope="col">Key name</th>
                                                <th scope="col">Status</th>
                                                <th scope="col">Last used</th>
                                                <th scope="col">Key ID</th>
                                                <th scope="col">SHA-256</th>
                                            </tr>
                                            </thead>
                                            <tbody>
                                            {shown.map((row) => (
                                                <tr key={row.credential_id}
                                                    className={row.credential_id === selectedId ? 'selected' : undefined}
                                                    onClick={() => setSelectedId(row.credential_id)}>
                                                    <td>
                                                        <button type="button" className="row-button"
                                                                aria-pressed={row.credential_id === selectedId}
                                                                onClick={(event) => {
                                                                    event.stopPropagation()
                                                                    setSelectedId(row.credential_id)
                                                                }}>
                                                            {row.owner}
                                                        </button>
                                                    </td>
                                                    <td>{row.name}</td>
                                                    <td><StatusBadge status={row.status}/></td>
                                                    <td><DateTime value={row.last_used_at} relative/></td>
                                                    <td className="mono id">{row.credential_id}</td>
                                                    <td className="mono id" title={row.key_hash}>{hashPrefix(row.key_hash, 16)}…</td>
                                                </tr>
                                            ))}
                                            </tbody>
                                        </table>
                                    </div>
                                )}
                            </div>
                            {selected && (
                                <KeyInspector row={selected} rows={rows} actionsEnabled={Boolean(list?.actions_enabled)}
                                              refreshToken={refreshToken}
                                              onClose={() => setSelectedId(null)} onSelect={select}
                                              onRoll={() => setDialog('roll')} onRevoke={() => setDialog('revoke')}/>
                            )}
                        </div>
                    </div>
                </main>
            </div>
            {selected && dialog === 'roll' && (
                <RollDialog row={selected} graceChoices={list?.grace_choices ?? [0, 300, 900, 3600, null]}
                            onClose={() => setDialog(null)}
                            onRolled={(result) => {
                                setRolled({row: selected, rolled: result})
                                afterChange()
                            }}/>
            )}
            {selected && dialog === 'revoke' && (
                <RevokeDialog row={selected} replacement={replacement} onClose={() => setDialog(null)}
                              onRevoked={afterChange}/>
            )}
            {rolled && <NewKeyPanel row={rolled.row} rolled={rolled.rolled} onClose={() => setRolled(null)}/>}
        </div>
    )
}
