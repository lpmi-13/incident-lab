export type Env = 'prod' | 'test'
export type KeyStatus = 'active' | 'expiring' | 'expired' | 'revoked'

/** A key as the console shows it: metadata and the SHA-256 of the key, never the key. */
export interface KeyRow {
    credential_id: string
    owner: string
    kind: 'human' | 'service'
    name: string
    env: Env
    key_hash: string
    scopes: string[]
    status: KeyStatus
    replaces_id: string | null
    created_at: string | null
    last_used_at: string | null
    expires_at: string | null
    revoked_at: string | null
}

export interface KeyEvent {
    event_id: string
    occurred_at: string
    event: string
    actor_kind: 'system' | 'engineer' | 'learner'
    actor_name: string | null
    details: Record<string, unknown>
}

export interface KeyList {
    keys: KeyRow[]
    actions_enabled: boolean
    phase: string
    grace_choices: Array<number | null>
}

export interface RolledKey {
    credential_id: string
    key: string
    replaces_id: string
    old_expires_at: string | null
}

export type Phase = 'provisioning' | 'ready' | 'baseline' | 'incident' | 'complete' | 'failed' | 'ended'

/** The report that opens an incident: a customer's ticket, an engineer's message, or a manager's email.
 *  It never names the environment. */
export interface Notice {
    channel: 'ticket' | 'chat' | 'email'
    author: string
    /** The author's role, or for a customer their organization. */
    role: string
    /** The support queue, the channel (#data-platform) or the email's recipient. */
    place: string
    reference: string | null
    subject: string | null
    body: string
    /** The organization whose data or account was touched. */
    customer: string
    received_at: string
}

export interface Outcome {
    result: 'resolved' | 'failed' | 'ended'
    reason: 'wrong_key' | 'outage' | null
    detail: WrongKeyDetail | OutageDetail | null
}

export interface WrongKeyDetail {
    credential_id: string
    owner: string | null
    name: string | null
    env: Env | null
    action: 'rolled' | 'revoked'
    at: string
}

/** A service lost access for some seconds, or a pipeline had runs rejected. */
export interface OutageDetail {
    client: string
    env: Env
    seconds?: number
    failed_runs?: number
    runs?: number[]
}

/** Where the exposed key was found: a capture or bundle on the gateway, or a CI run's log. */
export interface Leak {
    kind: 'capture' | 'bundle' | 'ci_run'
    env: Env
    path: string
    artifact_id?: string
    run?: number
    workflow?: string
    step?: string
    by?: string
    /** The leaking run was run again after the key changed, so it printed the new key too. */
    rerun_printed_key?: boolean
}

export interface DebriefKey {
    credential_id: string
    owner: string | null
    name: string | null
    env: Env | null
    kind: 'human' | 'service' | null
}

export interface DebriefAction extends DebriefKey {
    at: string
    action: 'rolled' | 'revoked'
    grace_seconds: number | null
    on_compromised_key: boolean
}

/** The detail the report gave: an account ID, an export or credit ID, a time or a size. */
export type Clue = 'account' | 'object' | 'time' | 'size' | 'account_time'

export interface Debrief {
    outcome: Outcome
    template: 'support_export' | 'worker_bundle' | 'release_trace'
    seed: string
    env: Env
    clue: Clue
    compromised_keys: DebriefKey[]
    actions: DebriefAction[]
    disruption: OutageDetail[]
    incident_at: string | null
    finished_at: string | null
    attack_requests: number
    artifact_id: string | null
    leak: Leak | null
    evidence: {action?: string | null; leak?: string | null; privilege?: string[] | null}
    simulated_source: string
}

export interface RoomStatus {
    phase: Phase
    scenario_number: number
    started_at: string | null
    incident_at: string | null
    logs_ready: boolean
    notice: Notice | null
    lead: {query: string}
    rules: string[]
    /** The platform CI's repository, when the lab runs one. */
    ci_url: string | null
    session_notice: string
    verification?: {passed: boolean; facts: string[]}
    outcome?: Outcome
    debrief?: Debrief
}

export interface Preflight {
    ready: boolean
    checks: Record<string, boolean>
}
