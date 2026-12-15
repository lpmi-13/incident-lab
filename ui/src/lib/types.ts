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
