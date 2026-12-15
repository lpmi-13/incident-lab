import type {KeyEvent, KeyList, KeyRow, Preflight, RoomStatus, RolledKey} from './types'

export class ApiError extends Error {
    constructor(public status: number, public code: string) {
        super(code)
    }
}

async function request<T>(path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    const response = await fetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        headers: {'Content-Type': 'application/json', ...headers},
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: 'no-store',
    })
    let data: unknown = null
    try {
        data = await response.json()
    } catch {
        // A proxy error page is not JSON; the status says enough.
    }
    if (!response.ok) {
        const code = (data as {error?: string} | null)?.error ?? 'request_failed'
        throw new ApiError(response.status, code)
    }
    return data as T
}

export const api = {
    keys: () => request<KeyList>('/api/console/keys'),
    key: (id: string) => request<{key: KeyRow; events: KeyEvent[]}>('/api/console/keys/' + id),
    roll: (id: string, graceSeconds: number | null) =>
        request<RolledKey>('/api/console/keys/' + id + '/roll', {grace_seconds: graceSeconds}),
    revoke: (id: string) => request<{credential_id: string; status: string}>('/api/console/keys/' + id + '/revoke', {}),
}

export const room = {
    status: () => request<RoomStatus>('/api/status'),
    preflight: () => request<Preflight>('/api/preflight'),
    hint: (tier: number) => request<{hint: string}>('/api/hint', undefined, {'X-Hint-Tier': String(tier)}),
    end: () => request<RoomStatus>('/api/end', {}),
    newScenario: () => request<RoomStatus>('/api/scenarios', {}),
}
