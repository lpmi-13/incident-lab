import {act, fireEvent, render, screen, waitFor, within} from '@testing-library/react'
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest'
import type {KeyRow} from '../lib/types'
import {ConsoleApp} from './ConsoleApp'

const HASH = 'ab12cd34ef56' + '0'.repeat(52)
const NEW_KEY = 'nw_test_' + 'N'.repeat(32)

function row(overrides: Partial<KeyRow>): KeyRow {
    return {
        credential_id: 'cred_' + '1'.repeat(16), owner: 'Quinn Patel', kind: 'human', name: 'on-call 2',
        env: 'prod', key_hash: '9'.repeat(64), scopes: ['catalog:read'], status: 'active', replaces_id: null,
        created_at: '2026-12-15T09:00:00.000Z', last_used_at: null, expires_at: null, revoked_at: null,
        ...overrides,
    }
}

const ROWS = [
    row({}),
    row({credential_id: 'cred_' + '2'.repeat(16), env: 'test', key_hash: HASH, owner: 'export worker',
        kind: 'service', name: 'export primary'}),
    row({credential_id: 'cred_' + '3'.repeat(16), status: 'expired', name: 'old diagnostic',
        expires_at: '2026-12-14T09:00:00.000Z', key_hash: '7'.repeat(64)}),
]

let posts: Array<{path: string; body: unknown}>

function respond(data: unknown, status = 200) {
    return Promise.resolve(new Response(JSON.stringify(data), {status, headers: {'Content-Type': 'application/json'}}))
}

beforeEach(() => {
    posts = []
    window.history.replaceState(null, '', '/console/')
    vi.stubGlobal('fetch', vi.fn((path: string, init?: RequestInit) => {
        if (init?.method === 'POST') {
            posts.push({path, body: JSON.parse(String(init.body))})
            if (path.endsWith('/roll')) {
                return respond({credential_id: 'cred_' + 'f'.repeat(16), key: NEW_KEY,
                                replaces_id: 'cred_' + '2'.repeat(16), old_expires_at: null})
            }
            return respond({status: 'revoked'})
        }
        if (path === '/api/console/keys') {
            return respond({keys: ROWS, phase: 'incident', actions_enabled: true, grace_choices: [0, 300, 900, 3600, null]})
        }
        return respond({key: ROWS[0], events: [{event_id: 'e1', occurred_at: '2026-12-15T09:01:00.000Z',
            event: 'scope_confirmed', actor_kind: 'engineer', actor_name: 'Casey Chen', details: {scope: 'exports:write'}}]})
    }))
})

afterEach(() => {
    vi.unstubAllGlobals()
})

describe('key console', () => {
    it('shows only the chosen environment, with the test band in test', async () => {
        render(<ConsoleApp/>)
        expect(await screen.findByText('on-call 2')).toBeInTheDocument()
        expect(screen.queryByText('export worker')).not.toBeInTheDocument()
        expect(screen.queryByRole('note')).not.toBeInTheDocument()
        fireEvent.click(screen.getByRole('radio', {name: /Test/}))
        expect(await screen.findByText('export worker')).toBeInTheDocument()
        expect(screen.getByRole('note')).toHaveTextContent('test keys')
        expect(window.location.search).toBe('?env=test')
    })

    it('shows an expired key as expired, never as active', async () => {
        render(<ConsoleApp/>)
        const cell = await screen.findByText('old diagnostic')
        expect(within(cell.closest('tr')!).getByText('Expired')).toBeInTheDocument()
    })

    it('finds a hash that belongs to the other environment', async () => {
        render(<ConsoleApp/>)
        await screen.findByText('on-call 2')
        fireEvent.change(screen.getByLabelText('Search keys'), {target: {value: HASH}})
        expect(await screen.findByText(/One key in test matches/)).toBeInTheDocument()
        fireEvent.click(screen.getByRole('button', {name: 'Show test keys'}))
        expect(await screen.findByText('export worker')).toBeInTheDocument()
    })

    it('names environment, owner, key name and hash prefix before revoking', async () => {
        render(<ConsoleApp/>)
        fireEvent.click(await screen.findByText('on-call 2'))
        fireEvent.click(await screen.findByRole('button', {name: 'Revoke key'}))
        const dialog = screen.getByRole('dialog')
        expect(dialog).toHaveTextContent('Production')
        expect(dialog).toHaveTextContent('Quinn Patel')
        expect(dialog).toHaveTextContent('on-call 2')
        expect(dialog).toHaveTextContent('999999999999…')
        expect(dialog).toHaveTextContent('ends the exercise')
        expect(posts).toEqual([])
        fireEvent.click(within(dialog).getByRole('button', {name: 'Revoke key'}))
        await waitFor(() => expect(posts).toEqual([{path: '/api/console/keys/cred_' + '1'.repeat(16) + '/revoke', body: {}}]))
    })

    it('rolls with the chosen grace period and shows the new key once', async () => {
        window.history.replaceState(null, '', '/console/?env=test')
        render(<ConsoleApp/>)
        fireEvent.click(await screen.findByText('export worker'))
        fireEvent.click(await screen.findByRole('button', {name: 'Roll key'}))
        const dialog = screen.getByRole('dialog')
        expect(dialog).toHaveTextContent('Test')
        fireEvent.click(within(dialog).getByLabelText('In 5 minutes'))
        await act(async () => {
            fireEvent.click(within(dialog).getByRole('button', {name: 'Roll key'}))
        })
        expect(posts[0]).toEqual({path: '/api/console/keys/cred_' + '2'.repeat(16) + '/roll', body: {grace_seconds: 300}})
        const panel = await screen.findByRole('dialog')
        expect(within(panel).getByLabelText('New key')).toHaveValue(NEW_KEY)
        expect(panel).toHaveTextContent('kubectl -n test patch secret')
        // Escape does not discard the only copy of the key; the explicit button does.
        fireEvent.keyDown(document, {key: 'Escape'})
        expect(screen.getByLabelText('New key')).toBeInTheDocument()
        fireEvent.click(within(panel).getByRole('button', {name: 'I have copied the key'}))
        await waitFor(() => expect(screen.queryByLabelText('New key')).not.toBeInTheDocument())
        expect(document.body.textContent).not.toContain(NEW_KEY)
    })

    it('shows the audit trail with its actors', async () => {
        render(<ConsoleApp/>)
        fireEvent.click(await screen.findByText('on-call 2'))
        fireEvent.click(screen.getByRole('tab', {name: 'Audit'}))
        expect(await screen.findByText('Scope confirmed: exports:write')).toBeInTheDocument()
        expect(screen.getByText('Casey Chen')).toBeInTheDocument()
    })
})
