import {fireEvent, render, screen, waitFor, within} from '@testing-library/react'
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest'
import type {Debrief, RoomStatus} from '../lib/types'
import {RoomApp} from './RoomApp'

const TICKET = {
    reference: 'T-4821', reporter: 'Dana Ortiz', organization: 'North Quay',
    subject: "A credit we didn't ask for",
    body: "Our account shows a $2,000.00 credit that was approved a few minutes ago.",
    received_at: new Date(Date.now() - 4 * 60_000).toISOString(),
}

const RULES = ['Change only keys that were exposed.', 'Keep clients working.']

function status(overrides: Partial<RoomStatus>): RoomStatus {
    return {
        phase: 'incident', scenario_number: 3, started_at: null, incident_at: TICKET.received_at,
        logs_ready: true, ticket: TICKET,
        lead: {instruction: 'Compare successful credit approvals and check the amount.',
               query: 'stream:platform-audit event:credit_approved outcome:success'},
        rules: RULES, session_notice: 'Free-tier sessions may end after 20 minutes.',
        verification: {passed: false, facts: ['an exposed key is still accepted']},
        ...overrides,
    }
}

const DEBRIEF: Debrief = {
    outcome: {result: 'failed', reason: 'wrong_key', detail: {
        credential_id: 'cred_' + '2'.repeat(16), owner: 'Quinn Patel', name: 'on-call 2', env: 'test',
        action: 'revoked', at: '2026-12-15T10:42:00.000Z'}},
    template: 'release_trace', seed: 'ab'.repeat(32), env: 'prod',
    compromised_keys: [{credential_id: 'cred_' + '1'.repeat(16), owner: 'Quinn Patel', name: 'on-call 2',
                        env: 'prod', kind: 'human'}],
    actions: [{credential_id: 'cred_' + '2'.repeat(16), owner: 'Quinn Patel', name: 'on-call 2', env: 'test',
               kind: 'human', at: '2026-12-15T10:42:00.000Z', action: 'revoked', grace_seconds: null,
               on_compromised_key: false}],
    disruption: [], incident_at: '2026-12-15T10:30:00.000Z', finished_at: '2026-12-15T10:42:05.000Z',
    attack_requests: 7, artifact_id: 'trace_0123456789',
    evidence: {action: 'evt-action', leak: 'evt-leak', privilege: ['evt-grant'], trace: 'evt-trace'},
    simulated_source: 'All attacker traffic and addresses were simulated inside this playground.',
}

let current: RoomStatus
let calls: Array<{path: string; method: string; headers: Record<string, string>}>

function respond(data: unknown, code = 200) {
    return Promise.resolve(new Response(JSON.stringify(data), {status: code, headers: {'Content-Type': 'application/json'}}))
}

beforeEach(() => {
    calls = []
    current = status({})
    window.history.replaceState(null, '', '/')
    vi.stubGlobal('fetch', vi.fn((path: string, init?: RequestInit) => {
        calls.push({path, method: init?.method ?? 'GET', headers: (init?.headers ?? {}) as Record<string, string>})
        if (path === '/api/status') return respond(current)
        if (path === '/api/preflight') {
            return respond({ready: false, checks: {key_api: true, customer_journey: true, service_bindings: false}})
        }
        if (path === '/api/hint') {
            const tier = (init?.headers as Record<string, string>)['X-Hint-Tier']
            return respond({hint: 'Hint number ' + tier})
        }
        if (path === '/api/end') {
            current = status({phase: 'ended', outcome: {result: 'ended', reason: null, detail: null},
                              debrief: {...DEBRIEF, outcome: {result: 'ended', reason: null, detail: null}, actions: []}})
            return respond(current)
        }
        if (path === '/api/scenarios') {
            current = status({phase: 'provisioning', scenario_number: 4, ticket: null, logs_ready: false})
            return respond(current, 202)
        }
        return respond({error: 'not_found'}, 404)
    }))
})

afterEach(() => {
    vi.unstubAllGlobals()
})

describe('room', () => {
    it('leads with the customer ticket, which never names the environment', async () => {
        render(<RoomApp/>)
        const heading = await screen.findByRole('heading', {level: 1, name: TICKET.subject})
        const ticket = heading.closest('article')!
        expect(within(ticket).getByText('From Dana Ortiz, North Quay')).toBeInTheDocument()
        expect(within(ticket).getByText(TICKET.body)).toBeInTheDocument()
        expect(within(ticket).getByText('T-4821')).toBeInTheDocument()
        expect(ticket.textContent).not.toMatch(/\b(prod|production|test)\b/i)
        // The rules come before the guide, and the guide's three steps are fixed.
        const rules = screen.getByRole('heading', {name: 'Before you change a key'})
        const guide = screen.getByRole('heading', {name: 'Working the ticket'})
        expect(rules.compareDocumentPosition(guide) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        expect(screen.getByText(RULES[0])).toBeInTheDocument()
        expect(screen.getAllByRole('heading', {level: 3}).map((h) => h.textContent))
            .toEqual(['Investigate', 'Isolate', 'Remediate'])
    })

    it('opens the flagged log search only once the logs are indexed', async () => {
        current = status({logs_ready: false})
        const first = render(<RoomApp/>)
        expect(await screen.findByText('Indexing the logs…')).toBeInTheDocument()
        expect(screen.queryByRole('link', {name: /Flagged activity/})).not.toBeInTheDocument()
        expect(screen.getByText('The logs for this ticket are still being indexed.')).toBeInTheDocument()
        first.unmount()
        current = status({})
        render(<RoomApp/>)
        const link = await screen.findByRole('link', {name: /Flagged activity/})
        const hash = decodeURIComponent(new URL(link.getAttribute('href')!).hash)
        expect(hash).toContain('event:credit_approved')
        expect(screen.getByText('An exposed key still works at the gateway.')).toBeInTheDocument()
        expect(screen.getByRole('link', {name: /^Key console/})).toHaveAttribute('href', '/console/')
    })

    it('waits for a ticket before the incident', async () => {
        current = status({phase: 'baseline', ticket: null, logs_ready: false, verification: undefined})
        render(<RoomApp/>)
        expect(await screen.findByRole('heading', {level: 1, name: 'No ticket yet'})).toBeInTheDocument()
        expect(screen.getByRole('button', {name: /Get a hint/})).toBeDisabled()
        expect(screen.getAllByText('Waiting for a ticket').length).toBeGreaterThan(0)
    })

    it('shows service health and hints one at a time', async () => {
        render(<RoomApp/>)
        expect(await screen.findByText('Service clients')).toBeInTheDocument()
        expect(screen.getByText(', failing')).toBeInTheDocument()
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (1 of 3)'}))
        expect(await screen.findByText('Hint number 1')).toBeInTheDocument()
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (2 of 3)'}))
        expect(await screen.findByText('Hint number 2')).toBeInTheDocument()
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (3 of 3)'}))
        expect(await screen.findByText("That's every hint.")).toBeInTheDocument()
        expect(calls.filter((call) => call.path === '/api/hint').map((call) => call.headers['X-Hint-Tier']))
            .toEqual(['1', '2', '3'])
    })

    it('ends the scenario after a confirmation and shows the debrief', async () => {
        render(<RoomApp/>)
        fireEvent.click(await screen.findByRole('button', {name: 'End and show the debrief'}))
        const dialog = screen.getByRole('dialog')
        expect(within(dialog).getByRole('heading', {name: 'End this scenario?'})).toBeInTheDocument()
        fireEvent.click(within(dialog).getByRole('button', {name: 'End and show the debrief'}))
        expect(await screen.findByRole('heading', {name: 'Ended before a fix'})).toBeInTheDocument()
        expect(calls.some((call) => call.path === '/api/end' && call.method === 'POST')).toBe(true)
        expect(screen.getByText('You made no key changes.')).toBeInTheDocument()
        expect(screen.queryByRole('heading', {name: 'Working the ticket'})).not.toBeInTheDocument()
    })

    it('explains a wrong-key failure and names the key', async () => {
        current = status({phase: 'failed', outcome: DEBRIEF.outcome, debrief: DEBRIEF, verification: undefined})
        render(<RoomApp/>)
        expect(await screen.findByRole('heading', {name: "Failed: a key that wasn't exposed was changed"})).toBeInTheDocument()
        const reason = screen.getByText(/It was not exposed\./)
        expect(reason.textContent).toMatch(/^You revoked Quinn Patel's key \u201con-call 2\u201d in test at .+\. It was not exposed\.$/)
        expect(screen.getByText('A key that was not exposed was revoked.')).toBeInTheDocument()
        expect(screen.getByText('Not exposed')).toBeInTheDocument()
        expect(screen.getByText(/verbose trace \(trace_0123456789\) printed full keys/)).toBeInTheDocument()
        expect(screen.getByText(/North Quay's account/)).toBeInTheDocument()
        expect(screen.getByText('evt-grant')).toBeInTheDocument()
        expect(screen.getByText('No client lost access.')).toBeInTheDocument()
    })

    it('starts a new scenario and clears the hints', async () => {
        render(<RoomApp/>)
        fireEvent.click(await screen.findByRole('button', {name: 'Get a hint (1 of 3)'}))
        expect(await screen.findByText('Hint number 1')).toBeInTheDocument()
        fireEvent.click(screen.getByRole('button', {name: 'Start a new scenario'}))
        const dialog = screen.getByRole('dialog')
        expect(within(dialog).getByRole('heading', {name: 'Discard this scenario?'})).toBeInTheDocument()
        fireEvent.click(within(dialog).getByRole('button', {name: 'Start a new scenario'}))
        expect(await screen.findByRole('heading', {level: 1, name: 'Preparing a new scenario'})).toBeInTheDocument()
        await waitFor(() => expect(screen.queryByText('Hint number 1')).not.toBeInTheDocument())
        expect(screen.getByText('Scenario 4')).toBeInTheDocument()
        expect(calls.some((call) => call.path === '/api/scenarios' && call.method === 'POST')).toBe(true)
    })
})
