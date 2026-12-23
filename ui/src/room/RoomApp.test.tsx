import {fireEvent, render, screen, waitFor, within} from '@testing-library/react'
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest'
import type {Debrief, Notice, RoomStatus} from '../lib/types'
import {logsHref, RoomApp} from './RoomApp'

const RECEIVED = new Date(Date.now() - 4 * 60_000).toISOString()

const NOTICES: Record<Notice['channel'], Notice> = {
    ticket: {channel: 'ticket', author: 'Dana Ortiz', role: 'North Quay', place: 'Customer support',
             reference: 'T-4821', subject: "An export we didn't start",
             body: 'Hi, our account activity shows a full data export that nobody on our team started.',
             customer: 'North Quay', received_at: RECEIVED},
    chat: {channel: 'chat', author: 'Noor Haddad', role: 'Data platform engineer', place: '#data-platform',
           reference: null, subject: null,
           body: 'Heads up: an export for North Quay just finished with 50,000 rows.',
           customer: 'North Quay', received_at: RECEIVED},
    email: {channel: 'email', author: 'Lena Moreau', role: 'Finance operations manager', place: 'Platform on-call',
            reference: null, subject: 'Unapproved credit on North Quay',
            body: "Hi team,\n\nOur reconciliation just flagged a $2,000.00 credit on North Quay's account.\n\nThanks,\nLena",
            customer: 'North Quay', received_at: RECEIVED},
}

const RULES = ['Change only keys that were exposed.', 'Keep clients working.']

function status(overrides: Partial<RoomStatus>): RoomStatus {
    return {
        phase: 'incident', scenario_number: 3, started_at: null, incident_at: RECEIVED,
        logs_ready: true, notice: NOTICES.email,
        lead: {query: 'stream:platform-audit event:credit_approved outcome:success'},
        rules: RULES, ci_url: '/ci/platform/billing-jobs', session_notice: 'Free-tier sessions may end after 20 minutes.',
        verification: {passed: false, facts: ['an exposed key is still accepted']},
        ...overrides,
    }
}

const DEBRIEF: Debrief = {
    outcome: {result: 'failed', reason: 'wrong_key', detail: {
        credential_id: 'cred_' + '2'.repeat(16), owner: 'Quinn Patel', name: 'on-call 2', env: 'test',
        action: 'revoked', at: '2026-12-15T10:42:00.000Z'}},
    template: 'release_trace', seed: 'ab'.repeat(32), env: 'prod', clue: 'account_time',
    compromised_keys: [{credential_id: 'cred_' + '1'.repeat(16), owner: 'billing-reconcile pipeline',
                        name: 'billing-reconcile primary', env: 'prod', kind: 'service'}],
    actions: [{credential_id: 'cred_' + '2'.repeat(16), owner: 'Quinn Patel', name: 'on-call 2', env: 'test',
               kind: 'human', at: '2026-12-15T10:42:00.000Z', action: 'revoked', grace_seconds: null,
               on_compromised_key: false}],
    disruption: [], incident_at: '2026-12-15T10:30:00.000Z', finished_at: '2026-12-15T10:42:05.000Z',
    attack_requests: 7,
    leak: {kind: 'ci_run', env: 'prod', run: 3, workflow: 'Billing reconcile (prod)', step: 'Check credentials',
           by: 'Quinn Patel', path: '/ci/platform/billing-jobs/actions/runs/3', rerun_printed_key: false},
    evidence: {action: 'evt-action', leak: 'evt-leak', privilege: ['evt-grant']},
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
            current = status({phase: 'provisioning', scenario_number: 4, notice: null, logs_ready: false})
            return respond(current, 202)
        }
        return respond({error: 'not_found'}, 404)
    }))
})

afterEach(() => {
    vi.unstubAllGlobals()
})

describe('room', () => {
    it.each([
        ['ticket', "An export we didn't start", ['Customer support', 'T-4821', 'From Dana Ortiz, North Quay']],
        ['chat', 'Noor Haddad Data platform engineer', ['data-platform', 'Posted']],
        ['email', 'Unapproved credit on North Quay', ['Lena Moreau, Finance operations manager', 'Platform on-call', 'Thanks,']],
    ] as const)('leads with the %s that reports the incident, never naming the environment', async (channel, title, parts) => {
        current = status({notice: NOTICES[channel]})
        render(<RoomApp/>)
        const heading = await screen.findByRole('heading', {level: 1, name: title})
        const notice = heading.closest('article')!
        expect(notice).toHaveClass(channel)
        for (const part of parts) expect(notice.textContent).toContain(part)
        expect(notice.textContent).toContain(NOTICES[channel].body.split('\n')[0])
        expect(notice.textContent).not.toMatch(/\b(prod|production|test)\b/i)
    })

    it('starts with the report and four separate tools, without the solution guide', async () => {
        render(<RoomApp/>)
        const report = await screen.findByRole('heading', {level: 1, name: NOTICES.email.subject!})
        const tools = screen.getByRole('heading', {name: 'Investigation tools'}).closest('section')!
        expect(report.compareDocumentPosition(tools) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
        expect(within(tools).getAllByRole('link')).toHaveLength(3)
        expect(tools.querySelectorAll('.tool')).toHaveLength(4)
        expect(within(tools).getByText('Terminal')).toBeInTheDocument()
        expect(screen.queryByRole('heading', {name: 'Before you change a key'})).not.toBeInTheDocument()
        expect(screen.queryByRole('heading', {name: 'Working the incident'})).not.toBeInTheDocument()
        expect(screen.queryByText(RULES[0])).not.toBeInTheDocument()
        expect(screen.queryByDisplayValue('systemctl cat SERVICE@ENV')).not.toBeInTheDocument()
    })

    it('opens the flagged log search only once the logs are indexed', async () => {
        current = status({logs_ready: false})
        const first = render(<RoomApp/>)
        expect(await screen.findByText('Indexing the logs…')).toBeInTheDocument()
        expect(screen.queryByRole('link', {name: /Flagged activity/})).not.toBeInTheDocument()
        expect(screen.getByText('The logs for this incident are still being indexed.')).toBeInTheDocument()
        first.unmount()
        current = status({})
        render(<RoomApp/>)
        const link = await screen.findByRole('link', {name: /Flagged activity/})
        const hash = decodeURIComponent(new URL(link.getAttribute('href')!).hash)
        expect(hash).toContain('event:credit_approved')
        expect(screen.getByText('An exposed key still works at the gateway.')).toBeInTheDocument()
        expect(screen.getByRole('link', {name: /^Key console/})).toHaveAttribute('href', '/console/')
    })

    it('waits for a report before the incident', async () => {
        current = status({phase: 'baseline', notice: null, logs_ready: false, verification: undefined})
        render(<RoomApp/>)
        expect(await screen.findByRole('heading', {level: 1, name: 'Nothing reported yet'})).toBeInTheDocument()
        expect(screen.getByRole('button', {name: /Get a hint/})).toBeDisabled()
        expect(screen.getAllByText('Waiting for a report').length).toBeGreaterThan(0)
    })

    it('shows service health and hints one at a time', async () => {
        render(<RoomApp/>)
        expect(await screen.findByText('Services and pipeline')).toBeInTheDocument()
        expect(screen.getByText(', failing')).toBeInTheDocument()
        const steps = ['Scope', 'Compare', 'Pivot', 'Trace', 'Confirm and fix']
        for (let shown = 1; shown <= steps.length; shown++) {
            expect(screen.queryByText(RULES[0])).not.toBeInTheDocument()
            fireEvent.click(screen.getByRole('button', {name: `Get a hint (${shown} of 5)`}))
            expect(await screen.findByText('Hint number ' + shown)).toBeInTheDocument()
            expect(screen.getAllByRole('heading', {level: 3}).map((h) => h.textContent)).toEqual(steps.slice(0, shown))
        }
        expect(screen.getByText("That's every hint.")).toBeInTheDocument()
        expect(screen.getByText(RULES[0])).toBeInTheDocument()
        expect(calls.filter((call) => call.path === '/api/hint').map((call) => call.headers['X-Hint-Tier']))
            .toEqual(['1', '2', '3', '4', '5'])
    })

    it.each([
        [0, '30m', 'last_30_minutes'], [24, '30m', 'last_30_minutes'], [26, '1h', 'last_1_hour'],
        [60, '3h', 'last_3_hours'], [5000, '24h', 'last_24_hours'],
    ])('searches back past a report that is %i minutes old', (age, duration, preset) => {
        const now = Date.parse('2026-12-23T21:00:00Z')
        const href = logsHref('stream:platform-audit', new Date(now - age * 60_000).toISOString(), now)
        const params = new URLSearchParams(new URL(href).hash.slice(3))
        expect(params.get('g0.range_input')).toBe(duration)
        expect(params.get('g0.relative_time')).toBe(preset)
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
        expect(screen.getByText("The report's starting clue was an account ID and a time.")).toBeInTheDocument()
        expect(screen.queryByRole('heading', {name: 'Working the incident'})).not.toBeInTheDocument()
    })

    it('explains a wrong-key failure and names the key', async () => {
        current = status({phase: 'failed', outcome: DEBRIEF.outcome, debrief: DEBRIEF, verification: undefined})
        render(<RoomApp/>)
        expect(await screen.findByRole('heading', {name: "Failed: a key that wasn't exposed was changed"})).toBeInTheDocument()
        const reason = screen.getByText(/It was not exposed\./)
        expect(reason.textContent).toMatch(/^You revoked Quinn Patel's key \u201con-call 2\u201d in test at .+\. It was not exposed\.$/)
        expect(screen.getByText('A key that was not exposed was revoked.')).toBeInTheDocument()
        expect(screen.getByText('Not exposed')).toBeInTheDocument()
        expect(screen.getByText(/run 3 printed its key base64-encoded/)).toBeInTheDocument()
        expect(screen.getByText(/approve a \$2,000\.00 credit on North Quay's account\./)).toBeInTheDocument()
        expect(screen.getByText('evt-grant')).toBeInTheDocument()
        expect(screen.getByText('No client lost access.')).toBeInTheDocument()
    })

    it('says where the key leaked and what is left of it', async () => {
        current = status({phase: 'complete', outcome: {result: 'resolved', reason: null, detail: null},
                          debrief: {...DEBRIEF, outcome: {result: 'resolved', reason: null, detail: null}},
                          verification: undefined})
        const first = render(<RoomApp/>)
        expect(await screen.findByRole('heading', {name: 'How the key leaked'})).toBeInTheDocument()
        expect(screen.getByText(/The log of run 3 of \u201cBilling reconcile \(prod\)\u201d still shows the old key/))
            .toBeInTheDocument()
        expect(screen.getByText(/its \u201cCheck credentials\u201d step/)).toBeInTheDocument()
        expect(screen.getByRole('link', {name: 'Open run 3 in CI'}))
            .toHaveAttribute('href', '/ci/platform/billing-jobs/actions/runs/3')
        expect(screen.queryByText(/shows the new key too/)).not.toBeInTheDocument()
        first.unmount()
        const rerun = {...DEBRIEF.leak!, rerun_printed_key: true}
        current = status({phase: 'complete', outcome: {result: 'resolved', reason: null, detail: null},
                          debrief: {...DEBRIEF, outcome: {result: 'resolved', reason: null, detail: null}, leak: rerun},
                          verification: undefined})
        const second = render(<RoomApp/>)
        expect(await screen.findByText(/Run 3 was run again after the key changed, so its log now shows the new key too\./))
            .toBeInTheDocument()
        second.unmount()
        current = status({phase: 'complete', outcome: {result: 'resolved', reason: null, detail: null},
                          debrief: {...DEBRIEF, template: 'support_export', leak: null,
                                    outcome: {result: 'resolved', reason: null, detail: null}},
                          verification: undefined})
        render(<RoomApp/>)
        expect(await screen.findByText(/The logs don't show how the key got out/)).toBeInTheDocument()
        expect(screen.getByText(/had the partner-sync daemon's key/)).toBeInTheDocument()
        expect(screen.queryByRole('link', {name: /in CI/})).not.toBeInTheDocument()
    })

    it('shows the second key a source used', async () => {
        const invoice = {credential_id: 'cred_' + '3'.repeat(16), owner: 'invoice worker', name: 'invoice primary',
                         env: 'prod' as const, kind: 'service' as const}
        const outcome = {result: 'resolved' as const, reason: null, detail: null}
        current = status({phase: 'complete', outcome, verification: undefined,
                          debrief: {...DEBRIEF, template: 'worker_bundle', outcome, leak: null,
                                    compromised_keys: [...DEBRIEF.compromised_keys, invoice],
                                    evidence: {action: 'evt-action', second_action: 'evt-second'}}})
        render(<RoomApp/>)
        expect(await screen.findByText(/they used the invoice service's key to approve/)).toBeInTheDocument()
        expect(screen.getByText('evt-second')).toBeInTheDocument()
        expect(screen.getByText(/7 requests with the exposed keys through/)).toBeInTheDocument()
    })

    it('draws the path of a request without naming the scenario', async () => {
        render(<RoomApp/>)
        const map = await screen.findByRole('img', {name: /The path of an API request/})
        for (const part of ['API gateway', 'Key service', 'Business API', 'Gateway log', 'Audit log']) {
            expect(map.textContent).toContain(part)
        }
        expect(map.textContent).not.toMatch(/partner-sync|billing-reconcile|leak/)
    })

    it('counts a pipeline outage in rejected runs', async () => {
        const outcome = {result: 'failed' as const, reason: 'outage' as const,
                         detail: {client: 'billing-reconcile pipeline', env: 'prod' as const, failed_runs: 1, runs: [4]}}
        current = status({phase: 'failed', outcome, verification: undefined,
                          debrief: {...DEBRIEF, outcome, disruption: [outcome.detail]}})
        render(<RoomApp/>)
        expect(await screen.findByRole('heading', {name: 'Failed: a client lost access'})).toBeInTheDocument()
        expect(screen.getAllByText('The billing-reconcile pipeline in production had 1 run rejected for its key.').length)
            .toBeGreaterThan(0)
    })

    it('guides each kind of workload and links to the CI', async () => {
        const first = render(<RoomApp/>)
        await screen.findByRole('button', {name: 'Get a hint (1 of 5)'})
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (1 of 5)'}))
        await screen.findByText('Hint number 1')
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (2 of 5)'}))
        await screen.findByText('Hint number 2')
        fireEvent.click(screen.getByRole('button', {name: 'Get a hint (3 of 5)'}))
        const guide = (await screen.findByRole('heading', {name: 'Working the incident'})).closest('section')!
        for (const next of [4, 5]) {
            await within(guide).findByText('Hint number ' + (next - 1))
            fireEvent.click(screen.getByRole('button', {name: `Get a hint (${next} of 5)`}))
        }
        await within(guide).findByText('Hint number 5')
        expect(guide.textContent).toContain('list every key_id in the results')
        expect(guide.textContent).not.toMatch(/sha256|hash/i)
        expect([...guide.querySelectorAll('dt')].map((term) => term.textContent))
            .toEqual(['A Kubernetes service', 'A service on edge-01', 'A CI pipeline'])
        for (const command of ['systemctl cat SERVICE@ENV', 'sudoedit FILE', 'sudo systemctl restart SERVICE@ENV',
                               'kubectl -n ENV rollout restart deployment/SERVICE']) {
            expect(within(guide).getByDisplayValue(command)).toBeInTheDocument()
        }
        expect(within(guide).getByRole('link', {name: 'CI'})).toHaveAttribute('href', '/ci/platform/billing-jobs')
        expect(screen.getByRole('link', {name: /Pipelines, their runs and secrets/})).toHaveAttribute('href', '/ci/platform/billing-jobs')
        first.unmount()
        current = status({ci_url: null})
        render(<RoomApp/>)
        await screen.findByText('Unavailable in this scenario')
        expect(screen.queryByRole('link', {name: /Pipelines, their runs and secrets/})).not.toBeInTheDocument()
        expect(screen.queryByRole('heading', {name: 'Working the incident'})).not.toBeInTheDocument()
    })

    it('starts a new scenario and clears the hints', async () => {
        render(<RoomApp/>)
        fireEvent.click(await screen.findByRole('button', {name: 'Get a hint (1 of 5)'}))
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
