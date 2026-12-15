import type {Debrief, Env, Outcome, OutageDetail, RoomStatus, WrongKeyDetail} from '../lib/types'

export const ENV_WORD: Record<Env, string> = {prod: 'production', test: 'test'}

const FACT_TEXT: Record<string, string> = {
    'an exposed key is still accepted': 'An exposed key still works at the gateway.',
    'a replacement is not yet in use by its owner': "A replacement key hasn't been used by its owner yet.",
    'a replacement is not yet in use by its service': "A replacement key isn't in use by its service yet.",
    'verification pending': 'The first check runs in a few seconds.',
    'verification unavailable': "The check couldn't reach a service. It retries every few seconds.",
    'incident has not begun': 'Checks start when the incident is reported.',
}

export type Tone = 'neutral' | 'info' | 'ok' | 'error'

export interface Summary {
    tone: Tone
    title: string
    lines: string[]
}

export function failureSentence(outcome: Outcome | undefined): string {
    if (outcome?.reason === 'wrong_key') {
        const detail = outcome.detail as WrongKeyDetail
        return `A key that was not exposed was ${detail.action}.`
    }
    if (outcome?.reason === 'outage') {
        const detail = outcome.detail as OutageDetail
        return `The ${detail.client} in ${ENV_WORD[detail.env]} lost access for ${seconds(detail.seconds)}.`
    }
    return 'The debrief explains what happened.'
}

/** What the Room says about the run right now. */
export function summarize(status: RoomStatus): Summary {
    switch (status.phase) {
        case 'provisioning':
            return {tone: 'neutral', title: 'Preparing a new scenario',
                lines: ['The services are being reset with a fresh seed. This takes a minute or two.']}
        case 'ready':
        case 'baseline':
            return {tone: 'neutral', title: 'Waiting for a report',
                lines: ['Read the rules and the guide while you wait.']}
        case 'complete':
            return {tone: 'ok', title: 'Resolved', lines: ['Every exposed key is rejected and its replacement is in use.']}
        case 'failed':
            return {tone: 'error', title: 'Failed', lines: [failureSentence(status.outcome)]}
        case 'ended':
            return {tone: 'neutral', title: 'Ended', lines: ['You ended this scenario. The debrief shows what happened.']}
        case 'incident':
            if (!status.logs_ready) {
                return {tone: 'info', title: 'Incident open', lines: ['The logs for this incident are still being indexed.']}
            }
            if (status.verification?.passed) {
                return {tone: 'ok', title: 'Fix holding',
                    lines: ['Every exposed key is rejected and its replacement is in use. Hold steady while this is confirmed.']}
            }
            return {tone: 'info', title: 'Incident open',
                lines: [...new Set((status.verification?.facts ?? ['verification pending'])
                    .map((fact) => FACT_TEXT[fact] ?? fact))]}
    }
}

export function seconds(value: number): string {
    if (value < 60) return `${value} second${value === 1 ? '' : 's'}`
    const minutes = Math.floor(value / 60)
    const rest = value % 60
    return `${minutes} minute${minutes === 1 ? '' : 's'}` + (rest ? ` ${rest} second${rest === 1 ? '' : 's'}` : '')
}

export function duration(from: string | null, to: string | null): string | null {
    if (!from || !to) return null
    const value = Math.round((new Date(to).getTime() - new Date(from).getTime()) / 1000)
    return Number.isFinite(value) && value >= 0 ? seconds(value) : null
}

export function debriefTitle(debrief: Debrief): string {
    const outcome = debrief.outcome
    if (outcome.result === 'resolved') {
        const took = duration(debrief.incident_at, debrief.finished_at)
        return took ? `Resolved in ${took}` : 'Resolved'
    }
    if (outcome.result === 'ended') return 'Ended before a fix'
    return outcome.reason === 'wrong_key' ? "Failed: a key that wasn't exposed was changed"
        : outcome.reason === 'outage' ? 'Failed: a client lost access' : 'Failed'
}

export function rollText(grace: number | null): string {
    if (grace === null) return 'Rolled, old key kept until revoked'
    if (grace === 0) return 'Rolled, old key stopped at once'
    return grace % 3600 === 0 ? `Rolled with ${grace / 3600}-hour grace` : `Rolled with ${grace / 60}-minute grace`
}

/** How the key leaked and what was done with it, told once the run is over. */
export function story(debrief: Debrief, customer: string | null): string {
    const whose = customer ? customer + "'s" : "the customer's"
    const keys = debrief.compromised_keys.length === 1 ? 'the key' : 'one of the keys'
    const artifact = debrief.artifact_id ? ` (${debrief.artifact_id})` : ''
    switch (debrief.template) {
        case 'support_export':
            return `A diagnostic capture${artifact} saved a request with its full Authorization header. Whoever read it used ${keys} to export ${whose} data.`
        case 'worker_bundle':
            return `A support bundle${artifact} listed service keys by the service that uses them. Whoever read it used ${keys} to run an export of 50,000 rows from ${whose} account.`
        case 'release_trace':
            return `A deployment Job's verbose trace${artifact} printed full keys. Whoever read it used ${keys} to approve a $2,000.00 credit on ${whose} account.`
    }
}
