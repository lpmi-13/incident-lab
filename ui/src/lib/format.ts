import type {Env} from './types'

export const ENV_LABEL: Record<Env, string> = {prod: 'Production', test: 'Test'}

function toDate(value: string | null | undefined): Date | null {
    if (!value) return null
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? null : date
}

export function formatDateTime(value: string | null | undefined): string | null {
    const date = toDate(value)
    if (!date) return null
    return date.toLocaleString(undefined, {
        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
    })
}

/** "12 seconds ago", "in 4 minutes": how far a time is from now. */
export function formatRelative(value: string | null | undefined, now = Date.now()): string | null {
    const date = toDate(value)
    if (!date) return null
    const seconds = Math.round((date.getTime() - now) / 1000)
    const abs = Math.abs(seconds)
    const [amount, unit] = abs < 60 ? [abs, 'second'] : abs < 3600 ? [Math.floor(abs / 60), 'minute']
        : abs < 86400 ? [Math.floor(abs / 3600), 'hour'] : [Math.floor(abs / 86400), 'day']
    if (abs < 5) return seconds <= 0 ? 'just now' : 'in a few seconds'
    const phrase = `${amount} ${unit}${amount === 1 ? '' : 's'}`
    return seconds < 0 ? phrase + ' ago' : 'in ' + phrase
}

export function hashPrefix(hash: string, length = 12): string {
    return hash.slice(0, length)
}

/** Answers "When should the old key stop working?" */
export const GRACE_LABEL = (seconds: number | null): string => {
    if (seconds === null) return 'When I revoke it'
    if (seconds === 0) return 'Now'
    if (seconds < 3600) return `In ${seconds / 60} minutes`
    return `In ${seconds / 3600} hour${seconds === 3600 ? '' : 's'}`
}
