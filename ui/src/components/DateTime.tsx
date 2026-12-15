import {formatDateTime, formatRelative} from '../lib/format'

/** A time in one style everywhere, with the exact ISO timestamp on hover. */
export function DateTime({value, relative = false, fallback = 'Never'}: {value: string | null; relative?: boolean; fallback?: string}) {
    const shown = relative ? formatRelative(value) : formatDateTime(value)
    if (!value || shown === null) return <>{fallback}</>
    return <time dateTime={value} title={value}>{shown}</time>
}
