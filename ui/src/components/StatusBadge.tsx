import type {KeyStatus} from '../lib/types'

const LABEL: Record<KeyStatus, string> = {active: 'Active', expiring: 'Expiring', expired: 'Expired', revoked: 'Revoked'}

export function StatusBadge({status}: {status: KeyStatus}) {
    return <span className={'status ' + status}>{LABEL[status]}</span>
}
