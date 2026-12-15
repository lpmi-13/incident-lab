// Adapted from floci-ui's EmptyState (MIT, see LICENSE.floci-ui).
import type {LucideIcon} from 'lucide-react'
import type {ReactNode} from 'react'

export function EmptyState({icon: Icon, title, children}: {icon: LucideIcon; title: string; children?: ReactNode}) {
    return (
        <div className="empty">
            <div className="empty-icon"><Icon size={22} aria-hidden="true"/></div>
            <h2>{title}</h2>
            {children && <p>{children}</p>}
        </div>
    )
}
