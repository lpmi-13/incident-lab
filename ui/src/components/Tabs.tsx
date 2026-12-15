// Adapted from floci-ui's InspectorTabs (MIT, see LICENSE.floci-ui).
import type {KeyboardEvent} from 'react'

export function Tabs<T extends string>({idPrefix, tabs, active, onChange, label}: {
    idPrefix: string
    tabs: Array<{id: T; label: string}>
    active: T
    onChange: (tab: T) => void
    label: string
}) {
    function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
        const current = tabs.findIndex((tab) => tab.id === active)
        let next: number
        if (event.key === 'ArrowRight') next = (current + 1) % tabs.length
        else if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length
        else return
        event.preventDefault()
        onChange(tabs[next].id)
        document.getElementById(`${idPrefix}-tab-${tabs[next].id}`)?.focus()
    }
    return (
        <div className="tabs" role="tablist" aria-label={label} onKeyDown={handleKeyDown}>
            {tabs.map((tab) => (
                <button key={tab.id} id={`${idPrefix}-tab-${tab.id}`} className="tab" type="button" role="tab"
                        aria-selected={active === tab.id} aria-controls={`${idPrefix}-panel-${tab.id}`}
                        tabIndex={active === tab.id ? 0 : -1} onClick={() => onChange(tab.id)}>
                    {tab.label}
                </button>
            ))}
        </div>
    )
}
