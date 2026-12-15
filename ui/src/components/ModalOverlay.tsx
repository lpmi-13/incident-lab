// Adapted from floci-ui's ModalOverlay (MIT, see LICENSE.floci-ui).
import {type HTMLAttributes, type MouseEvent, type ReactNode, useEffect, useId, useRef, useState} from 'react'

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
const FIELD = 'input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled])'

interface ModalOverlayProps extends Omit<HTMLAttributes<HTMLDivElement>, 'onClick' | 'role'> {
    onClose: () => void
    /** A dialog that must not close by Escape or a backdrop click, such as one showing a key once. */
    dismissible?: boolean
    children: ReactNode
}

/**
 * Backdrop for every modal: a dialog named by its first heading, focus moved inside and kept
 * there, Escape or a backdrop click to close, and focus returned to the control that opened it.
 */
export function ModalOverlay({onClose, dismissible = true, className = 'modal-overlay', children, ...rest}: ModalOverlayProps) {
    const overlayRef = useRef<HTMLDivElement>(null)
    const headingId = useId()
    const [opener] = useState(() => document.activeElement instanceof HTMLElement ? document.activeElement : null)
    const onCloseRef = useRef(onClose)
    useEffect(() => {
        onCloseRef.current = onClose
    }, [onClose])

    useEffect(() => {
        const overlay = overlayRef.current
        if (!overlay) return
        const heading = overlay.querySelector('h1, h2, h3')
        if (heading) {
            if (!heading.id) heading.id = headingId
            overlay.setAttribute('aria-labelledby', heading.id)
        }
        if (!overlay.contains(document.activeElement)) {
            (overlay.querySelector<HTMLElement>(FIELD) ?? overlay.querySelector<HTMLElement>(FOCUSABLE) ?? overlay).focus()
        }
        function onKeyDown(event: KeyboardEvent) {
            if (!overlay) return
            if (event.key === 'Escape' && dismissible) {
                onCloseRef.current()
                return
            }
            if (event.key !== 'Tab') return
            const focusable = [...overlay.querySelectorAll<HTMLElement>(FOCUSABLE)]
            const first = focusable[0] ?? overlay
            const last = focusable[focusable.length - 1] ?? overlay
            const active = document.activeElement
            if (event.shiftKey && (active === first || !overlay.contains(active))) {
                event.preventDefault()
                last.focus()
            } else if (!event.shiftKey && (active === last || !overlay.contains(active))) {
                event.preventDefault()
                first.focus()
            }
        }
        document.addEventListener('keydown', onKeyDown)
        return () => {
            document.removeEventListener('keydown', onKeyDown)
            opener?.focus()
        }
    }, [headingId, opener, dismissible])

    function handleClick(event: MouseEvent<HTMLDivElement>) {
        if (dismissible && event.target === event.currentTarget) onClose()
    }

    return (
        <div {...rest} ref={overlayRef} className={className} role="dialog" aria-modal="true"
             tabIndex={-1} onClick={handleClick}>
            {children}
        </div>
    )
}
