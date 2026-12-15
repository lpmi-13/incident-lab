import {Check, Copy} from 'lucide-react'
import {useRef, useState} from 'react'

/** A read-only value with a copy button. Falls back to selecting the text where the clipboard API is unavailable. */
export function CopyField({value, label}: {value: string; label: string}) {
    const inputRef = useRef<HTMLInputElement>(null)
    const [copied, setCopied] = useState(false)
    async function copy() {
        try {
            await navigator.clipboard.writeText(value)
        } catch {
            inputRef.current?.select()
            document.execCommand?.('copy')
        }
        setCopied(true)
        window.setTimeout(() => setCopied(false), 2000)
    }
    return (
        <div className="copy-field">
            <input ref={inputRef} className="mono" readOnly value={value} aria-label={label}
                   onFocus={(event) => event.currentTarget.select()}/>
            <button type="button" className="button" onClick={copy}>
                {copied ? <Check size={14} aria-hidden="true"/> : <Copy size={14} aria-hidden="true"/>}
                {copied ? 'Copied' : 'Copy'}
            </button>
        </div>
    )
}
