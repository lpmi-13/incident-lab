import {AlertTriangle, KeyRound} from 'lucide-react'
import {useState} from 'react'
import {ModalOverlay} from '../components/ModalOverlay'
import {CopyField} from '../components/CopyField'
import {ApiError, api} from '../lib/api'
import {ENV_LABEL, GRACE_LABEL, formatRelative, hashPrefix} from '../lib/format'
import type {KeyRow, RolledKey} from '../lib/types'

const RULE = 'Only change keys that were exposed. Rolling or revoking any other key, in either environment, ends the exercise.'

/** Which key an action is about to touch: environment, owner, key name and the start of its hash. */
export function KeyIdentity({row}: {row: KeyRow}) {
    return (
        <dl className={'key-identity ' + row.env}>
            <div><dt>Environment</dt><dd><span className={'env-tag ' + row.env}>{ENV_LABEL[row.env]}</span></dd></div>
            <div><dt>Owner</dt><dd>{row.owner}</dd></div>
            <div><dt>Key name</dt><dd>{row.name}</dd></div>
            <div><dt>SHA-256</dt><dd className="mono">{hashPrefix(row.key_hash)}…</dd></div>
        </dl>
    )
}

function errorMessage(error: unknown): string {
    if (error instanceof ApiError) {
        if (error.code === 'no_active_incident') return 'Keys can be changed only while an incident is under way.'
        if (error.code === 'already_revoked') return 'This key is already revoked.'
        if (error.code === 'key_not_found') return 'This key no longer exists. A new scenario may have started.'
    }
    return 'The key service did not answer. Check the key again before retrying.'
}

export function RollDialog({row, graceChoices, onClose, onRolled}: {
    row: KeyRow
    graceChoices: Array<number | null>
    onClose: () => void
    onRolled: (rolled: RolledKey) => void
}) {
    const [grace, setGrace] = useState<number | null>(graceChoices.includes(900) ? 900 : graceChoices[0])
    const [busy, setBusy] = useState(false)
    const [error, setError] = useState<string | null>(null)
    async function submit() {
        setBusy(true)
        setError(null)
        try {
            onRolled(await api.roll(row.credential_id, grace))
        } catch (caught) {
            setError(errorMessage(caught))
            setBusy(false)
        }
    }
    return (
        <ModalOverlay onClose={onClose} dismissible={!busy}>
            <div className="modal">
                <h2>Roll this key?</h2>
                <KeyIdentity row={row}/>
                <p className="muted">Rolling issues a new key with the same owner, environment and scopes. You see the new key once. Until the old key expires or you revoke it, both work.</p>
                <fieldset className="grace">
                    <legend>When should the old key stop working?</legend>
                    {graceChoices.map((choice) => (
                        <label key={String(choice)} className="grace-option">
                            <input type="radio" name="grace" checked={grace === choice}
                                   onChange={() => setGrace(choice)}/>
                            <span>{GRACE_LABEL(choice)}</span>
                        </label>
                    ))}
                </fieldset>
                {grace === 0 && (
                    <p className="callout warn"><AlertTriangle size={14} aria-hidden="true"/>
                        Anything still using the old key is rejected as soon as you roll.</p>
                )}
                <p className="rule">{RULE}</p>
                {error && <p className="error-text" role="alert">{error}</p>}
                <div className="modal-footer">
                    <button type="button" className="button" onClick={onClose} disabled={busy}>Cancel</button>
                    <button type="button" className="button primary" onClick={submit} disabled={busy}>
                        <KeyRound size={14} aria-hidden="true"/>{busy ? 'Rolling…' : 'Roll key'}
                    </button>
                </div>
            </div>
        </ModalOverlay>
    )
}

export function RevokeDialog({row, replacement, onClose, onRevoked}: {
    row: KeyRow
    replacement: KeyRow | null
    onClose: () => void
    onRevoked: () => void
}) {
    const [busy, setBusy] = useState(false)
    const [error, setError] = useState<string | null>(null)
    async function submit() {
        setBusy(true)
        setError(null)
        try {
            await api.revoke(row.credential_id)
            onRevoked()
        } catch (caught) {
            setError(errorMessage(caught))
            setBusy(false)
        }
    }
    return (
        <ModalOverlay onClose={onClose} dismissible={!busy}>
            <div className="modal">
                <h2>Revoke this key?</h2>
                <KeyIdentity row={row}/>
                <p>The gateway rejects every request with this key from now on. Anything still using it stops working. Revoking cannot be undone.</p>
                <dl className="facts compact">
                    <dt>This key last used</dt>
                    <dd>{formatRelative(row.last_used_at) ?? 'Never'}</dd>
                    {replacement && <>
                        <dt>Its replacement last used</dt>
                        <dd>{formatRelative(replacement.last_used_at) ?? 'Never'}</dd>
                    </>}
                </dl>
                <p className="rule">{RULE}</p>
                {error && <p className="error-text" role="alert">{error}</p>}
                <div className="modal-footer">
                    <button type="button" className="button" onClick={onClose} disabled={busy}>Cancel</button>
                    <button type="button" className="button danger" onClick={submit} disabled={busy}>
                        {busy ? 'Revoking…' : 'Revoke key'}
                    </button>
                </div>
            </div>
        </ModalOverlay>
    )
}

/** The only time a new key is ever shown. Closing it discards the value. */
export function NewKeyPanel({row, rolled, onClose}: {row: KeyRow; rolled: RolledKey; onClose: () => void}) {
    const namespace = row.env
    return (
        <ModalOverlay onClose={onClose} dismissible={false}>
            <div className="modal new-key">
                <h2>New key for {row.owner}</h2>
                <p>Copy it now. This is the only time the console shows it; it keeps only the key's hash.</p>
                <CopyField value={rolled.key} label="New key"/>
                <dl className="facts compact">
                    <dt>New key ID</dt>
                    <dd className="mono">{rolled.credential_id}</dd>
                    <dt>Old key</dt>
                    <dd>{rolled.old_expires_at
                        ? <>expires {formatRelative(rolled.old_expires_at)}</>
                        : 'stays active until you revoke it'}</dd>
                </dl>
                {row.kind === 'service' ? (
                    <div className="next-steps">
                        <h3>Move the service to the new key</h3>
                        <p className="muted">A service reads its key from its Kubernetes Secret. In the edge terminal, patch the Secret and restart the service:</p>
                        <pre>{`kubectl -n ${namespace} get secrets
kubectl -n ${namespace} patch secret NAME -p '{"stringData":{"api_key":"NEW_KEY"}}'
kubectl -n ${namespace} rollout restart deployment/SERVICE`}</pre>
                        <p className="muted">When the new key shows a recent last use here, revoke the old key.</p>
                    </div>
                ) : (
                    <div className="next-steps">
                        <h3>{row.owner} has the new key</h3>
                        <p className="muted">Their requests move to it now. When the new key shows a recent last use here, revoke the old key.</p>
                    </div>
                )}
                <div className="modal-footer">
                    <button type="button" className="button primary" onClick={onClose}>I have copied the key</button>
                </div>
            </div>
        </ModalOverlay>
    )
}
