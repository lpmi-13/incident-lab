import {ShieldAlert} from 'lucide-react'
import {CopyField} from '../components/CopyField'

const HASH = `printf '%s' "$KEY" | sha256sum`
const PATCH = `kubectl -n ENV patch secret SERVICE-key -p '{"stringData":{"api_key":"NEW_KEY"}}'`
const RESTART = 'kubectl -n ENV rollout restart deployment/SERVICE'

export function Rules({rules}: {rules: string[]}) {
    return (
        <section className="rules" aria-labelledby="rules-title">
            <ShieldAlert size={18} aria-hidden="true"/>
            <div>
                <h2 id="rules-title">Before you change a key</h2>
                <ul>{rules.map((rule) => <li key={rule}>{rule}</li>)}</ul>
            </div>
        </section>
    )
}

/** The same three steps for every incident: a guide to the work, not a tracker of it. */
export function Guide({instruction, logsHref}: {instruction: string; logsHref: string | null}) {
    return (
        <section className="guide" aria-labelledby="guide-title">
            <h2 id="guide-title">Working the incident</h2>
            <ol>
                <li>
                    <h3>Investigate</h3>
                    <p className="guide-aim">Find the requests behind the report.</p>
                    <p>
                        {instruction}{' '}
                        {logsHref
                            ? <a href={logsHref} target="_blank" rel="noopener">Open the flagged activity in the logs.</a>
                            : 'The flagged activity opens once its logs are indexed.'}
                    </p>
                    <p>
                        Search a value to follow it, for example <code>request_id:"VALUE"</code> or{' '}
                        <code>key_hint:"VALUE"</code>. Routine privileged work and rejected requests are in the logs too.
                    </p>
                </li>
                <li>
                    <h3>Isolate</h3>
                    <p className="guide-aim">Find the exposed key.</p>
                    <p>
                        The gateway line shows only the key's environment prefix and last four characters, and which
                        environment the request came through. Find where the full key leaked, then hash it in the{' '}
                        <span className="nowrap">edge-01</span> terminal:
                    </p>
                    <CopyField value={HASH} label="Command to hash a key"/>
                    <p>
                        Search for the hash in the <a href="/console/" target="_blank" rel="noopener">key console</a>. It
                        matches exactly one key. Owners hold several keys, with the same names in production and test.
                    </p>
                </li>
                <li>
                    <h3>Remediate</h3>
                    <p className="guide-aim">Replace the key without cutting off the client that uses it.</p>
                    <p>
                        Roll the key in the console and choose when the old key stops working. The new key is shown
                        once. A person's new key reaches them at once. A service reads its key from a Kubernetes Secret,
                        so patch it and restart the service from the <span className="nowrap">edge-01</span> terminal, with <code>ENV</code> as{' '}
                        <code>prod</code> or <code>test</code>:
                    </p>
                    <CopyField value={PATCH} label="Command to give a service its new key"/>
                    <CopyField value={RESTART} label="Command to restart a service"/>
                    <p>
                        When the console shows the new key in use, revoke the old key. The Room checks the result on
                        its own.
                    </p>
                </li>
            </ol>
        </section>
    )
}
