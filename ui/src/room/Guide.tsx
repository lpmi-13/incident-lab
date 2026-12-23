import {CopyField} from '../components/CopyField'

const HASH = `printf '%s' "$KEY" | sha256sum`
const PATCH = `kubectl -n ENV patch secret SERVICE-key -p '{"stringData":{"api_key":"NEW_KEY"}}'`
const RESTART = 'kubectl -n ENV rollout restart deployment/SERVICE'
const UNIT_FILE = 'systemctl cat SERVICE@ENV'
const EDIT = 'sudoedit FILE'
const UNIT_RESTART = 'sudo systemctl restart SERVICE@ENV'
const JOURNAL = 'journalctl -u SERVICE@ENV -n 20 --no-pager'

/** Reveal the guide one step at a time as the learner requests hints. */
export function Guide({logsHref, ciUrl, hints, rules}: {
    logsHref: string | null; ciUrl: string | null; hints: string[]; rules: string[]
}) {
    return (
        <section className="guide" aria-labelledby="guide-title">
            <h2 id="guide-title">Working the incident</h2>
            <ol>
                {hints.length >= 1 &&
                <li>
                    <h3>Scope</h3>
                    <p className="guide-aim">Turn the report into something you can search for.</p>
                    <p className="scenario-hint">{hints[0]}</p>
                    <p>
                        {logsHref
                            ? <a href={logsHref} target="_blank" rel="noopener">Open the flagged activity in the logs.</a>
                            : 'The flagged activity opens once its logs are indexed.'}{' '}
                        It holds every successful action of this kind, routine work included. Expand a line to see
                        its fields.
                    </p>
                </li>}
                {hints.length >= 2 &&
                <li>
                    <h3>Compare</h3>
                    <p className="guide-aim">Find the request that doesn't fit.</p>
                    <p className="scenario-hint">{hints[1]}</p>
                    <p>
                        Add a field to the search to narrow it, for example <code>principal_id:"VALUE"</code>, or put{' '}
                        <code>!</code> in front to hide what you have ruled out. Note which environment the odd request
                        came through.
                    </p>
                </li>}
                {hints.length >= 3 &&
                <li>
                    <h3>Pivot</h3>
                    <p className="guide-aim">Follow that request to where it came from.</p>
                    <p className="scenario-hint">{hints[2]}</p>
                    <p>
                        Replace the whole search with <code>request_id:"VALUE"</code>. The gateway's line adds{' '}
                        <code>source_label</code>, and <code>key_hint</code>: the key's environment prefix and last
                        four characters.
                    </p>
                </li>}
                {hints.length >= 4 &&
                <li>
                    <h3>Trace</h3>
                    <p className="guide-aim">Find where the key leaked.</p>
                    <p className="scenario-hint">{hints[3]}</p>
                    <p>
                        Search <code>source_label:"VALUE"</code> and look at the earliest lines. If they are missing,
                        widen the time range to before the report. Note whether the leaked copy is still there for
                        others to read: a leak can outlast the fix.
                    </p>
                </li>}
                {hints.length >= 5 &&
                <li>
                    <h3>Confirm and fix</h3>
                    <p className="guide-aim">Prove which key it is, then replace it without cutting off its client.</p>
                    <p className="scenario-hint">{hints[4]}</p>
                    <p>
                        Check that the full key's prefix and last four characters match the gateway's key hint. Then
                        hash it in the <span className="nowrap">edge-01</span> terminal:
                    </p>
                    <CopyField value={HASH} label="Command to hash a key"/>
                    <p>
                        Search for the hash in the <a href="/console/" target="_blank" rel="noopener">key console</a>. It
                        matches exactly one key; the last four characters alone find nothing there. Owners hold several
                        keys, with the same names in production and test.
                    </p>
                    <div className="hint-rules">
                        <strong>Keep in mind</strong>
                        <ul>{rules.map((rule) => <li key={rule}>{rule}</li>)}</ul>
                    </div>
                    <p>
                        Roll the key in the console and choose when the old key stops working. The new key is shown
                        once. Then give it to whatever uses the old key, the way that workload reads it. In the
                        commands, <code>ENV</code> is <code>prod</code> or <code>test</code>.
                    </p>
                    <dl className="workloads">
                        <dt>A Kubernetes service</dt>
                        <dd>
                            <p>Reads its key from a Secret. Patch the Secret, then restart the Deployment:</p>
                            <CopyField value={PATCH} label="Command to give a Kubernetes service its new key"/>
                            <CopyField value={RESTART} label="Command to restart a Kubernetes service"/>
                        </dd>
                        <dt>A service on <span className="nowrap">edge-01</span></dt>
                        <dd>
                            <p>
                                Runs under systemd and reads its key from an environment file when it starts. The unit
                                names the file. Edit it, restart the service and check its journal:
                            </p>
                            <CopyField value={UNIT_FILE} label="Command to show a service's unit"/>
                            <CopyField value={EDIT} label="Command to edit a file as root"/>
                            <CopyField value={UNIT_RESTART} label="Command to restart a service on edge-01"/>
                            <CopyField value={JOURNAL} label="Command to read a service's journal"/>
                        </dd>
                        <dt>A CI pipeline</dt>
                        <dd>
                            <p>
                                Reads its key from a repository secret when each run starts. In{' '}
                                {ciUrl ? <a href={ciUrl} target="_blank" rel="noopener">CI</a> : 'CI'}, open the
                                repository's settings, then Actions, then Secrets, and edit the secret. Re-run a
                                scheduled run, or wait for the next one: they start every minute.
                            </p>
                        </dd>
                    </dl>
                    <p>
                        When the console shows the new key in use, revoke the old key. The Room checks the result on
                        its own.
                    </p>
                </li>}
            </ol>
        </section>
    )
}
