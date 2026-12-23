import {RotateCcw} from 'lucide-react'
import {formatDateTime} from '../lib/format'
import type {Debrief as DebriefData, WrongKeyDetail} from '../lib/types'
import {CLUE_WORD, ENV_WORD, debriefTitle, disruptionSentence, failureSentence, leakAftermath, rollText, story} from './text'

/** A key named the way the console shows it: its name, and whose it is. */
function KeyCell({owner, name}: {owner: string | null; name: string | null}) {
    return <span className="key-cell"><span className="key-name">{name ?? 'Unknown key'}</span><span className="muted">{owner ?? 'Unknown owner'}</span></span>
}

function keyPhrase({owner, name}: {owner: string | null; name: string | null}) {
    return `${owner ?? 'an unknown owner'}'s key “${name ?? 'unknown'}”`
}

function EnvTag({env}: {env: 'prod' | 'test' | null}) {
    if (!env) return null
    return <span className={'env-tag ' + env}>{env === 'prod' ? 'Production' : 'Test'}</span>
}

export function Debrief({debrief, customer, onNewScenario, busy}: {
    debrief: DebriefData
    customer: string | null
    onNewScenario: () => void
    busy: boolean
}) {
    const outcome = debrief.outcome
    const tone = outcome.result === 'resolved' ? 'ok' : outcome.result === 'failed' ? 'error' : 'neutral'
    const wrong = outcome.reason === 'wrong_key' ? outcome.detail as WrongKeyDetail : null
    const evidence = [
        {label: "The attacker's first request", ids: debrief.evidence.action ? [debrief.evidence.action] : []},
        {label: 'Their first request with the second key', ids: debrief.evidence.second_action ? [debrief.evidence.second_action] : []},
        {label: 'The leak being read', ids: debrief.evidence.leak ? [debrief.evidence.leak] : []},
        {label: "The scope grant, in the key's audit", ids: debrief.evidence.privilege ?? []},
    ].filter((item) => item.ids.length)
    return (
        <section className={'debrief ' + tone} aria-labelledby="debrief-title">
            <h2 id="debrief-title">{debriefTitle(debrief)}</h2>
            {outcome.result === 'failed' && (
                <p className="debrief-reason">
                    {wrong
                        ? `You ${wrong.action} ${keyPhrase(wrong)} in ${wrong.env ? ENV_WORD[wrong.env] : 'an environment'} at ${formatDateTime(wrong.at)}. It was not exposed.`
                        : failureSentence(outcome)}
                </p>
            )}

            <h3>What happened</h3>
            <p>{story(debrief, customer)}</p>
            <p>
                It happened in {ENV_WORD[debrief.env]}. The attacker sent {debrief.attack_requests} request
                {debrief.attack_requests === 1 ? '' : 's'} with the exposed key{debrief.compromised_keys.length === 1 ? '' : 's'} through the {ENV_WORD[debrief.env]} gateway.
            </p>

            <p>The report's starting clue was {CLUE_WORD[debrief.clue]}.</p>

            <h3>How the key leaked</h3>
            {leakAftermath(debrief.leak).map((line) => <p key={line}>{line}</p>)}
            {debrief.leak && (
                <p><a href={debrief.leak.path} target="_blank" rel="noopener">Open run {debrief.leak.run} in CI</a></p>
            )}

            <h3>Exposed keys</h3>
            <ul className="debrief-keys">
                {debrief.compromised_keys.map((key) => (
                    <li key={key.credential_id}>
                        <KeyCell owner={key.owner} name={key.name}/>
                        <span className="muted">{key.kind === 'service' ? 'Service key' : "A person's key"}</span>
                        <EnvTag env={key.env}/>
                    </li>
                ))}
            </ul>

            <h3>Your key changes</h3>
            {debrief.actions.length === 0 ? <p className="muted">You made no key changes.</p> : (
                <div className="table-scroll">
                    <table className="table">
                        <thead><tr><th>Time</th><th>Change</th><th>Key</th><th>Environment</th><th>Exposed?</th></tr></thead>
                        <tbody>
                            {[...debrief.actions].sort((a, b) => a.at.localeCompare(b.at)).map((action) => (
                                <tr key={action.at + action.credential_id + action.action}>
                                    <td>{formatDateTime(action.at)}</td>
                                    <td>{action.action === 'revoked' ? 'Revoked' : rollText(action.grace_seconds)}</td>
                                    <td><KeyCell owner={action.owner} name={action.name}/></td>
                                    <td><EnvTag env={action.env}/></td>
                                    <td>
                                        <span className={'status ' + (action.on_compromised_key ? 'active' : 'revoked')}>
                                            {action.on_compromised_key ? 'Exposed key' : 'Not exposed'}
                                        </span>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            <h3>Disruption</h3>
            {debrief.disruption.length === 0 ? <p className="muted">No client lost access.</p> : (
                <ul className="debrief-list">
                    {debrief.disruption.map((item) => (
                        <li key={item.env + item.client}>{disruptionSentence(item)}</li>
                    ))}
                </ul>
            )}

            <h3>Evidence to look up</h3>
            <dl className="facts">
                {evidence.map((item) => (
                    <div key={item.label}>
                        <dt>{item.label}</dt>
                        <dd>{item.ids.map((id) => <span key={id} className="mono evidence-id">{id}</span>)}</dd>
                    </div>
                ))}
                <div>
                    <dt>Seed, to replay this scenario</dt>
                    <dd><span className="mono evidence-id">{debrief.seed}</span></dd>
                </div>
            </dl>
            <button type="button" className="button primary" onClick={onNewScenario} disabled={busy}>
                <RotateCcw size={14} aria-hidden="true"/>Start a new scenario
            </button>
        </section>
    )
}
