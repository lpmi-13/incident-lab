import {Hash, Inbox, Mail} from 'lucide-react'
import {formatDateTime, formatRelative} from '../lib/format'
import type {Notice as NoticeData, Phase} from '../lib/types'

function Received({at, label = 'Received'}: {at: string; label?: string}) {
    return (
        <span>
            {label} <time dateTime={at} title={formatDateTime(at) ?? undefined}>{formatRelative(at)}</time>
        </span>
    )
}

function initials(name: string): string {
    return name.split(' ').map((part) => part[0]).join('').slice(0, 2).toUpperCase()
}

/**
 * The report that opens the incident, shaped like the place it came from: a customer's support
 * ticket, an engineer's message in an internal channel, or a manager's email. It is the page's
 * headline and never names the environment.
 */
export function Notice({notice, phase}: {notice: NoticeData | null; phase: Phase | null}) {
    if (!notice) {
        return (
            <article className="report waiting" aria-labelledby="report-title">
                <h1 id="report-title" className="report-subject">
                    {phase === 'provisioning' ? 'Preparing a new scenario' : 'Nothing reported yet'}
                </h1>
                <p className="report-body">
                    {phase === 'provisioning'
                        ? 'The services are being reset with a fresh seed. The next report arrives once they are running.'
                        : 'Ordinary traffic is running. When someone notices a problem, their report appears here.'}
                </p>
            </article>
        )
    }
    if (notice.channel === 'chat') {
        return (
            <article className="report chat" aria-labelledby="report-title">
                <div className="report-head">
                    <span className="report-place"><Hash size={14} aria-hidden="true"/>{notice.place.replace(/^#/, '')}</span>
                    <Received at={notice.received_at} label="Posted"/>
                </div>
                <div className="chat-message">
                    <span className="avatar" aria-hidden="true">{initials(notice.author)}</span>
                    <div>
                        <h1 id="report-title" className="chat-author">
                            {notice.author} <span className="report-role">{notice.role}</span>
                        </h1>
                        <p className="report-body">{notice.body}</p>
                    </div>
                </div>
            </article>
        )
    }
    if (notice.channel === 'email') {
        return (
            <article className="report email" aria-labelledby="report-title">
                <div className="report-head">
                    <span className="report-place"><Mail size={14} aria-hidden="true"/>Email</span>
                    <Received at={notice.received_at}/>
                </div>
                <dl className="email-headers">
                    <dt>From</dt><dd>{notice.author}, {notice.role}</dd>
                    <dt>To</dt><dd>{notice.place}</dd>
                </dl>
                <h1 id="report-title" className="report-subject">{notice.subject}</h1>
                <div className="report-body email-body">
                    {notice.body.split('\n\n').map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
                </div>
            </article>
        )
    }
    return (
        <article className="report ticket" aria-labelledby="report-title">
            <div className="report-head">
                <span className="report-place"><Inbox size={14} aria-hidden="true"/>{notice.place}</span>
                <span className="mono report-ref">{notice.reference}</span>
                <Received at={notice.received_at}/>
            </div>
            <h1 id="report-title" className="report-subject">{notice.subject}</h1>
            <p className="report-from">From {notice.author}, {notice.role}</p>
            <p className="report-body">{notice.body}</p>
        </article>
    )
}
