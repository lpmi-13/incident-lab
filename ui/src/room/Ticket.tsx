import {formatDateTime, formatRelative} from '../lib/format'
import type {Phase, Ticket as TicketData} from '../lib/types'

/** The customer's report, in their words. It is the page's headline. */
export function Ticket({ticket, phase}: {ticket: TicketData | null; phase: Phase | null}) {
    if (!ticket) {
        return (
            <article className="ticket waiting" aria-labelledby="ticket-subject">
                <h1 id="ticket-subject" className="ticket-subject">
                    {phase === 'provisioning' ? 'Preparing a new scenario' : 'No ticket yet'}
                </h1>
                <p className="ticket-body">
                    {phase === 'provisioning'
                        ? 'The services are being reset with a fresh seed. The next ticket arrives once they are running.'
                        : 'Ordinary traffic is running. A customer ticket arrives here when something goes wrong.'}
                </p>
            </article>
        )
    }
    return (
        <article className="ticket" aria-labelledby="ticket-subject">
            <div className="ticket-head">
                <span className="mono ticket-ref">{ticket.reference}</span>
                <span>
                    Received <time dateTime={ticket.received_at} title={formatDateTime(ticket.received_at) ?? undefined}>
                        {formatRelative(ticket.received_at)}
                    </time>
                </span>
            </div>
            <h1 id="ticket-subject" className="ticket-subject">{ticket.subject}</h1>
            <p className="ticket-from">From {ticket.reporter}, {ticket.organization}</p>
            <p className="ticket-body">{ticket.body}</p>
        </article>
    )
}
