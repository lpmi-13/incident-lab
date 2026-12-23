/** Who calls the platform, what their requests pass through, and which log each step writes. */
export function SystemMap() {
    return (
        <section className="system-map" aria-labelledby="map-title">
            <h2 id="map-title">How requests flow</h2>
            <div className="map-scroll">
                <svg viewBox="0 0 760 330" role="img" aria-labelledby="map-svg-title map-svg-desc">
                    <title id="map-svg-title">The path of an API request</title>
                    <desc id="map-svg-desc">
                        Services on edge-01, Kubernetes services, the CI pipeline, staff and anyone else who holds a
                        key send requests to the API gateway on edge-01. The gateway asks the key service to check
                        the key, then passes the request to the business API of its environment. The gateway writes
                        the gateway log, and the business API writes the audit log. The key console manages the keys
                        in the key service.
                    </desc>
                    <defs>
                        <marker id="map-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7"
                                orient="auto-start-reverse">
                            <path d="M0 0 8 4 0 8z"/>
                        </marker>
                    </defs>

                    <g className="map-lines">
                        <path d="M190 32H222V136M190 84H222M190 188H222V136"/>
                        <path d="M190 136H282" markerEnd="url(#map-arrow)"/>
                        <path className="unknown" d="M190 240H222V188"/>
                        <path d="M460 112H508V56H554" markerEnd="url(#map-arrow)"/>
                        <path d="M460 160H554" markerEnd="url(#map-arrow)"/>
                        <path className="log" d="M372 194V264" markerEnd="url(#map-arrow)"/>
                        <path className="log" d="M654 194V264" markerEnd="url(#map-arrow)"/>
                    </g>

                    <Box x={10} y={12} w={180} h={40} title="Services on edge-01"/>
                    <Box x={10} y={64} w={180} h={40} title="Kubernetes services"/>
                    <Box x={10} y={116} w={180} h={40} title="CI pipeline"/>
                    <Box x={10} y={168} w={180} h={40} title="Staff"/>
                    <Box x={10} y={220} w={180} h={40} title="Anyone else with a key" kind="unknown"/>

                    <Box x={284} y={78} w={176} h={116} title="API gateway" kind="gateway"
                         lines={['on edge-01', 'port 80: production', 'port 8080: test']}/>
                    <Box x={556} y={26} w={196} h={60} title="Key service" lines={['managed in the key console']}/>
                    <Box x={556} y={126} w={196} h={68} title="Business API" lines={['one per environment']}/>

                    <text className="map-label" x={516} y={50}>key</text>
                    <text className="map-label" x={468} y={178}>who is calling</text>

                    <Box x={284} y={266} w={176} h={56} title="Gateway log" kind="log" lines={['source, key ID']}/>
                    <Box x={556} y={266} w={196} h={56} title="Audit log" kind="log" lines={['who did what']}/>
                    <path className="map-join" d="M460 294H556"/>
                    <text className="map-label" x={508} y={286} textAnchor="middle">request ID</text>
                </svg>
            </div>
            <p>
                Every caller sends its key to the gateway, wherever it runs. The gateway checks the key, then tells the
                business API who is calling. The key goes no further, and logs name it only by its ID.
            </p>
        </section>
    )
}

function Box({x, y, w, h, title, lines = [], kind = ''}: {
    x: number; y: number; w: number; h: number; title: string; lines?: string[]; kind?: string
}) {
    const top = y + h / 2 - lines.length * 9 + 5
    return (
        <g className={'map-box ' + kind}>
            <rect x={x} y={y} width={w} height={h} rx={7}/>
            <text x={x + w / 2} y={top} textAnchor="middle">{title}</text>
            {lines.map((line, index) => (
                <text key={line} className="map-detail" x={x + w / 2} y={top + 18 * (index + 1)} textAnchor="middle">{line}</text>
            ))}
        </g>
    )
}
