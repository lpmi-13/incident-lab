import '@fontsource/sora/400.css'
import '@fontsource/sora/600.css'
import '@fontsource/sora/700.css'
import '@fontsource/space-mono/400.css'
import './styles/kit.css'
import './styles/console.css'
import './styles/room.css'
import {StrictMode} from 'react'
import {createRoot} from 'react-dom/client'
import {ConsoleApp} from './console/ConsoleApp'
import {RoomApp} from './room/RoomApp'

// One app, two pages: the controller serves the same index.html at / and /console/.
const isConsole = window.location.pathname.startsWith('/console')
document.title = isConsole ? 'Key console - Incident Lab' : 'Room - Incident Lab'
createRoot(document.getElementById('root')!).render(<StrictMode>{isConsole ? <ConsoleApp/> : <RoomApp/>}</StrictMode>)
