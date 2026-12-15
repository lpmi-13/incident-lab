import '@fontsource/sora/400.css'
import '@fontsource/sora/600.css'
import '@fontsource/sora/700.css'
import '@fontsource/space-mono/400.css'
import './styles/kit.css'
import './styles/console.css'
import {StrictMode} from 'react'
import {createRoot} from 'react-dom/client'
import {ConsoleApp} from './console/ConsoleApp'

document.title = 'Key console - Incident Lab'
createRoot(document.getElementById('root')!).render(<StrictMode><ConsoleApp/></StrictMode>)
