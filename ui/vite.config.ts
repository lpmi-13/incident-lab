import {defineConfig} from 'vitest/config'
import react from '@vitejs/plugin-react'

// The controller on ops-01 serves index.html for the Room and the console, and /assets/.
export default defineConfig({
    plugins: [react()],
    build: {outDir: 'dist', assetsDir: 'assets', sourcemap: false},
    server: {proxy: {'/api': 'http://127.0.0.1:8080'}},
    test: {environment: 'jsdom', globals: true, setupFiles: ['./vitest.setup.ts']},
})
