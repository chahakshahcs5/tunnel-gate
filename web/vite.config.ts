import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5174,
    proxy: {
      '/api': { target: 'http://127.0.0.1:7501' },
      '/healthz': { target: 'http://127.0.0.1:7501' },
      '/llms.txt': { target: 'http://127.0.0.1:7501' },
      '/openapi.json': { target: 'http://127.0.0.1:7501' },
    },
  },
})
