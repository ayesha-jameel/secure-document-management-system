import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The dev server proxies /api to Flask so the browser sees ONE origin:
// no CORS configuration is needed and SameSite=Strict cookies just work.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: { '/api': { target: process.env.SDMS_API ?? 'http://127.0.0.1:5000', changeOrigin: false } },
  },
  build: { sourcemap: false },
})
