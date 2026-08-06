import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // During local `npm run dev`, forward API calls to the Flask backend
    // so the frontend can use relative `/api` URLs (same as production).
    proxy: {
      '/api': 'http://localhost:5000',
    },
  },
})
