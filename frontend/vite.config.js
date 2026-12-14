import { defineConfig } from 'vite'

export default defineConfig({
  base: '/dashboard/',
  server: {
    proxy: {
      '/analyze': 'http://127.0.0.1:8000',
      '/investigations': 'http://127.0.0.1:8000',
    },
  },
})
