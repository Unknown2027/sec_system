import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    ...(process.env.DISABLE_HMR === 'true'
      ? [
          {
            name: 'disable-hmr-client-ws',
            apply: 'serve' as const,
            enforce: 'post' as const,
            transform(code: string, id: string) {
              const cleanId = id.split('?')[0] ?? ''
              if (
                !cleanId.endsWith('/dist/client/client.mjs') &&
                !cleanId.endsWith('\\dist\\client\\client.mjs')
              ) {
                return null
              }
              const target = 'transport.connect(createHMRHandler(handleMessage));'
              if (!code.includes(target)) return null
              return {
                code: code.replace(target, '/* HMR disabled (DISABLE_HMR=true) */'),
                map: null,
              }
            },
          },
        ]
      : []),
  ],
  // Em dev, o browser fala com /api na mesma origem (sem CORS); em
  // produção pode usar VITE_API_BASE_URL direta (API com CORS configurado).
  server: {
    host: '0.0.0.0',
    port: 3000,
    allowedHosts: true,
    hmr: process.env.DISABLE_HMR !== 'true',
    ws: process.env.DISABLE_HMR === 'true' ? false : undefined,
    proxy: {
      '/api': {
        target: process.env.VITE_API_PROXY_TARGET ?? 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
      '/healthz': {
        target: process.env.VITE_API_PROXY_TARGET ?? 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
  },
})
