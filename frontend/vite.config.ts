import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

export default defineConfig({
  plugins: [svelte()],
  base: '/static/dist/',
  build: {
    outDir: '../static/dist',
    emptyOutDir: true
  },
  server: {
    port: 5173,
    proxy: {
      '/account': 'http://localhost:3005',
      '/oauth': 'http://localhost:3005',
      '/admin/apps': 'http://localhost:3005',
      '/admin/send-legal-updates': 'http://localhost:3005',
      '/static/uploads': 'http://localhost:3005',
      '/static/security.js': 'http://localhost:3005'
    }
  }
});
