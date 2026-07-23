import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // This tells Vite to trust traffic coming from your specific Ngrok URL
    allowedHosts: [
      'chace-unhelmeted-unriotously.ngrok-free.dev'
    ],
    // Optional: If you want it to be accessible on your local Wi-Fi network too
    host: true, 
  }
})