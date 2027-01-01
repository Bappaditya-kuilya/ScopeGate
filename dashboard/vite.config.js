import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({
    plugins: [react()],
    server: {
        host: '127.0.0.1',
        proxy: {
            '/gateway': {
                target: 'http://127.0.0.1:8081',
                rewrite: function (path) { return path.replace(/^\/gateway/, ''); },
            },
        },
    },
});
