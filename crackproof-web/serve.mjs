// Tiny static server for dist/ with the MIME types wasm needs
// (application/wasm — required for WebAssembly.compileStreaming).
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./dist/', import.meta.url));
const port = process.env.PORT ? Number(process.env.PORT) : 8080;

const mime = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript',
    '.mjs': 'text/javascript',
    '.wasm': 'application/wasm',
    '.css': 'text/css',
    '.json': 'application/json',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
};

http
    .createServer(async (req, res) => {
        try {
            let path = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
            if (path === '/') path = '/index.html';
            const file = normalize(join(root, path));
            if (!file.startsWith(root)) {
                res.writeHead(403);
                res.end('forbidden');
                return;
            }
            const data = await readFile(file);
            res.writeHead(200, {
                'content-type': mime[extname(file)] ?? 'application/octet-stream',
                'cache-control': 'no-store',
            });
            res.end(data);
        } catch {
            res.writeHead(404);
            res.end('not found');
        }
    })
    .listen(port, '127.0.0.1', () => {
        console.log(`CrackProof web: http://127.0.0.1:${port}/`);
    });