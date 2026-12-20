# Orahako Vercel Edge Proxy

Node.js Serverless Function proxy for Orahako Web PWA, compatible with raw IPv4 academic origins (e.g. `http://210.44.16.13`) that enforce strict `Host` header validation.

## Environment Variables

- `ALLOWED_HOSTS` (optional, default includes `210.44.16.13`): comma-separated allowed upstream hosts (supports `*.example.com`, or `*` when `PROXY_TOKEN` is set).
- `PROXY_TOKEN` (recommended): comma-separated access tokens sent via `X-Proxy-Token`.
- `ALLOWED_ORIGINS` (optional): extra CORS origins merged with `https://orahako.welain.com` and `http://localhost:3000`/`3010`.

## Endpoints

Both `/` and `/api/proxy` map to `api/proxy.js` (deployed in Vercel `hkg1` region).
