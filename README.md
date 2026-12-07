# @swiish/sdk

TypeScript/Node.js SDK for `swiish`. `SwiishServer` is an in-process `net.Server` subclass: your app dials **out** to a swiish gateway over QUIC and receives public traffic as ordinary sockets, with no open inbound ports, no public IP and no proxy sidecar.

## Installation

```bash
npm install @swiish/sdk
```

Or build from a local checkout:

```bash
npm install && npm run build
```

## Quick start (Express or plain Node HTTP)

```typescript
import { startServer, identityMiddleware } from '@swiish/sdk';

const attachIdentity = identityMiddleware();

await startServer((req, res) => {
  attachIdentity(req, res, () => {
    res.end(`hello ${req.user?.email ?? 'world'}\n`);
  });
}, {
  gatewayAddr: 'edge.swii.sh:5858',
  networkId: 'my-network',
  authToken: process.env.SWIISH_AUTH_TOKEN, // shared token or swt1. capability token
  name: 'my-app',                           // → https://my-app.swii.sh
});
```

You can pass an Express `app`, a `(req, res)` handler, or an `http.Server` to `startServer` or `new SwiishServer(...)`. `getRequestIdentity(req)` and `getRequestProof(req)` are also available directly.

## Your own domain (automatic ACME certificate)

Point a `CNAME` for your domain at the gateway domain, then request TLS for the portal. The gateway obtains and renews the certificate (the domain must be in the gateway's `allowed_domains`):

```typescript
await startServer(app, {
  name: 'my-app',
  tls: { enabled: true, sni: 'app.example.com' },
});
```

## Require sign-in at the gateway (OIDC)

```typescript
await startServer(app, {
  name: 'my-app',
  oidc: { issuer: 'https://authpole.swii.sh/organizations/acme', clientId: 'my-app' },
});
```

The gateway terminates TLS, runs the OIDC flow, and forwards authenticated requests with `X-Forwarded-User` / `X-Forwarded-Email` / … headers. The same identity is verified and exposed via `identityMiddleware()` (`req.user` / `req.swiish`), `getRequestIdentity(req)`, and `getRequestProof(req)`.

## Configuration

The gateway TLS certificate is verified by default (using `ca` if supplied, otherwise system roots).

| Option | Env fallback | Description |
|---|---|---|
| `gatewayAddr` | `SWIISH_GATEWAY` | Gateway QUIC address (required) |
| `networkId` | `SWIISH_NETWORK_ID` | Overlay network / realm (required) |
| `authToken` | `SWIISH_AUTH_TOKEN` | Shared token or `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca` | `SWIISH_AUTH_CA` | CA PEM file path (or inline PEM) for gateway TLS and asymmetric proofs |
| `serverName` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecureSkipVerify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS certificate verification (local dev only) |
| `tls.enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls.sni` | `SWIISH_PORTAL_SNI` | Custom public hostname |
| `oidc` | – | `{ issuer, clientId, clientSecret?, scopes?, redirectUrl?, idp? }` |

Other environment variables:

- `SWIISH_DEBUG=1` – verbose stream/frame logging (off by default).
- `SWIISH_PROTO_DIR` – directory containing `connect.proto` if it is not found in the bundled package.
