# @swiish/sdk

[![npm](https://img.shields.io/npm/v/%40swiish%2Fsdk?style=flat-square&labelColor=0b0e14)](https://www.npmjs.com/package/@swiish/sdk)
[![Website](https://img.shields.io/badge/website-swii.sh-38bdf8?style=flat-square&labelColor=0b0e14)](https://swii.sh/sdk/typescript/)
[![Docs](https://img.shields.io/badge/docs-swii.sh%2Fdocs-34d399?style=flat-square&labelColor=0b0e14)](https://swii.sh/docs/)

TypeScript/Node.js SDK for [swii.sh](https://swii.sh) (`swiish`). `SwiishServer` is an in-process `net.Server` subclass: your app dials **out** to a swiish gateway over QUIC and receives public traffic as ordinary sockets, with no open inbound ports, no public IP and no proxy sidecar. See the [TypeScript SDK guide](https://swii.sh/sdk/typescript/), [full documentation](https://swii.sh/docs/), and [tunnel comparisons](https://swii.sh/compare/).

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
  org: 'acme',                              // → https://my-app.acme.swii.sh
  authToken: process.env.SWIISH_AUTH_TOKEN, // org-bound swt1. capability token
  name: 'my-app',
});
```

You can pass an Express `app`, a `(req, res)` handler, or an `http.Server` to `startServer` or `new SwiishServer(...)`. `getRequestIdentity(req)` and `getRequestProof(req)` are also available directly.

## Multitenant Organizations & Custom Domains

Every organization runs in an isolated runtime with encrypted DNS TXT state (`_swiish.<org>.swii.sh`) and org-namespaced TLS certificates:

- **Platform portals**: `https://<name>.<org>.swii.sh` via `org` / `SWIISH_ORG`
- **Custom-domain portals**: `https://<name>.<domain>` (without the org slug) — verify ownership with `_swiish.<domain>` TXT and choose any of 5 TLS modes (`managed_acme`, `custom_acme`, `byoc`, `ssm`, or zero-knowledge `passthrough`):

```typescript
await startServer(app, {
  org: 'acme',
  domain: 'acme.com', // derives SNI "my-app.acme.com" (no org slug)
  name: 'my-app',
  tls: { enabled: true },
});
```

## Require sign-in at the gateway (OIDC)

```typescript
await startServer(app, {
  org: 'acme',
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
| `org` | `SWIISH_ORG` | Organization slug (e.g. `acme` for `<name>.acme.swii.sh`; fallback for `networkId`) |
| `domain` | `SWIISH_DOMAIN` | Verified org custom domain (derives `<name>.<domain>` SNI without org slug) |
| `networkId` | `SWIISH_NETWORK_ID` | Overlay network / realm (defaults to `org` when unset) |
| `authToken` | `SWIISH_AUTH_TOKEN` | Shared token or org-bound `swt1.` capability token |
| `scheme` | `SWIISH_SCHEME` | Portal scheme, default `http` |
| `name` | `SWIISH_PORTAL_NAME` | Portal name (`my-app` or FQDN) |
| `ca` | `SWIISH_AUTH_CA` | CA PEM file path (or inline PEM) for gateway TLS and asymmetric proofs |
| `serverName` | `SWIISH_SERVER_NAME` | Override gateway TLS server name |
| `insecureSkipVerify` | `SWIISH_INSECURE_SKIP_VERIFY` | Skip gateway TLS certificate verification (local dev only) |
| `tls.enabled` | `SWIISH_PORTAL_TLS_ENABLED` | Request an ACME certificate |
| `tls.sni` | `SWIISH_PORTAL_SNI` | Explicit custom public hostname (overrides `domain`) |
| `oidc` | – | `{ issuer, clientId, clientSecret?, scopes?, redirectUrl?, idp? }` |

Other environment variables:

- `SWIISH_DEBUG=1` – verbose stream/frame logging (off by default).
- `SWIISH_PROTO_DIR` – directory containing `connect.proto` if it is not found in the bundled package.
