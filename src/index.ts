import { Server } from 'net';
import { createServer as createHttpServer } from 'http';
import { Duplex } from 'stream';
import * as fs from 'fs';
import * as crypto from 'crypto';
import { QUICClient } from '@matrixai/quic';
import { FrameWriter } from './framing.js';
import {
  ClientIdentity,
  HopSignature,
  StreamAuthorizationProof,
  getProofType,
  normalizeProof,
  verifyProofHMAC,
  verifyProofAsymmetric,
  verifyTargetPortal,
} from './proof.js';

import {
  TokenProvider,
  OidcTokenProvider,
  TokenResolver,
  resolveTokenUrl,
} from './token.js';

export type { ClientIdentity, HopSignature, StreamAuthorizationProof, TokenProvider, OidcTokenProvider };
export { TokenResolver, resolveTokenUrl };

const isDebug = () => process.env.SWIISH_DEBUG === '1';

export class SwiishSocket extends Duplex {
  public remoteAddress?: string;
  public remotePort?: number;
  public localAddress?: string;
  public localPort?: number;
  public proof?: StreamAuthorizationProof;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private writer: WritableStreamDefaultWriter<Uint8Array>;
  private quicStream: any;
  private isSocketClosed = false;
  private idleTimeoutMs = 0;
  private idleTimer?: ReturnType<typeof setTimeout>;
  private readResume?: () => void;

  constructor(
    quicStream: any,
    initialBuffer: Uint8Array = new Uint8Array(0),
    proof?: StreamAuthorizationProof
  ) {
    super({ allowHalfOpen: true });
    this.quicStream = quicStream;
    this.proof = proof;
    this.reader = quicStream.readable.getReader();
    this.writer = quicStream.writable.getWriter();

    const meta = quicStream.meta || {};
    this.remoteAddress = meta.remoteHost || quicStream.connection?.remoteHost;
    this.remotePort = meta.remotePort || quicStream.connection?.remotePort;
    this.localAddress = meta.localHost || quicStream.connection?.localHost;
    this.localPort = meta.localPort || quicStream.connection?.localPort;

    if (isDebug()) {
      console.log(
        `[SwiishSocket] Created new socket for stream. Remote: ${this.remoteAddress}:${this.remotePort}. Initial buffer length: ${initialBuffer.length}`
      );
    }

    if (initialBuffer.length > 0) {
      if (isDebug()) {
        console.log(`[SwiishSocket] Pushing initial buffer: ${Buffer.from(initialBuffer).toString('utf-8')}`);
      }
      this.push(initialBuffer);
    }

    this.startReadLoop();
  }

  private resetIdleTimer(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
    if (this.idleTimeoutMs > 0 && !this.isSocketClosed) {
      this.idleTimer = setTimeout(() => {
        this.emit('timeout');
      }, this.idleTimeoutMs);
      if (typeof (this.idleTimer as any).unref === 'function') {
        (this.idleTimer as any).unref();
      }
    }
  }

  public setTimeout(timeout: number, callback?: () => void): this {
    if (callback) this.once('timeout', callback);
    this.idleTimeoutMs = timeout > 0 ? timeout : 0;
    this.resetIdleTimer();
    return this;
  }
  public setNoDelay(noDelay?: boolean): this { return this; }
  public setKeepAlive(enable?: boolean, initialDelay?: number): this { return this; }
  public ref(): this { return this; }
  public unref(): this { return this; }

  private async startReadLoop() {
    try {
      while (!this.isSocketClosed) {
        const { value, done } = await this.reader.read();
        if (done) {
          if (isDebug()) console.log('[SwiishSocket] read loop finished (EOF)');
          this.push(null);
          break;
        }
        if (value && value.length > 0) {
          this.resetIdleTimer();
          if (isDebug()) {
            console.log(`[SwiishSocket] read ${value.length} bytes: ${Buffer.from(value).toString('utf-8')}`);
          }
          if (!this.push(value)) {
            await new Promise<void>((resolve) => {
              this.readResume = resolve;
            });
          }
        }
      }
    } catch (err: any) {
      if (isDebug()) console.error('[SwiishSocket] read loop error:', err);
      this.destroy(err);
    }
  }

  _read(size: number) {
    if (this.readResume) {
      const resolve = this.readResume;
      this.readResume = undefined;
      resolve();
    }
  }

  async _write(chunk: any, encoding: string, callback: (error?: Error | null) => void) {
    try {
      this.resetIdleTimer();
      const data = typeof chunk === 'string' ? Buffer.from(chunk, encoding as any) : chunk;
      const u8 = new Uint8Array(data);
      if (isDebug()) {
        console.log(`[SwiishSocket] writing ${u8.length} bytes: ${Buffer.from(u8).toString('utf-8')}`);
      }
      await this.writer.write(u8);
      callback();
    } catch (err: any) {
      if (isDebug()) console.error('[SwiishSocket] write error:', err);
      callback(err);
    }
  }

  async _final(callback: (error?: Error | null) => void) {
    try {
      if (isDebug()) console.log('[SwiishSocket] _final closing writer');
      await this.writer.close();
      callback();
    } catch (err: any) {
      if (isDebug()) console.error('[SwiishSocket] _final error:', err);
      callback(err);
    }
  }

  async _destroy(err: Error | null, callback: (error: Error | null) => void) {
    if (isDebug()) console.log('[SwiishSocket] _destroy called with err:', err?.message);
    this.isSocketClosed = true;
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
    if (this.readResume) {
      const resolve = this.readResume;
      this.readResume = undefined;
      resolve();
    }
    try {
      this.reader.releaseLock();
      this.writer.releaseLock();
      await this.quicStream.destroy();
    } catch (e) {
      // ignore
    }
    callback(err);
  }
}

export interface PortalTLSConfig {
  enabled?: boolean;
  sni?: string;
}

export interface PortalOIDCConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  scopes?: string[];
  redirectUrl?: string;
  idp?: string;
}

function parseEnvBool(raw?: string): boolean {
  if (!raw) return false;
  switch (raw.trim().toLowerCase()) {
    case '1':
    case 'true':
    case 'yes':
    case 'on':
      return true;
    default:
      return false;
  }
}

export interface SwiishServerConfig {
  gatewayAddr?: string;
  org?: string;
  domain?: string;
  networkId?: string;
  authToken?: string;
  appKey?: string;
  oidcToken?: string;
  oidcTokenFile?: string;
  tokenUrl?: string;
  tokenProvider?: TokenProvider;
  oidcTokenProvider?: OidcTokenProvider;
  scheme?: string;
  name?: string;
  ca?: string;
  serverName?: string;
  tls?: PortalTLSConfig;
  oidc?: PortalOIDCConfig;
  insecureSkipVerify?: boolean;
}

function resolveDomainSni(name: string, domain: string): string {
  const dom = domain.trim().toLowerCase().replace(/^\.+/, '');
  const pName = name.trim();
  if (!dom || !pName) return '';
  if (pName.toLowerCase().endsWith(`.${dom}`)) return pName;
  return `${pName}.${dom}`;
}

export interface RequestIdentity {
  userId: string;
  realm: string;
  email: string;
  username: string;
  name: string;
  roles: string[];
  claims: Record<string, string>;
  proof: StreamAuthorizationProof;
}

function loadCaPemAndCerts(caInput?: string): { pem?: string; certs?: crypto.X509Certificate[] } {
  if (!caInput) return {};
  const trimmed = caInput.trim();
  if (!trimmed) return {};
  const beginMarker = '-----BEGIN CERTIFICATE-----';
  const endMarker = '-----END CERTIFICATE-----';
  const pem = trimmed.includes(beginMarker)
    ? trimmed
    : fs.readFileSync(trimmed, 'utf-8');
  const certs: crypto.X509Certificate[] = [];
  let pos = 0;
  while (pos < pem.length) {
    const start = pem.indexOf(beginMarker, pos);
    if (start === -1) break;
    const end = pem.indexOf(endMarker, start + beginMarker.length);
    if (end === -1) break;
    certs.push(new crypto.X509Certificate(pem.slice(start, end + endMarker.length)));
    pos = end + endMarker.length;
  }
  return { pem, certs };
}

export class SwiishServer extends Server {
  private gatewayAddr: string;
  private org: string;
  private domain: string;
  private networkId: string;
  private authToken?: string;
  private activeSessionToken?: string;
  private tokenResolver: TokenResolver;
  private scheme: string;
  private name: string;
  private ca?: string;
  private caPem?: string;
  private serverName?: string;
  private tls?: PortalTLSConfig;
  private oidc?: PortalOIDCConfig;
  private insecureSkipVerify: boolean;
  private caCerts?: crypto.X509Certificate[];
  private client?: QUICClient;
  private closedServer = false;

  constructor(appServerOrHandler: any, config: SwiishServerConfig = {}) {
    super();
    this.gatewayAddr = (config.gatewayAddr || process.env.SWIISH_GATEWAY || '').trim();
    this.org = (config.org ?? process.env.SWIISH_ORG ?? '').trim();
    this.domain = (config.domain ?? process.env.SWIISH_DOMAIN ?? '').trim();
    this.networkId = (config.networkId || process.env.SWIISH_NETWORK_ID || this.org || '').trim();
    this.authToken = config.authToken ?? process.env.SWIISH_AUTH_TOKEN;
    this.scheme = (config.scheme || process.env.SWIISH_SCHEME || 'http').trim() || 'http';
    this.name = (config.name ?? process.env.SWIISH_PORTAL_NAME ?? '').trim();
    this.ca = config.ca ?? process.env.SWIISH_AUTH_CA;
    this.serverName = config.serverName ?? process.env.SWIISH_SERVER_NAME;
    this.insecureSkipVerify =
      config.insecureSkipVerify !== undefined
        ? Boolean(config.insecureSkipVerify)
        : parseEnvBool(process.env.SWIISH_INSECURE_SKIP_VERIFY);
    this.tls = config.tls ? { ...config.tls } : undefined;
    if (this.tls === undefined) {
      const envTlsEnabled = parseEnvBool(process.env.SWIISH_PORTAL_TLS_ENABLED);
      const envSni = (process.env.SWIISH_PORTAL_SNI || '').trim() || resolveDomainSni(this.name, this.domain);
      if (envTlsEnabled || envSni) {
        this.tls = {
          enabled: envTlsEnabled,
          sni: envSni || undefined,
        };
      }
    } else if (!this.tls.sni?.trim()) {
      const derived = resolveDomainSni(this.name, this.domain);
      if (derived) {
        this.tls.sni = derived;
      }
    }
    this.oidc = config.oidc;

    if (this.ca) {
      const loaded = loadCaPemAndCerts(this.ca);
      this.caPem = loaded.pem;
      this.caCerts = loaded.certs;
    }

    this.tokenResolver = new TokenResolver({
      gatewayAddr: this.gatewayAddr,
      org: this.org,
      networkId: this.networkId,
      authToken: this.authToken,
      appKey: config.appKey ?? process.env.SWIISH_APP_KEY,
      oidcToken: config.oidcToken ?? process.env.SWIISH_OIDC_TOKEN,
      oidcTokenFile: config.oidcTokenFile ?? process.env.SWIISH_OIDC_TOKEN_FILE,
      tokenUrl: config.tokenUrl ?? process.env.SWIISH_TOKEN_URL,
      tokenProvider: config.tokenProvider,
      oidcTokenProvider: config.oidcTokenProvider,
      caPem: this.caPem,
      insecureSkipVerify: this.insecureSkipVerify,
    });

    // Accept either an http.Server or a request handler function (e.g. an Express app).
    const appServer =
      typeof appServerOrHandler === 'function'
        ? createHttpServer(appServerOrHandler)
        : appServerOrHandler;

    // Forward connections to target application server (Express / HTTP / NestJS)
    this.on('connection', (socket) => {
      appServer.emit('connection', socket);
    });
  }

  // Override listen
  public listen(portOrCb?: any, cb?: any): any {
    const callback = typeof portOrCb === 'function' ? portOrCb : cb;

    this.startServerLoop().then(() => {
      if (callback) {
        callback();
      }
      this.emit('listening');
    }).catch((err) => {
      this.emit('error', err);
    });

    return this;
  }

  private async startServerLoop() {
    if (!this.gatewayAddr) {
      throw new Error('gatewayAddr (or SWIISH_GATEWAY) must be set');
    }
    if (!this.networkId) {
      throw new Error('networkId (or SWIISH_NETWORK_ID) must be set');
    }
    const parts = this.gatewayAddr.split(':');
    if (parts.length !== 2) {
      throw new Error(`Invalid gateway address: ${this.gatewayAddr}`);
    }
    const host = parts[0];
    const port = parseInt(parts[1]);

    const sessionToken = await this.tokenResolver.resolveToken();
    this.activeSessionToken = sessionToken || undefined;

    // Instantiate QUIC Client using js-quic factory
    this.client = await QUICClient.createQUICClient({
      host,
      port,
      serverName: this.serverName || host,
      crypto: {
        ops: {
          randomBytes: async (data: ArrayBuffer) => {
            const buf = Buffer.from(data);
            crypto.randomFillSync(buf);
          }
        }
      },
      config: {
        verifyPeer: !this.insecureSkipVerify,
        ca: this.caPem,
        applicationProtos: ['amp', 'swiish', 'quic'],
      }
    });

    const connection = this.client.connection;
    await connection.start();

    // Register incoming stream handler
    connection.addEventListener('EventQUICConnectionStream', async (event: any) => {
      const quicStream = event.detail;
      try {
        await this.handleIncomingStream(quicStream, sessionToken);
      } catch (err: any) {
        if (isDebug()) console.error('ERROR handling incoming stream:', err?.message, err?.stack);
        try { quicStream.destroy(); } catch (e) {}
      }
    });

    // Control stream handshake
    const ctrlStream = connection.newStream('bidi');
    const frameWriter = new FrameWriter(ctrlStream.writable);

    const proofType = await getProofType();
    const root = proofType.root;
    const helloType = root.lookupType('edge.Hello');
    const subType = root.lookupType('edge.Sub');
    const messageType = root.lookupType('edge.Message');

    // Write Hello message
    const helloPayload = helloType.create({
      networkId: this.networkId,
      token: sessionToken ? { value: sessionToken } : undefined
    });
    const helloMsg = messageType.create({
      hello: helloPayload
    });
    const serializedHello = messageType.encode(helloMsg).finish();
    await frameWriter.writeFrame({}, serializedHello);

    // Write Sub message
    const subFields: Record<string, any> = {
      scheme: this.scheme,
      name: this.name,
      addr: ''
    };
    if (this.tls && (this.tls.enabled || this.tls.sni)) {
      subFields.tls = {
        enabled: Boolean(this.tls.enabled),
        sni: this.tls.sni || ''
      };
    }
    if (this.oidc) {
      subFields.oidc = {
        issuer: this.oidc.issuer,
        clientId: this.oidc.clientId,
        clientSecret: this.oidc.clientSecret || '',
        scopes: this.oidc.scopes || [],
        redirectUrl: this.oidc.redirectUrl || ''
      };
      if (this.oidc.idp) {
        subFields.meta = { 'oidc.idp': this.oidc.idp };
      }
    }
    const subPayload = subType.create(subFields);
    const subMsg = messageType.create({
      sub: subPayload
    });
    const serializedSub = messageType.encode(subMsg).finish();
    await frameWriter.writeFrame({}, serializedSub);
  }

  private async handleIncomingStream(quicStream: any, sessionToken?: string) {
    const reader = quicStream.readable.getReader();
    const effectiveToken = sessionToken ?? this.activeSessionToken ?? this.authToken;
    const deadlineMs = Date.now() + 10_000;
    const MAX_PROOF_LEN = 65_536;

    const [lenBuf, remaining] = await readExactly(reader, 4, new Uint8Array(0), deadlineMs);
    const dataView = new DataView(lenBuf.buffer, lenBuf.byteOffset, lenBuf.byteLength);
    const length = dataView.getUint32(0, false);

    if (lenBuf[0] !== 0x00) {
      throw new Error('Rejected unauthenticated legacy stream');
    }
    if (length === 0 || length > MAX_PROOF_LEN) {
      throw new Error(`Invalid stream proof length: ${length}`);
    }

    const [payload, remainingPayload] = await readExactly(reader, length, remaining, deadlineMs);
    if (payload[0] !== 0x00) {
      throw new Error('Invalid proof magic byte');
    }

    const proofBytes = payload.subarray(1);
    const proofType = await getProofType();
    const proof = proofType.toObject(proofType.decode(proofBytes));

    const nowSec = Math.floor(Date.now() / 1000);
    const expiresAt = Number(proof.expiresAt || 0);
    if (!Number.isFinite(expiresAt) || expiresAt <= 0 || nowSec > expiresAt) {
      throw new Error('Proof has expired or invalid expiresAt');
    }

    let verified = false;
    const hops = proof.hops || [];
    const hasCert = hops.some((h: any) => Boolean(h && (h.cert || h.cert_der)));
    if (hasCert) {
      verified = Boolean(this.caCerts && this.caCerts.length > 0) &&
        verifyProofAsymmetric(proof, this.caCerts!, proofType);
    } else if (effectiveToken) {
      verified = verifyProofHMAC(proof, Buffer.from(effectiveToken, 'utf-8'), proofType);
    }

    if (!verified) {
      throw new Error('Proof signature verification failed');
    }

    const expectedPortal = this.scheme && this.name ? `${this.scheme}://${this.name}` : '';
    const expectedSni = this.scheme && this.tls?.sni ? `${this.scheme}://${this.tls.sni}` : '';
    const portalOk = verifyTargetPortal(proof, expectedPortal) ||
      (Boolean(expectedSni) && verifyTargetPortal(proof, expectedSni));
    if (!portalOk) {
      throw new Error(`Proof targetPortal mismatch: ${proof.targetPortal || proof.target_portal || ''}`);
    }

    const verifiedProof = normalizeProof(proof);

    reader.releaseLock();

    const socket = new SwiishSocket(quicStream, remainingPayload, verifiedProof);
    this.emit('connection', socket);
  }

  // Override close
  public close(cb?: (err?: Error) => void): this {
    this.closedServer = true;
    if (this.client) {
      this.client.destroy().then(() => {
        this.emit('close');
        if (cb) cb();
      }).catch((err) => {
        this.emit('error', err);
        if (cb) cb(err);
      });
    } else {
      process.nextTick(() => {
        this.emit('close');
        if (cb) cb();
      });
    }
    return this;
  }
}

export function getRequestProof(
  reqOrSocket: { proof?: StreamAuthorizationProof; socket?: { proof?: StreamAuthorizationProof } } | null | undefined
): StreamAuthorizationProof | undefined {
  if (!reqOrSocket) return undefined;
  if (reqOrSocket.proof) return reqOrSocket.proof;
  if (reqOrSocket.socket?.proof) return reqOrSocket.socket.proof;
  return undefined;
}

export function getRequestIdentity(
  reqOrSocket: { proof?: StreamAuthorizationProof; socket?: { proof?: StreamAuthorizationProof } } | null | undefined
): RequestIdentity | undefined {
  const proof = getRequestProof(reqOrSocket);
  if (!proof?.client) return undefined;
  const claims = { ...(proof.client.claims || {}) };
  const roles = (claims.roles || '')
    .split(',')
    .map((r) => r.trim())
    .filter(Boolean);
  return {
    userId: proof.client.userId,
    realm: proof.client.realm,
    email: claims.email || '',
    username: claims.preferred_username || '',
    name: claims.name || '',
    roles,
    claims,
    proof,
  };
}

/**
 * Express / Connect compatible middleware that extracts the cryptographically verified
 * swiish identity from the underlying stream and attaches it to `req.swiish` and `req.user`.
 */
export function identityMiddleware() {
  return (req: any, _res: any, next: (err?: any) => void) => {
    const identity = getRequestIdentity(req);
    if (identity) {
      req.swiish = identity;
      if (req.user === undefined) {
        req.user = identity;
      }
    }
    next();
  };
}

// Helper to read exactly N bytes from stream reader in O(N) time with optional deadline
async function readExactly(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  n: number,
  initialBuf: Uint8Array = new Uint8Array(0),
  deadlineMs = 0
): Promise<[Uint8Array, Uint8Array]> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (initialBuf.length > 0) {
    chunks.push(initialBuf);
    total += initialBuf.length;
  }
  while (total < n) {
    const readPromise = reader.read();
    let res: ReadableStreamReadResult<Uint8Array>;
    if (deadlineMs > 0) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new Error('Timed out reading stream proof header');
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        res = await Promise.race([
          readPromise,
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error('Timed out reading stream proof header')), remainingMs);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    } else {
      res = await readPromise;
    }
    if (res.done) {
      throw new Error('Connection closed prematurely');
    }
    if (res.value && res.value.length > 0) {
      chunks.push(res.value);
      total += res.value.length;
    }
  }
  const combined = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
  return [combined.subarray(0, n), combined.subarray(n)];
}

// Backward compatible start_server helper
export async function startServer(
  appServer: any,
  config: SwiishServerConfig = {}
): Promise<SwiishServer> {
  const server = new SwiishServer(appServer, config);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(() => {
      server.off('error', reject);
      resolve(server);
    });
  });
}
