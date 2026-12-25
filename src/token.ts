import * as fs from 'fs';
import * as http from 'http';
import * as https from 'https';
import { URL } from 'url';

const DEFAULT_TOKEN_EXCHANGE_URL = 'https://console.swii.sh/auth/token';

export type TokenProvider = () => string | Promise<string>;
export type OidcTokenProvider = () => string | Promise<string>;

export interface TokenExchangeResponse {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  expires_at?: number;
  org?: string;
  network_id?: string;
}

export interface TokenResolverOptions {
  gatewayAddr?: string;
  org?: string;
  networkId?: string;
  authToken?: string;
  appKey?: string;
  oidcToken?: string;
  oidcTokenFile?: string;
  tokenUrl?: string;
  tokenProvider?: TokenProvider;
  oidcTokenProvider?: OidcTokenProvider;
  caPem?: string;
  insecureSkipVerify?: boolean;
}

export function resolveTokenUrl(tokenUrl?: string, gatewayAddr?: string): string {
  const explicit = (tokenUrl || '').trim();
  if (explicit) return explicit;
  const envTokenUrl = (process.env.SWIISH_TOKEN_URL || '').trim();
  if (envTokenUrl) return envTokenUrl;
  const envConsole = (process.env.SWIISH_CONSOLE_URL || '').trim();
  if (envConsole) return `${envConsole.replace(/\/+$/, '')}/auth/token`;

  const gw = (gatewayAddr || '').trim();
  if (gw) {
    let host = gw;
    const colonIdx = gw.lastIndexOf(':');
    if (colonIdx > 0 && !gw.includes(']')) {
      host = gw.slice(0, colonIdx);
    } else if (gw.startsWith('[')) {
      const end = gw.indexOf(']');
      if (end > 1) host = gw.slice(1, end);
    }
    if (host.toLowerCase().startsWith('edge.') && host.length > 5) {
      return `https://console.${host.slice(5)}/auth/token`;
    }
    if (host) {
      return `https://${host}/auth/token`;
    }
  }
  return DEFAULT_TOKEN_EXCHANGE_URL;
}

export class TokenResolver {
  private readonly tokenUrl: string;
  private readonly org: string;
  private readonly networkId: string;
  private readonly staticToken: string;
  private readonly appKey: string;
  private readonly oidcToken: string;
  private readonly oidcTokenFile: string;
  private readonly tokenProvider?: TokenProvider;
  private readonly oidcTokenProvider?: OidcTokenProvider;
  private readonly caPem?: string;
  private readonly insecureSkipVerify: boolean;

  private cachedToken = '';
  private refreshAfterMs = 0;

  constructor(opts: TokenResolverOptions) {
    this.tokenUrl = resolveTokenUrl(opts.tokenUrl, opts.gatewayAddr);
    this.org = (opts.org || '').trim();
    this.networkId = (opts.networkId || '').trim();
    let staticTok = (opts.authToken || '').trim();
    let key = (opts.appKey || '').trim();
    if (!key && staticTok.startsWith('swk1.')) {
      key = staticTok;
      staticTok = '';
    }
    this.staticToken = staticTok;
    this.appKey = key;
    this.oidcToken = (opts.oidcToken || '').trim();
    this.oidcTokenFile = (opts.oidcTokenFile || '').trim();
    this.tokenProvider = opts.tokenProvider;
    this.oidcTokenProvider = opts.oidcTokenProvider;
    this.caPem = opts.caPem;
    this.insecureSkipVerify = Boolean(opts.insecureSkipVerify);
  }

  public hasDynamicCredentials(): boolean {
    return Boolean(
      this.tokenProvider ||
      this.appKey ||
      this.oidcToken ||
      this.oidcTokenFile ||
      this.oidcTokenProvider
    );
  }

  public invalidate(): void {
    this.cachedToken = '';
    this.refreshAfterMs = 0;
  }

  public async resolveToken(): Promise<string> {
    if (this.tokenProvider) {
      const tok = (await this.tokenProvider()).trim();
      if (!tok) {
        throw new Error('tokenProvider returned an empty token');
      }
      return tok;
    }

    if (!this.appKey && !this.oidcToken && !this.oidcTokenFile && !this.oidcTokenProvider) {
      return this.staticToken;
    }

    if (this.cachedToken && Date.now() < this.refreshAfterMs) {
      return this.cachedToken;
    }

    const payload: Record<string, string> = {};
    if (this.appKey) {
      payload.grant_type = 'app_key';
      payload.app_key = this.appKey;
    } else {
      const jwt = await this.resolveOidcJwt();
      payload.grant_type = 'urn:ietf:params:oauth:grant-type:token-exchange';
      payload.subject_token = jwt;
    }
    if (this.org) payload.org = this.org;
    if (this.networkId) payload.network_id = this.networkId;

    const parsed = await this.postJson(this.tokenUrl, payload);
    const accessToken = (parsed.access_token || '').trim();
    if (!accessToken) {
      throw new Error('token exchange response missing access_token');
    }

    const nowMs = Date.now();
    let ttlMs = 5 * 60 * 1000;
    if (parsed.expires_at && parsed.expires_at > 0) {
      ttlMs = parsed.expires_at * 1000 - nowMs;
    } else if (parsed.expires_in && parsed.expires_in > 0) {
      ttlMs = parsed.expires_in * 1000;
    }
    if (ttlMs <= 0) ttlMs = 5 * 60 * 1000;

    let refreshDelayMs = Math.floor((ttlMs * 3) / 4);
    if (ttlMs > 60_000 && ttlMs - refreshDelayMs < 30_000) {
      refreshDelayMs = ttlMs - 30_000;
    }
    if (refreshDelayMs < 1_000) refreshDelayMs = 1_000;

    this.cachedToken = accessToken;
    this.refreshAfterMs = nowMs + refreshDelayMs;
    return accessToken;
  }

  private async resolveOidcJwt(): Promise<string> {
    if (this.oidcTokenProvider) {
      const tok = (await this.oidcTokenProvider()).trim();
      if (!tok) throw new Error('oidcTokenProvider returned an empty token');
      return tok;
    }
    if (this.oidcTokenFile) {
      const raw = fs.readFileSync(this.oidcTokenFile, 'utf-8').trim();
      if (!raw) throw new Error(`oidcTokenFile ${this.oidcTokenFile} is empty`);
      return raw;
    }
    if (this.oidcToken) {
      return this.oidcToken;
    }
    throw new Error('no OIDC workload token configured');
  }

  private postJson(rawUrl: string, payload: Record<string, string>): Promise<TokenExchangeResponse> {
    return new Promise((resolve, reject) => {
      const target = new URL(rawUrl);
      const hostname = target.hostname.toLowerCase();
      const isLoopback = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]';
      if (target.username || target.password) {
        reject(new Error(`token exchange URL must not contain credentials: ${rawUrl}`));
        return;
      }
      if (target.protocol !== 'https:' && !(target.protocol === 'http:' && isLoopback)) {
        reject(new Error(`insecure or unsupported token exchange URL scheme: ${rawUrl}`));
        return;
      }
      const body = JSON.stringify(payload);
      const isHttps = target.protocol === 'https:';
      const mod = isHttps ? https : http;
      const reqOpts: https.RequestOptions = {
        method: 'POST',
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: `${target.pathname}${target.search}`,
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
        timeout: 15_000,
      };
      if (isHttps) {
        reqOpts.rejectUnauthorized = !this.insecureSkipVerify;
        if (this.caPem) {
          reqOpts.ca = this.caPem;
        }
      }

      const maxBytes = 64 * 1024;
      const req = mod.request(reqOpts, (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let overflowed = false;
        res.on('data', (c: Buffer) => {
          total += c.length;
          if (total > maxBytes) {
            overflowed = true;
            req.destroy(new Error(`swiish token exchange at ${rawUrl} exceeded ${maxBytes} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          if (overflowed) return;
          const text = Buffer.concat(chunks).toString('utf-8');
          if (!res.statusCode || res.statusCode < 200 || res.statusCode >= 300) {
            reject(new Error(`swiish token exchange at ${rawUrl} returned HTTP ${res.statusCode}: ${text.trim()}`));
            return;
          }
          try {
            resolve(JSON.parse(text) as TokenExchangeResponse);
          } catch (err: any) {
            reject(new Error(`failed to parse token exchange JSON: ${err?.message || err}`));
          }
        });
      });
      req.on('timeout', () => {
        req.destroy(new Error(`swiish token exchange at ${rawUrl} timed out`));
      });
      req.on('error', reject);
      req.write(body);
      req.end();
    });
  }
}
