import test from 'node:test';
import assert from 'node:assert';
import { spawn } from 'node:child_process';
import { existsSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
// NOTE: Node's native crypto module cannot easily generate X.509 certs without using forge or exec'ing openssl.
// But we can exec openssl to generate the cert for the test.
import { execSync } from 'node:child_process';
import { SwiishServer } from '../index.js';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as any).port;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function generateSelfSignedCert(dir: string): { certPath: string; keyPath: string } {
  const certPath = join(dir, 'cert.pem');
  const keyPath = join(dir, 'key.pem');
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout ${keyPath} -out ${certPath} -days 1 -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"`
  );
  return { certPath, keyPath };
}

async function runTypeScriptSDKTest(
  portalConfig: { name: string; tls?: { enabled?: boolean; sni?: string } },
  hostHeader: string,
  expectedBody: string,
  allowedDomains: string[] = [],
) {
  const tmpDir = mkdtempSync(join(tmpdir(), 'swiish-test-'));

  const quicPort = await getFreePort();
  const httpPort = await getFreePort();

  const { certPath, keyPath } = generateSelfSignedCert(tmpDir);
  const configPath = join(tmpDir, 'swiish.yaml');

  const allowedYaml = allowedDomains.length
    ? `  allowed_domains:\n${allowedDomains.map(d => `    - "${d}"`).join('\n')}\n`
    : '';

  const configContent = `
log:
  level: "debug"
network:
  id: "test-net"
gateway:
  listen: "127.0.0.1:${quicPort}"
  domain: "localhost"
${allowedYaml}  protocols:
    http:
      enabled: true
      port: ${httpPort}
auth:
  strategy: "token"
  token: "my-secret-token"
  cert: "${certPath}"
  key: "${keyPath}"
`;
  writeFileSync(configPath, configContent);

  const binaryPath = resolveSwiishBinary();
  if (!binaryPath) {
    throw new Error('swiish gateway binary not found; set SWIISH_BIN to run E2E tests');
  }

  const proc = spawn(binaryPath, [], {
    env: { ...process.env, SWIISH_CONFIG: configPath },
    stdio: 'pipe'
  });

  proc.stdout.on('data', d => console.log('GATEWAY: ' + d.toString()));
  proc.stderr.on('data', d => console.error('GATEWAY ERR: ' + d.toString()));

  let swiishServer: SwiishServer | undefined;
  let httpServer: ReturnType<typeof createServer> | undefined;

  try {
    // Wait for gateway to start
    const startDeadline = Date.now() + 10_000;
    while (true) {
      try {
        await new Promise<void>((resolve, reject) => {
          const socket = connect(httpPort, '127.0.0.1', () => {
            socket.destroy();
            resolve();
          });
          socket.on('error', reject);
        });
        break;
      } catch (e) {
        if (Date.now() > startDeadline) throw e;
        await new Promise(r => setTimeout(r, 30));
      }
    }

    let resolveReq!: () => void;
    const reqReceived = new Promise<void>((resolve) => {
      resolveReq = resolve;
    });

    httpServer = createServer((req, res) => {
      assert.strictEqual(req.url, '/');
      res.writeHead(200, { 'Content-Length': String(Buffer.byteLength(expectedBody)), 'Connection': 'close' });
      res.end(expectedBody);
      resolveReq();
    });

    // Without a trusted CA or explicit insecureSkipVerify, a self-signed gateway must be rejected.
    const untrusted = new SwiishServer(httpServer, {
      gatewayAddr: `127.0.0.1:${quicPort}`,
      serverName: 'localhost',
      networkId: 'test-net',
      authToken: 'my-secret-token',
      scheme: 'http',
      name: portalConfig.name,
    });
    await assert.rejects(
      () =>
        new Promise<void>((resolve, reject) => {
          untrusted.once('error', reject);
          untrusted.listen(() => resolve());
        }),
      'expected untrusted self-signed gateway to be rejected by default'
    );
    await new Promise<void>((resolve) => untrusted.close(() => resolve()));

    swiishServer = new SwiishServer(httpServer, {
      gatewayAddr: `127.0.0.1:${quicPort}`,
      serverName: 'localhost',
      networkId: 'test-net',
      authToken: 'my-secret-token',
      scheme: 'http',
      name: portalConfig.name,
      tls: portalConfig.tls,
      ca: certPath,
    });

    await new Promise<void>((resolve, reject) => {
      swiishServer!.once('error', reject);
      swiishServer!.listen(() => resolve());
    });

    // Poll gateway HTTP port until portal is subscribed and responds
    const pollDeadline = Date.now() + 10_000;
    while (true) {
      try {
        await new Promise<void>((resolve, reject) => {
          const client = connect({ port: httpPort, host: '127.0.0.1' }, () => {
            client.write(`GET / HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: close\r\n\r\n`);
          });

          const timeout = setTimeout(() => {
            client.destroy();
            reject(new Error('timeout'));
          }, 200);

          let data = '';
          client.on('data', (chunk) => {
            data += chunk.toString();
            if (data.includes(expectedBody)) {
              clearTimeout(timeout);
              client.destroy();
              resolve();
            }
          });

          client.on('end', () => {
            clearTimeout(timeout);
            reject(new Error('Proxy response not ready'));
          });

          client.on('error', (err) => {
            clearTimeout(timeout);
            reject(err);
          });
        });
        break;
      } catch (e) {
        if (Date.now() > pollDeadline) throw e;
        await new Promise(r => setTimeout(r, 30));
      }
    }

    await reqReceived;
  } finally {
    if (swiishServer) {
      await new Promise<void>((resolve) => swiishServer!.close(() => resolve()));
    }
    if (httpServer) {
      await new Promise<void>((resolve) => httpServer!.close(() => resolve()));
    }
    if (!proc.killed) {
      proc.kill();
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          try { proc.kill('SIGKILL'); } catch {}
          resolve();
        }, 1000);
        proc.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

function resolveSwiishBinary(): string | undefined {
  const candidates = [
    process.env.SWIISH_BIN,
    join(__dirname, '../../../swiish/build/swiish'),
    join(__dirname, '../../../../build/swiish'),
    join(__dirname, '../../../../cmd/swiish/swiish'),
  ].filter(Boolean) as string[];
  return candidates.find(p => existsSync(p));
}

const hasSwiishBinary = Boolean(resolveSwiishBinary());

test('TypeScript SDK End-to-End Test', { skip: !hasSwiishBinary && 'SWIISH_BIN not set' }, async () => {
  await runTypeScriptSDKTest(
    { name: 'ts-service.overlay' },
    'ts-service.overlay',
    'Hello from Node!',
  );
});

test('TypeScript SDK Custom SNI Test', { skip: !hasSwiishBinary && 'SWIISH_BIN not set' }, async () => {
  await runTypeScriptSDKTest(
    { name: 'ts-internal', tls: { enabled: true, sni: 'ts-custom.example.test' } },
    'ts-custom.example.test',
    'Hello from Node custom SNI!',
    ['*.example.test'],
  );
});

test('getRequestProof, getRequestIdentity, identityMiddleware, and normalizeProof', async () => {
  const { getRequestProof, getRequestIdentity, identityMiddleware } = await import('../index.js');
  const { normalizeProof } = await import('../proof.js');

  const proof = normalizeProof({
    session_id: 'sess-1',
    expires_at: 42,
    target_portal: 'http://my-app',
    client: {
      user_id: 'alice',
      realm: 'acme',
      claims: {
        email: 'alice@example.com',
        preferred_username: 'alice_w',
        name: 'Alice Wonder',
        roles: 'admin, editor',
      },
    },
    hops: [{ node_id: 'gw', signature: [1, 2, 3], key_type: 'hmac' }],
  });
  assert.strictEqual(proof.sessionId, 'sess-1');
  assert.strictEqual(proof.expiresAt, 42);
  assert.strictEqual(proof.targetPortal, 'http://my-app');
  assert.strictEqual(proof.client?.userId, 'alice');
  assert.strictEqual(proof.client?.claims.email, 'alice@example.com');
  assert.strictEqual(proof.hops[0].nodeId, 'gw');

  assert.strictEqual(getRequestProof({ proof }), proof);
  assert.strictEqual(getRequestProof({ socket: { proof } }), proof);
  assert.strictEqual(getRequestProof({}), undefined);
  assert.strictEqual(getRequestProof(undefined), undefined);

  const identity = getRequestIdentity({ socket: { proof } });
  assert.ok(identity);
  assert.strictEqual(identity.userId, 'alice');
  assert.strictEqual(identity.email, 'alice@example.com');
  assert.strictEqual(identity.username, 'alice_w');
  assert.strictEqual(identity.name, 'Alice Wonder');
  assert.deepStrictEqual(identity.roles, ['admin', 'editor']);

  const mw = identityMiddleware();
  const fakeReq: any = { socket: { proof } };
  let nextCalled = false;
  mw(fakeReq, {}, () => { nextCalled = true; });
  assert.strictEqual(nextCalled, true);
  assert.strictEqual(fakeReq.swiish.email, 'alice@example.com');
  assert.strictEqual(fakeReq.user.userId, 'alice');
});

test('multitenant org and domain config defaults', () => {
  const prevNet = process.env.SWIISH_NETWORK_ID;
  const prevOrg = process.env.SWIISH_ORG;
  const prevDomain = process.env.SWIISH_DOMAIN;
  const prevName = process.env.SWIISH_PORTAL_NAME;
  const prevSni = process.env.SWIISH_PORTAL_SNI;

  try {
    delete process.env.SWIISH_NETWORK_ID;
    delete process.env.SWIISH_PORTAL_SNI;
    process.env.SWIISH_ORG = 'acme';
    process.env.SWIISH_DOMAIN = 'acme.com';
    process.env.SWIISH_PORTAL_NAME = 'api';

    const srv: any = new SwiishServer((_req: any, _res: any) => {});
    assert.strictEqual(srv.org, 'acme');
    assert.strictEqual(srv.networkId, 'acme');
    assert.strictEqual(srv.domain, 'acme.com');
    assert.strictEqual(srv.tls?.sni, 'api.acme.com');

    const withExplicitSni: any = new SwiishServer((_req: any, _res: any) => {}, {
      org: 'beta',
      domain: 'beta.io',
      name: 'api',
      tls: { enabled: true, sni: 'custom.beta.io' },
    });
    assert.strictEqual(withExplicitSni.networkId, 'beta');
    assert.strictEqual(withExplicitSni.tls?.sni, 'custom.beta.io');

    const qualified: any = new SwiishServer((_req: any, _res: any) => {}, {
      org: 'acme',
      domain: '.ACME.com',
      name: 'api.acme.com',
    });
    assert.strictEqual(qualified.tls?.sni, 'api.acme.com');
  } finally {
    if (prevNet === undefined) delete process.env.SWIISH_NETWORK_ID; else process.env.SWIISH_NETWORK_ID = prevNet;
    if (prevOrg === undefined) delete process.env.SWIISH_ORG; else process.env.SWIISH_ORG = prevOrg;
    if (prevDomain === undefined) delete process.env.SWIISH_DOMAIN; else process.env.SWIISH_DOMAIN = prevDomain;
    if (prevName === undefined) delete process.env.SWIISH_PORTAL_NAME; else process.env.SWIISH_PORTAL_NAME = prevName;
    if (prevSni === undefined) delete process.env.SWIISH_PORTAL_SNI; else process.env.SWIISH_PORTAL_SNI = prevSni;
  }
});

test('TokenResolver exchanges swk1. AppKey and auto-rotated OIDC JWT file', async () => {
  const { TokenResolver, resolveTokenUrl } = await import('../index.js');

  const prevTokUrl = process.env.SWIISH_TOKEN_URL;
  const prevConsole = process.env.SWIISH_CONSOLE_URL;
  delete process.env.SWIISH_TOKEN_URL;
  delete process.env.SWIISH_CONSOLE_URL;
  try {
    assert.strictEqual(resolveTokenUrl(undefined, 'edge.swii.sh:5858'), 'https://console.swii.sh/auth/token');
    assert.strictEqual(resolveTokenUrl(undefined, 'edge.acme.io:5858'), 'https://console.acme.io/auth/token');
  } finally {
    if (prevTokUrl !== undefined) process.env.SWIISH_TOKEN_URL = prevTokUrl;
    if (prevConsole !== undefined) process.env.SWIISH_CONSOLE_URL = prevConsole;
  }

  let calls = 0;
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      calls++;
      const body = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
      const tok = body.grant_type === 'app_key'
        ? `swt1.app-${calls}`
        : `swt1.oidc-${body.subject_token}`;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        access_token: tok,
        token_type: 'Bearer',
        expires_in: 3600,
        expires_at: Math.floor(Date.now() / 1000) + 3600,
      }));
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const port = (srv.address() as any).port;
  const tokenUrl = `http://127.0.0.1:${port}/auth/token`;
  const tmpDir = mkdtempSync(join(tmpdir(), 'swiish-ts-tok-'));

  try {
    const appResolver = new TokenResolver({
      authToken: 'swk1.ts-demo',
      org: 'acme',
      tokenUrl,
    });
    assert.strictEqual(await appResolver.resolveToken(), 'swt1.app-1');
    assert.strictEqual(await appResolver.resolveToken(), 'swt1.app-1');
    assert.strictEqual(calls, 1);

    appResolver.invalidate();
    assert.strictEqual(await appResolver.resolveToken(), 'swt1.app-2');
    assert.strictEqual(calls, 2);

    const jwtPath = join(tmpDir, 'sa-token');
    writeFileSync(jwtPath, 'jwt.v1.sig\n');
    const oidcResolver = new TokenResolver({
      org: 'acme',
      oidcTokenFile: jwtPath,
      tokenUrl,
    });
    assert.strictEqual(await oidcResolver.resolveToken(), 'swt1.oidc-jwt.v1.sig');

    writeFileSync(jwtPath, 'jwt.v2.sig');
    oidcResolver.invalidate();
    assert.strictEqual(await oidcResolver.resolveToken(), 'swt1.oidc-jwt.v2.sig');
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test('v2 proof digest vector, verification rejections, and token URL check', async () => {
  const { createHmac, sign: cryptoSign } = await import('node:crypto');
  const {
    PROOF_VERSION_V2,
    getProofType,
    getSignableBytesV2,
    verifyProofHMAC,
    verifyProofAsymmetric,
    verifyTargetPortal,
  } = await import('../proof.js');
  const { TokenResolver } = await import('../index.js');

  const proofType = await getProofType();

  // Shared cross-language v2 proof digest vector
  const vectorProof = {
    version: PROOF_VERSION_V2,
    sessionId: 'sess-vector-1',
    expiresAt: 1893456000,
    targetPortal: 'http://app.acme.swii.sh',
    client: {
      userId: 'alice',
      realm: 'acme',
      claims: { email: 'alice@example.com', role: 'admin' },
    },
    hops: [
      {
        nodeId: 'gw-1',
        keyType: 'hmac-sha256',
        signature: new Uint8Array([0x01, 0x02, 0x03, 0x04]),
      },
    ],
  };
  assert.strictEqual(
    getSignableBytesV2(vectorProof, 'relay-2').toString('hex'),
    '81d51e377e2e1f9f701ce5e45e883a51ebb072f40f66f2b4ef4118c3fd2d49d6'
  );

  // HMAC v2 pass, unsupported version reject, invalid keyType reject, expired reject, target portal binding
  const token = Buffer.from('ts-secret', 'utf-8');
  const hmacBase = {
    version: PROOF_VERSION_V2,
    sessionId: 's-1',
    expiresAt: Math.floor(Date.now() / 1000) + 300,
    targetPortal: 'http://app',
    hops: [] as any[],
  };
  const hmacSig = createHmac('sha256', token).update(getSignableBytesV2(hmacBase, 'gw-1')).digest();
  const validHmac = { ...hmacBase, hops: [{ nodeId: 'gw-1', keyType: 'hmac-sha256', signature: hmacSig }] };
  assert.strictEqual(verifyProofHMAC(validHmac, token, proofType), true);
  assert.strictEqual(verifyProofHMAC({ ...validHmac, version: 99 }, token, proofType), false);
  assert.strictEqual(verifyProofHMAC({ ...hmacBase, hops: [{ nodeId: 'gw-1', keyType: 'hmac-sha256-v2', signature: hmacSig }] }, token, proofType), false);
  assert.strictEqual(verifyProofHMAC({ ...validHmac, expiresAt: 1 }, token, proofType), false);
  assert.strictEqual(verifyTargetPortal(validHmac, 'http://app'), true);
  assert.strictEqual(verifyTargetPortal(validHmac, 'http://other'), false);
  assert.strictEqual(verifyTargetPortal({ ...validHmac, targetPortal: '' }, 'http://app'), false);

  // Asymmetric v2: CA leaf, unsupported version, and invalid keyType must be rejected
  const tmpDir = mkdtempSync(join(tmpdir(), 'swiish-ts-proof-'));
  try {
    const caKey = join(tmpDir, 'ca.key');
    const caPem = join(tmpDir, 'ca.pem');
    const caDer = join(tmpDir, 'ca.der');
    const leafKey = join(tmpDir, 'leaf.key');
    const leafCsr = join(tmpDir, 'leaf.csr');
    const leafExt = join(tmpDir, 'leaf.ext');
    const leafPem = join(tmpDir, 'leaf.pem');
    const leafDer = join(tmpDir, 'leaf.der');
    execSync(`openssl ecparam -name prime256v1 -genkey -noout -out ${caKey}`);
    execSync(`openssl req -x509 -new -key ${caKey} -out ${caPem} -days 1 -subj "/CN=test-ca" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"`);
    execSync(`openssl x509 -in ${caPem} -outform DER -out ${caDer}`);
    execSync(`openssl ecparam -name prime256v1 -genkey -noout -out ${leafKey}`);
    execSync(`openssl req -new -key ${leafKey} -out ${leafCsr} -subj "/CN=gw-1"`);
    writeFileSync(leafExt, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n');
    execSync(`openssl x509 -req -in ${leafCsr} -CA ${caPem} -CAkey ${caKey} -CAcreateserial -out ${leafPem} -days 1 -extfile ${leafExt}`);
    execSync(`openssl x509 -in ${leafPem} -outform DER -out ${leafDer}`);

    const { readFileSync } = await import('node:fs');
    const caCert = new X509Certificate(readFileSync(caPem));
    const leafKeyPem = readFileSync(leafKey, 'utf-8');
    const sig = cryptoSign('sha256', getSignableBytesV2(hmacBase, 'gw-1'), leafKeyPem);

    const validAsym = {
      ...hmacBase,
      hops: [{ nodeId: 'gw-1', keyType: 'asymmetric', signature: sig, cert: readFileSync(leafDer) }],
    };
    assert.strictEqual(verifyProofAsymmetric(validAsym, [caCert], proofType), true);
    assert.strictEqual(verifyProofAsymmetric({ ...validAsym, version: 99 }, [caCert], proofType), false);
    assert.strictEqual(verifyProofAsymmetric({ ...validAsym, hops: [{ ...validAsym.hops[0], keyType: 'asymmetric-v2' }] }, [caCert], proofType), false);
    assert.strictEqual(verifyProofAsymmetric({ ...validAsym, hops: [{ ...validAsym.hops[0], nodeId: 'other' }] }, [caCert], proofType), false);
    assert.strictEqual(verifyProofAsymmetric({ ...validAsym, hops: [{ ...validAsym.hops[0], nodeId: 'test-ca', cert: readFileSync(caDer) }] }, [caCert], proofType), false);
    assert.strictEqual(verifyProofAsymmetric({ ...validAsym, expiresAt: 1 }, [caCert], proofType), false);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  // TokenResolver rejects non-HTTPS non-loopback console URL
  const insecureResolver = new TokenResolver({
    authToken: 'swk1.dummy',
    tokenUrl: 'http://console.example.com/auth/token',
  });
  await assert.rejects(() => insecureResolver.resolveToken());
});



