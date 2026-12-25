import * as crypto from 'crypto';
import * as path from 'path';
import * as fs from 'fs';
import protobuf from 'protobufjs';

// Resolve proto path dynamically
import { fileURLToPath } from 'url';
const __dirname = path.dirname(fileURLToPath(import.meta.url));

const isDebug = () => process.env.SWIISH_DEBUG === '1';

export interface ClientIdentity {
  userId: string;
  realm: string;
  claims: Record<string, string>;
}

export interface HopSignature {
  nodeId: string;
  signature: Uint8Array;
  keyType: string;
  cert?: Uint8Array;
}

export interface StreamAuthorizationProof {
  sessionId: string;
  expiresAt: number;
  targetPortal: string;
  client?: ClientIdentity;
  hops: HopSignature[];
  version?: number;
}

export function normalizeProof(raw: any): StreamAuthorizationProof {
  const expRaw = raw?.expiresAt !== undefined ? raw.expiresAt : raw?.expires_at;
  const expiresAt = expRaw ? Number(typeof expRaw === 'object' && expRaw.toString ? expRaw.toString() : expRaw) : 0;

  let client: ClientIdentity | undefined;
  if (raw?.client) {
    client = {
      userId: String(raw.client.userId ?? raw.client.user_id ?? ''),
      realm: String(raw.client.realm ?? ''),
      claims: raw.client.claims ? { ...raw.client.claims } : {},
    };
  }

  const hops: HopSignature[] = Array.isArray(raw?.hops)
    ? raw.hops.map((h: any) => ({
        nodeId: String(h?.nodeId ?? h?.node_id ?? ''),
        signature: h?.signature ? Uint8Array.from(h.signature) : new Uint8Array(0),
        keyType: String(h?.keyType ?? h?.key_type ?? ''),
        cert: h?.cert ? Uint8Array.from(h.cert) : undefined,
      }))
    : [];

  return {
    sessionId: String(raw?.sessionId ?? raw?.session_id ?? ''),
    expiresAt,
    targetPortal: String(raw?.targetPortal ?? raw?.target_portal ?? ''),
    client,
    hops,
    version: raw?.version !== undefined ? Number(raw.version) : 0,
  };
}

let root: protobuf.Root | null = null;
let proofType: protobuf.Type | null = null;

export async function getProofType(protoDir?: string): Promise<protobuf.Type> {
  if (proofType) return proofType;

  const candidates = [
    protoDir,
    process.env.SWIISH_PROTO_DIR,
    path.join(__dirname, '../proto'),
    path.join(__dirname, '../../../proto'),
    path.join(__dirname, '../../proto'),
    path.join(process.cwd(), 'proto'),
  ].filter((d): d is string => Boolean(d));

  const resolvedDir = candidates.find(
    (dir) => fs.existsSync(path.join(dir, 'connect.proto')) && fs.existsSync(path.join(dir, 'edge.proto'))
  );

  if (!resolvedDir) {
    throw new Error(
      `Could not locate swiish proto directory (searched: ${candidates.join(', ')}). Pass protoDir or set SWIISH_PROTO_DIR.`
    );
  }

  root = new protobuf.Root();
  await root.load(path.join(resolvedDir, 'connect.proto'));
  await root.load(path.join(resolvedDir, 'edge.proto'));

  proofType = root.lookupType('connect.StreamAuthorizationProof');
  return proofType;
}

export function verifyTargetPortal(proof: any, expectedPortal: string): boolean {
  const targetPortal = String(proof?.targetPortal ?? proof?.target_portal ?? '');
  if (!targetPortal) return false;
  if (expectedPortal && targetPortal !== expectedPortal) return false;
  return true;
}

export function getSignableBytes(proof: any, nodeId: string): Buffer {
  if (isDebug()) {
    console.log(
      '=== getSignableBytes Input proof ===',
      JSON.stringify(proof, (k, v) => (v instanceof Uint8Array || Buffer.isBuffer(v) ? Buffer.from(v).toString('hex') : v), 2)
    );
  }

  const hash = crypto.createHash('sha256');

  const sessionId = proof.sessionId !== undefined ? proof.sessionId : proof.session_id;
  hash.update(Buffer.from(sessionId || '', 'utf-8'));

  const expiresAt = proof.expiresAt !== undefined ? proof.expiresAt : proof.expires_at;
  const expBuf = Buffer.alloc(8);
  let expVal = BigInt(0);
  if (expiresAt) {
    if (typeof expiresAt === 'object' && expiresAt.toString) {
      expVal = BigInt(expiresAt.toString());
    } else {
      expVal = BigInt(expiresAt);
    }
  }
  expBuf.writeBigUInt64BE(expVal, 0);
  hash.update(expBuf);

  const targetPortal = proof.targetPortal !== undefined ? proof.targetPortal : proof.target_portal;
  hash.update(Buffer.from(targetPortal || '', 'utf-8'));

  const client = proof.client;
  if (client) {
    const userId = client.userId !== undefined ? client.userId : client.user_id;
    hash.update(Buffer.from(userId || '', 'utf-8'));
    hash.update(Buffer.from(client.realm || '', 'utf-8'));

    const claims = client.claims;
    if (claims) {
      const keys = Object.keys(claims).sort();
      for (const k of keys) {
        hash.update(Buffer.from(k, 'utf-8'));
        hash.update(Buffer.from(claims[k] || '', 'utf-8'));
      }
    }
  }

  hash.update(Buffer.from(nodeId, 'utf-8'));

  const hops = proof.hops;
  if (hops) {
    for (const hop of hops) {
      const hopNodeId = hop.nodeId !== undefined ? hop.nodeId : hop.node_id;
      hash.update(Buffer.from(hopNodeId || '', 'utf-8'));
      hash.update(Buffer.from(hop.signature));
    }
  }

  const digest = hash.digest();
  if (isDebug()) {
    console.log('getSignableBytes NodeId:', nodeId, 'Digest:', digest.toString('hex'));
  }
  return digest;
}

export const PROOF_VERSION_V2 = 2;
const PROOF_V2_DOMAIN = Buffer.from('swiish-proof-v2\x00', 'utf-8');

function writeLenPrefixed(hash: crypto.Hash, data: Buffer): void {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  hash.update(lenBuf);
  hash.update(data);
}

export function getSignableBytesV2(proof: any, nodeId: string): Buffer {
  const hash = crypto.createHash('sha256');
  hash.update(PROOF_V2_DOMAIN);

  const sessionId = proof.sessionId !== undefined ? proof.sessionId : proof.session_id;
  writeLenPrefixed(hash, Buffer.from(sessionId || '', 'utf-8'));

  const expiresAt = proof.expiresAt !== undefined ? proof.expiresAt : proof.expires_at;
  const expBuf = Buffer.alloc(8);
  let expVal = BigInt(0);
  if (expiresAt) {
    if (typeof expiresAt === 'object' && expiresAt.toString) {
      expVal = BigInt(expiresAt.toString());
    } else {
      expVal = BigInt(expiresAt);
    }
  }
  expBuf.writeBigUInt64BE(expVal, 0);
  hash.update(expBuf);

  const targetPortal = proof.targetPortal !== undefined ? proof.targetPortal : proof.target_portal;
  writeLenPrefixed(hash, Buffer.from(targetPortal || '', 'utf-8'));

  const client = proof.client;
  if (client) {
    hash.update(Buffer.from([0x01]));
    const userId = client.userId !== undefined ? client.userId : client.user_id;
    writeLenPrefixed(hash, Buffer.from(userId || '', 'utf-8'));
    writeLenPrefixed(hash, Buffer.from(client.realm || '', 'utf-8'));

    const claims = client.claims || {};
    const keys = Object.keys(claims).sort((a, b) =>
      Buffer.compare(Buffer.from(a, 'utf-8'), Buffer.from(b, 'utf-8'))
    );
    const countBuf = Buffer.alloc(4);
    countBuf.writeUInt32BE(keys.length, 0);
    hash.update(countBuf);
    for (const k of keys) {
      writeLenPrefixed(hash, Buffer.from(k, 'utf-8'));
      writeLenPrefixed(hash, Buffer.from(claims[k] || '', 'utf-8'));
    }
  } else {
    hash.update(Buffer.from([0x00]));
  }

  writeLenPrefixed(hash, Buffer.from(nodeId, 'utf-8'));

  const hops = proof.hops || [];
  const hopCountBuf = Buffer.alloc(4);
  hopCountBuf.writeUInt32BE(hops.length, 0);
  hash.update(hopCountBuf);
  for (const hop of hops) {
    const hopNodeId = hop.nodeId !== undefined ? hop.nodeId : hop.node_id;
    writeLenPrefixed(hash, Buffer.from(hopNodeId || '', 'utf-8'));
    writeLenPrefixed(hash, Buffer.from(hop.signature || []));
  }

  return hash.digest();
}

function signableBytesForVersion(proof: any, nodeId: string): Buffer | null {
  const ver = Number(proof?.version || 0);
  if (ver === 0 || ver === 1) {
    return getSignableBytes(proof, nodeId);
  }
  if (ver === PROOF_VERSION_V2) {
    return getSignableBytesV2(proof, nodeId);
  }
  return null;
}

function isProofExpired(proof: any): boolean {
  const expRaw = proof?.expiresAt !== undefined ? proof.expiresAt : proof?.expires_at;
  const expiresAt = expRaw ? Number(typeof expRaw === 'object' && expRaw.toString ? expRaw.toString() : expRaw) : 0;
  return !Number.isFinite(expiresAt) || expiresAt <= 0 || Math.floor(Date.now() / 1000) > expiresAt;
}

export function verifyProofHMAC(proof: any, token: Buffer, proofTypeObj: protobuf.Type): boolean {
  if (isDebug()) console.log('=== verifyProofHMAC ===');
  if (isProofExpired(proof)) return false;
  const hops = proof?.hops;
  if (!hops || hops.length === 0 || !token || token.length === 0) return false;

  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i];
    const keyType = hop.keyType !== undefined ? hop.keyType : hop.key_type;
    const hopNodeId = hop.nodeId !== undefined ? hop.nodeId : hop.node_id;
    if (isDebug()) console.log(`Hop ${i}: nodeId=${hopNodeId}, keyType=${keyType}`);

    if (keyType !== 'hmac-sha256') {
      if (isDebug()) console.log(`Hop ${i} keyType mismatch: expected hmac-sha256, got ${keyType}`);
      return false;
    }

    const subProof = proofTypeObj.toObject(proofTypeObj.create(proof));
    subProof.hops = (subProof.hops || []).slice(0, i);

    const signable = signableBytesForVersion(subProof, hopNodeId);
    if (!signable) return false;
    const expected = crypto.createHmac('sha256', token).update(signable).digest();
    const actual = Buffer.from(hop.signature || []);

    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      if (isDebug()) console.log(`Hop ${i} signature verification FAILED`);
      return false;
    }
    if (isDebug()) console.log(`Hop ${i} signature verification PASSED`);
  }
  return true;
}

export function verifyProofAsymmetric(
  proof: any,
  caCerts: crypto.X509Certificate[],
  proofTypeObj: protobuf.Type
): boolean {
  if (isProofExpired(proof)) return false;
  if (!proof.hops || proof.hops.length === 0) return false;
  if (!caCerts || caCerts.length === 0) return false;

  const nowMs = Date.now();

  for (let i = 0; i < proof.hops.length; i++) {
    const hop = proof.hops[i];
    const keyType = hop.keyType !== undefined ? hop.keyType : hop.key_type;
    if (keyType !== 'asymmetric' && keyType !== 'ed25519') {
      return false;
    }
    if (!hop.cert) {
      return false;
    }

    try {
      const cert = new crypto.X509Certificate(Buffer.from(hop.cert));
      if (cert.ca) {
        return false;
      }
      const notBefore = Date.parse(cert.validFrom);
      const notAfter = Date.parse(cert.validTo);
      if (Number.isNaN(notBefore) || Number.isNaN(notAfter) || nowMs < notBefore || nowMs > notAfter) {
        return false;
      }

      const hopNodeId = hop.nodeId !== undefined ? hop.nodeId : hop.node_id;
      const cnPart = cert.subject
        .split(/\r?\n/)
        .map((part) => part.trim())
        .find((part) => part.startsWith('CN='));
      if (!cnPart || cnPart.slice(3) !== hopNodeId) {
        return false;
      }

      let verifiedCA = false;
      for (const ca of caCerts) {
        const caNotBefore = Date.parse(ca.validFrom);
        const caNotAfter = Date.parse(ca.validTo);
        if (
          ca.ca &&
          nowMs >= caNotBefore &&
          nowMs <= caNotAfter &&
          cert.checkIssued(ca) &&
          cert.verify(ca.publicKey)
        ) {
          verifiedCA = true;
          break;
        }
      }
      if (!verifiedCA) {
        return false;
      }

      const isEd25519 = cert.publicKey.asymmetricKeyType === 'ed25519';
      if ((isEd25519 && keyType !== 'ed25519') || (!isEd25519 && keyType !== 'asymmetric')) {
        return false;
      }

      const subProof = proofTypeObj.toObject(proofTypeObj.create(proof));
      subProof.hops = subProof.hops.slice(0, i);

      const signable = signableBytesForVersion(subProof, hopNodeId);
      if (!signable) return false;
      const verified = isEd25519
        ? crypto.verify(
            null,
            crypto.createHash('sha256').update(signable).digest(),
            cert.publicKey,
            Buffer.from(hop.signature)
          )
        : crypto.verify('sha256', signable, cert.publicKey, Buffer.from(hop.signature));

      if (!verified) {
        return false;
      }
    } catch (err) {
      return false;
    }
  }
  return true;
}
