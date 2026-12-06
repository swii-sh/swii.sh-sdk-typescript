import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = dirname(dirname(fileURLToPath(import.meta.url)));
const siblingProtoDir = join(rootDir, '..', 'swii.sh-proto');
const localProtoDir = join(rootDir, 'proto');

if (existsSync(join(siblingProtoDir, 'connect.proto')) && existsSync(join(siblingProtoDir, 'edge.proto'))) {
  mkdirSync(localProtoDir, { recursive: true });
  for (const name of ['connect.proto', 'edge.proto']) {
    copyFileSync(join(siblingProtoDir, name), join(localProtoDir, name));
  }
} else if (process.env.SWIISH_SYNC_PROTO === '1') {
  mkdirSync(localProtoDir, { recursive: true });
  const baseUrl = process.env.SWIISH_PROTO_BASE_URL || 'https://raw.githubusercontent.com/swii-sh/swii.sh-proto/main';
  for (const name of ['connect.proto', 'edge.proto']) {
    const res = await fetch(`${baseUrl}/${name}`);
    if (!res.ok) {
      throw new Error(`Failed to fetch ${name} from ${baseUrl}: HTTP ${res.status}`);
    }
    writeFileSync(join(localProtoDir, name), await res.text());
  }
}
