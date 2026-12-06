import { decode, encode } from '@msgpack/msgpack';

const MAX_HEADER_BYTES = 1024 * 1024;
const MAX_DATA_BYTES = 16 * 1024 * 1024;

export class FrameReader {
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private chunks: Uint8Array[] = [];
  private bufferedLen = 0;

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  private async readExactly(n: number): Promise<Uint8Array> {
    if (n === 0) {
      return new Uint8Array(0);
    }
    while (this.bufferedLen < n) {
      const { value, done } = await this.reader.read();
      if (done) {
        if (this.bufferedLen > 0) {
          throw new Error('Connection closed prematurely while reading');
        }
        throw new Error('EOF');
      }
      if (value && value.length > 0) {
        this.chunks.push(value);
        this.bufferedLen += value.length;
      }
    }

    const res = new Uint8Array(n);
    let copied = 0;
    while (copied < n) {
      const head = this.chunks[0];
      const needed = n - copied;
      if (head.length <= needed) {
        res.set(head, copied);
        copied += head.length;
        this.chunks.shift();
      } else {
        res.set(head.subarray(0, needed), copied);
        this.chunks[0] = head.subarray(needed);
        copied += needed;
      }
    }
    this.bufferedLen -= n;
    return res;
  }

  async readFrame(): Promise<[any, Uint8Array]> {
    // 1. Read 4-byte header length (little-endian)
    const lenBuf1 = await this.readExactly(4);
    const view1 = new DataView(lenBuf1.buffer, lenBuf1.byteOffset, lenBuf1.byteLength);
    const headerLen = view1.getUint32(0, true);
    if (headerLen > MAX_HEADER_BYTES) {
      throw new Error(`Frame header too large: ${headerLen}`);
    }

    // 2. Read msgpack header
    const headerData = await this.readExactly(headerLen);
    const header = decode(headerData);

    // 3. Read 4-byte data length (little-endian)
    const lenBuf2 = await this.readExactly(4);
    const view2 = new DataView(lenBuf2.buffer, lenBuf2.byteOffset, lenBuf2.byteLength);
    const dataLen = view2.getUint32(0, true);
    if (dataLen > MAX_DATA_BYTES) {
      throw new Error(`Frame payload too large: ${dataLen}`);
    }

    // 4. Read data payload
    const body = await this.readExactly(dataLen);

    return [header, body];
  }

  release() {
    this.reader.releaseLock();
  }
}

export class FrameWriter {
  private writer: WritableStreamDefaultWriter<Uint8Array>;

  constructor(writable: WritableStream<Uint8Array>) {
    this.writer = writable.getWriter();
  }

  async writeFrame(metadata: Record<string, string> = {}, body: Uint8Array = new Uint8Array(0)): Promise<void> {
    const headerDict = { metadata };
    const headerData = encode(headerDict);
    const totalLength = 4 + headerData.length + 4 + body.length;

    const frame = new Uint8Array(totalLength);
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);

    let offset = 0;
    view.setUint32(offset, headerData.length, true);
    offset += 4;

    frame.set(headerData, offset);
    offset += headerData.length;

    view.setUint32(offset, body.length, true);
    offset += 4;

    frame.set(body, offset);

    await this.writer.write(frame);
  }

  release() {
    this.writer.releaseLock();
  }
}
