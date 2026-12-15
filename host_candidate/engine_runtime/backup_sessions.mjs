// Fixed offline protocol for selected v138 session generations. The host holds
// the proposed snapshot until the child exits and the user confirms the import.
import fs from 'node:fs';
import { constants, zstdCompressSync, zstdDecompressSync } from 'node:zlib';
const limit = 8 * 1024 * 1024;
const totalLimit = 16 * 1024 * 1024;
const utf8 = new TextDecoder('utf-8', { fatal: true });
function need(condition) { if (!condition) throw Error('INVALID_SESSION'); }
const deadline = process.hrtime.bigint() + 85_000_000_000n;
const pause = new Int32Array(new SharedArrayBuffer(4));
function pipe(operation) {
  while (process.hrtime.bigint() < deadline) {
    try { return operation(); }
    catch (error) {
      if (error.code !== 'EAGAIN' && error.code !== 'EINTR') throw error;
      Atomics.wait(pause, 0, 0, 2);
    }
  }
  throw Error('CODEC_DEADLINE');
}
function read(size) {
  const buffer = Buffer.alloc(size);
  for (let offset = 0; offset < size;) {
    const n = pipe(() => fs.readSync(0, buffer, offset, size - offset));
    need(n > 0);
    offset += n;
  }
  return buffer;
}
function write(buffer) {
  for (let offset = 0; offset < buffer.length;) {
    const n = pipe(() => fs.writeSync(1, buffer, offset, buffer.length - offset));
    need(n > 0);
    offset += n;
  }
}
function segment(value) {
  if (value === '.' || value === '..') return '~002E'.repeat(value.length);
  return value.replace(/[^A-Za-z0-9._-]/g, ch => '~' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0'));
}
function frame(bytes) {
  return zstdCompressSync(bytes, {params: {[constants.ZSTD_c_checksumFlag]: 1}});
}
function decodeFrames(source, maximum) {
  const chunks = [];
  let offset = 0, decoded = 0;
  while (offset < source.length) {
    need(source.length - offset >= 4 && source.readUInt32LE(offset) === 0xfd2fb528 &&
      decoded < maximum && chunks.length < 65536);
    // Node's sync decoder stops after one frame. v138 writes one header
    // frame followed by one or more event batches, including appended batches.
    const { buffer, engine } = zstdDecompressSync(source.subarray(offset), {
      info: true, maxOutputLength: maximum - decoded, params: {[constants.ZSTD_d_windowLogMax]: 23},
    });
    need(engine.bytesWritten > 0 && engine.bytesWritten <= source.length - offset && buffer.length > 0);
    offset += engine.bytesWritten;
    decoded += buffer.length;
    chunks.push(buffer);
  }
  return Buffer.concat(chunks, decoded);
}
const sessionIds = new Set();
const countValue = value => Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0);
function normalize(name, bytes, remaining) {
  const parts = name.split('/');
  need(parts.length === 3 && /^session\.v4\.jsonl(?:\.zstd)?$/.test(parts[2]));
  const raw = name.endsWith('.zstd') ? decodeFrames(bytes, Math.min(limit, remaining)) : bytes;
  need(raw.length > 0 && raw.length <= remaining && raw.at(-1) === 10);
  const split = raw.indexOf(10) + 1;
  need(split > 0);
  const header = JSON.parse(utf8.decode(raw.subarray(0, split)));
  need(header.type === 'session' && header.version === 4 && typeof header.id === 'string' &&
    header.id.length > 0 && segment(header.id) === parts[1]);
  need(countValue(header.createdAt) && countValue(header.delegationDepth) && typeof header.isSeeded === 'boolean');
  need(header.cwd === undefined || typeof header.cwd === 'string' && header.cwd.startsWith('/'));
  need(!sessionIds.has(header.id) && !Object.hasOwn(header, 'sandboxMode') && !Object.hasOwn(header, 'approvalPolicy'));
  sessionIds.add(header.id);
  const project = header.cwd === undefined ? '_no-cwd' :
    '--' + (segment(header.cwd.replace(/[/\\:]+/g, '-')).replace(/^-+/, '') || 'root').slice(0, 251) + '--';
  need(project === parts[0]);
  for (let pos = split; pos < raw.length;) {
    const end = raw.indexOf(10, pos);
    need(end > pos);
    const event = JSON.parse(utf8.decode(raw.subarray(pos, end)));
    pos = end + 1;
    need(Number.isSafeInteger(event.seq) && event.seq >= 0 && typeof event.type === 'string');
  }
  // The released backend reads the header from a separate physical frame.
  const headerFrame = frame(raw.subarray(0, split));
  const result = split === raw.length ? headerFrame : Buffer.concat([headerFrame, frame(raw.subarray(split))]);
  return { result, size:raw.length };
}
try {
  let total = 0;
  for (let count = 0;; count++) {
    const length = read(4).readUInt32BE();
    if (!length) break;
    need(count < 4096 && length <= 4096 && total < totalLimit);
    const name = utf8.decode(read(length));
    const size = read(4).readUInt32BE();
    need(size > 0 && size <= limit);
    const normalized = normalize(name, read(size), totalLimit - total);
    total += normalized.size;
    need(normalized.result.length <= limit);
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32BE(normalized.result.length);
    write(prefix);
    write(normalized.result);
  }
} catch { process.exitCode = 125; }
