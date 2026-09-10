// Little-endian reader/writer matching Valheim's ZPackage, which wraps C#'s BinaryReader/BinaryWriter.
// Strings stay as raw UTF-8 bytes and floats as raw bits, so a parse -> serialize round-trip is byte-exact.

export class FormatError extends Error {
  constructor(message, offset) {
    super(offset === undefined ? message : `${message} (at byte ${offset})`);
    this.name = 'FormatError';
    this.offset = offset;
  }
}

const textDecoder = new TextDecoder('utf-8');

export const decodeText = (raw) => textDecoder.decode(raw);

export class Reader {
  constructor(bytes) {
    this.buf = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = 0;
  }

  get remaining() {
    return this.buf.length - this.pos;
  }

  #need(n) {
    if (this.pos + n > this.buf.length) {
      throw new FormatError(`unexpected end of data (needed ${n} bytes, ${this.remaining} left)`, this.pos);
    }
  }

  u8() {
    this.#need(1);
    return this.buf[this.pos++];
  }

  bool() {
    const b = this.u8();
    // BinaryWriter only ever writes 0 or 1; anything else means we've lost our place in the file.
    if (b > 1) throw new FormatError(`expected a bool, found byte ${b}`, this.pos - 1);
    return b === 1;
  }

  u16() {
    this.#need(2);
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  i32() {
    this.#need(4);
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  // Float32 fields are read as their raw bits so NaN payloads and -0 survive a round-trip.
  u32() {
    this.#need(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  i64() {
    this.#need(8);
    const v = this.view.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  take(n) {
    this.#need(n);
    const v = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }

  // Int32 element count. Every element is at least one byte, so a count larger than what's left is corrupt.
  count() {
    const at = this.pos;
    const n = this.i32();
    if (n < 0 || n > this.remaining) throw new FormatError(`implausible count ${n}`, at);
    return n;
  }

  // BinaryReader.ReadString: 7-bit-encoded length, then UTF-8. Returns the raw bytes.
  str() {
    const at = this.pos;
    let length = 0;
    for (let shift = 0; ; shift += 7) {
      if (shift > 28) throw new FormatError('bad string length prefix', at);
      const b = this.u8();
      length += (b & 0x7f) * 2 ** shift;
      if (!(b & 0x80)) break;
    }
    return this.take(length);
  }

  // ZPackage.Write(byte[]): int32 length, then the bytes.
  byteArray() {
    return this.take(this.count());
  }

  // ZPackage.ReadNumItems: one byte, or two if the high bit is set.
  numItems() {
    const b = this.u8();
    return b & 0x80 ? ((b & 0x7f) << 8) | this.u8() : b;
  }
}

export class Writer {
  constructor(initialSize = 64 * 1024) {
    this.buf = new Uint8Array(initialSize);
    this.view = new DataView(this.buf.buffer);
    this.pos = 0;
  }

  #ensure(n) {
    if (this.pos + n <= this.buf.length) return;
    let size = this.buf.length * 2;
    while (size < this.pos + n) size *= 2;
    const next = new Uint8Array(size);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
    this.view = new DataView(next.buffer);
  }

  u8(v) {
    this.#ensure(1);
    this.buf[this.pos++] = v;
  }

  bool(v) {
    this.u8(v ? 1 : 0);
  }

  i32(v) {
    this.#ensure(4);
    this.view.setInt32(this.pos, v, true);
    this.pos += 4;
  }

  u32(v) {
    this.#ensure(4);
    this.view.setUint32(this.pos, v, true);
    this.pos += 4;
  }

  i64(v) {
    this.#ensure(8);
    this.view.setBigInt64(this.pos, v, true);
    this.pos += 8;
  }

  raw(bytes) {
    this.#ensure(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
  }

  str(raw) {
    let n = raw.length;
    while (n >= 0x80) {
      this.u8((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    this.u8(n);
    this.raw(raw);
  }

  byteArray(bytes) {
    this.i32(bytes.length);
    this.raw(bytes);
  }

  finish() {
    return this.buf.slice(0, this.pos);
  }
}
