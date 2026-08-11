/**
 * A QR Code encoder, sized to the one job this codebase has for it: turning the otpauth:// URI
 * from totpAuthUrl() into something a phone camera can scan, so enrolling in MFA doesn't mean
 * hand-typing a 32-character base32 secret into an authenticator app.
 *
 * Deliberately narrow, because the general encoder is much bigger than the need:
 *   - byte mode only (an otpauth:// URI is ASCII; alphanumeric mode can't hold ':' or lowercase)
 *   - error-correction level M only (~15% recovery -- the level essentially every authenticator
 *     enrollment QR uses; L scans no better in practice and H would push the version higher)
 *   - versions 1..15, which tops out around 400 bytes -- an otpauth:// URI for even a very long
 *     email address lands near 150, so the ceiling exists only to bound the tables below.
 *
 * It runs inside a Worker on the free plan, where CPU is capped at 10ms per invocation (see
 * docs/auth.md), so the cost matters: for a ~150-byte payload this is a version-8/9 symbol, and
 * the expensive part is scoring all 8 mask patterns over a ~50x50 grid -- on the order of 10^5
 * cheap integer operations, ~1ms. It is only ever reached from POST /auth/mfa/enroll, which a
 * user hits once in the lifetime of their account.
 *
 * Structure and the numeric constants follow the standard (ISO/IEC 18004) formulation of the
 * algorithm, the same one Nayuki's widely-used reference implementation lays out.
 */

/** Error-correction codewords per block, level M, indexed by version-1. */
const ECC_CODEWORDS_PER_BLOCK_M = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24];

/** Number of error-correction blocks, level M, indexed by version-1. */
const NUM_BLOCKS_M = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10];

const MIN_VERSION = 1;
const MAX_VERSION = 15;

/** Level M's two-bit identity in the 15-bit format information field. */
const ECC_FORMAT_BITS_M = 0;

// Penalty weights for the four mask-quality rules, from the standard.
const PENALTY_N1 = 3;
const PENALTY_N2 = 3;
const PENALTY_N3 = 40;
const PENALTY_N4 = 10;

/** Modules a symbol of this version can hold, minus the function patterns -- i.e. how much room
 * is left for data plus error correction, in bits. */
function rawDataModules(version: number): number {
  let result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (version >= 7) result -= 36; // the two 18-bit version-information blocks
  }
  return result;
}

function totalCodewords(version: number): number {
  return Math.floor(rawDataModules(version) / 8);
}

function dataCodewords(version: number): number {
  return totalCodewords(version) - ECC_CODEWORDS_PER_BLOCK_M[version - 1] * NUM_BLOCKS_M[version - 1];
}

/** The character-count field widens at version 10 (byte mode: 8 bits below, 16 bits from 10 up). */
function charCountBits(version: number): number {
  return version < 10 ? 8 : 16;
}

function getBit(value: number, index: number): boolean {
  return ((value >>> index) & 1) !== 0;
}

// --- GF(2^8) arithmetic for Reed-Solomon, modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D) ---

function gfMultiply(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = ((z << 1) ^ ((z >>> 7) * 0x11d)) & 0xff;
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

/** Coefficients of the generator polynomial (x - r^0)(x - r^1)...(x - r^(degree-1)), highest
 * power first and with the implicit leading 1 omitted. */
function rsDivisor(degree: number): Uint8Array {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMultiply(result[j], root);
      if (j + 1 < degree) result[j] ^= result[j + 1];
    }
    root = gfMultiply(root, 0x02);
  }
  return result;
}

function rsRemainder(data: readonly number[], divisor: Uint8Array): number[] {
  const result = new Array<number>(divisor.length).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift()!;
    result.push(0);
    for (let i = 0; i < divisor.length; i++) result[i] ^= gfMultiply(divisor[i], factor);
  }
  return result;
}

// --- Data encoding ---

/** UTF-8 bytes -> the bit stream the symbol carries: mode indicator, length, payload, terminator,
 * then the standard alternating 0xEC/0x11 padding out to the version's data capacity. */
function encodeBits(bytes: Uint8Array, version: number): number[] {
  const capacityBits = dataCodewords(version) * 8;
  const bits: number[] = [];
  const appendBits = (value: number, length: number) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };

  appendBits(0x4, 4); // byte mode
  appendBits(bytes.length, charCountBits(version));
  for (const byte of bytes) appendBits(byte, 8);

  appendBits(0, Math.min(4, capacityBits - bits.length)); // terminator
  appendBits(0, (8 - (bits.length % 8)) % 8); // pad to a whole codeword
  for (let pad = 0xec; bits.length < capacityBits; pad ^= 0xec ^ 0x11) appendBits(pad, 8);

  const codewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    codewords.push(byte);
  }
  return codewords;
}

/** Split the data codewords into blocks, append each block's error-correction codewords, then
 * interleave -- so a burst of damage in one region of the printed symbol is spread thinly across
 * every block instead of destroying one block outright. */
function addEccAndInterleave(data: number[], version: number): number[] {
  const numBlocks = NUM_BLOCKS_M[version - 1];
  const eccLen = ECC_CODEWORDS_PER_BLOCK_M[version - 1];
  const rawCodewords = totalCodewords(version);
  const numShortBlocks = numBlocks - (rawCodewords % numBlocks);
  const shortBlockDataLen = Math.floor(rawCodewords / numBlocks) - eccLen;

  const divisor = rsDivisor(eccLen);
  const blocks: number[][] = [];
  for (let i = 0, k = 0; i < numBlocks; i++) {
    const dat = data.slice(k, k + shortBlockDataLen + (i < numShortBlocks ? 0 : 1));
    k += dat.length;
    const ecc = rsRemainder(dat, divisor);
    // Short blocks get a placeholder byte so every block is the same length here; the interleave
    // below skips that one position, which is what leaves short blocks genuinely shorter.
    if (i < numShortBlocks) dat.push(0);
    blocks.push(dat.concat(ecc));
  }

  const result: number[] = [];
  for (let i = 0; i < blocks[0].length; i++) {
    for (let j = 0; j < blocks.length; j++) {
      if (i !== shortBlockDataLen || j >= numShortBlocks) result.push(blocks[j][i]);
    }
  }
  return result;
}

// --- Symbol layout ---

class Symbol_ {
  readonly size: number;
  readonly modules: boolean[][];
  private readonly isFunction: boolean[][];

  constructor(readonly version: number) {
    this.size = version * 4 + 17;
    this.modules = Array.from({ length: this.size }, () => new Array<boolean>(this.size).fill(false));
    this.isFunction = Array.from({ length: this.size }, () => new Array<boolean>(this.size).fill(false));
  }

  private setFunctionModule(x: number, y: number, isDark: boolean): void {
    this.modules[y][x] = isDark;
    this.isFunction[y][x] = true;
  }

  /** Centres of the alignment patterns: always 6 and size-7, with the rest spaced evenly between
   * them on an even-numbered pitch. */
  private alignmentPatternPositions(): number[] {
    if (this.version === 1) return [];
    const numAlign = Math.floor(this.version / 7) + 2;
    const step = Math.floor((this.version * 8 + numAlign * 3 + 5) / (numAlign * 4 - 4)) * 2;
    const result = [6];
    for (let pos = this.size - 7; result.length < numAlign; pos -= step) result.splice(1, 0, pos);
    return result;
  }

  private drawFinderPattern(x: number, y: number): void {
    // Radius 4 rather than 3: the outermost ring is the light separator between the finder and
    // the data region, which has to be drawn (as light) rather than left to chance.
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        const xx = x + dx;
        const yy = y + dy;
        if (xx >= 0 && xx < this.size && yy >= 0 && yy < this.size) {
          this.setFunctionModule(xx, yy, dist !== 2 && dist !== 4);
        }
      }
    }
  }

  private drawAlignmentPattern(x: number, y: number): void {
    for (let dy = -2; dy <= 2; dy++) {
      for (let dx = -2; dx <= 2; dx++) {
        this.setFunctionModule(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
      }
    }
  }

  /** 15 bits: 5 bits of level+mask, 10 BCH check bits, XOR 0x5412 so an all-light symbol can
   * never be mistaken for valid format info. Written twice, in two separate places, because
   * losing this field would make the whole symbol undecodable. */
  private drawFormatBits(mask: number): void {
    const data = (ECC_FORMAT_BITS_M << 3) | mask;
    let rem = data;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const bits = ((data << 10) | rem) ^ 0x5412;

    for (let i = 0; i <= 5; i++) this.setFunctionModule(8, i, getBit(bits, i));
    this.setFunctionModule(8, 7, getBit(bits, 6));
    this.setFunctionModule(8, 8, getBit(bits, 7));
    this.setFunctionModule(7, 8, getBit(bits, 8));
    for (let i = 9; i < 15; i++) this.setFunctionModule(14 - i, 8, getBit(bits, i));

    for (let i = 0; i < 8; i++) this.setFunctionModule(this.size - 1 - i, 8, getBit(bits, i));
    for (let i = 8; i < 15; i++) this.setFunctionModule(8, this.size - 15 + i, getBit(bits, i));
    this.setFunctionModule(8, this.size - 8, true); // the always-dark module
  }

  /** 18 bits of version information (6 bits + 12 BCH check bits), present only from version 7 up,
   * where the symbol is large enough that a decoder can't infer the version from size alone. */
  private drawVersionBits(): void {
    if (this.version < 7) return;
    let rem = this.version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bits = (this.version << 12) | rem;

    for (let i = 0; i < 18; i++) {
      const bit = getBit(bits, i);
      const a = this.size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      this.setFunctionModule(a, b, bit);
      this.setFunctionModule(b, a, bit);
    }
  }

  drawFunctionPatterns(): void {
    for (let i = 0; i < this.size; i++) {
      this.setFunctionModule(6, i, i % 2 === 0);
      this.setFunctionModule(i, 6, i % 2 === 0);
    }

    this.drawFinderPattern(3, 3);
    this.drawFinderPattern(this.size - 4, 3);
    this.drawFinderPattern(3, this.size - 4);

    const positions = this.alignmentPatternPositions();
    for (let i = 0; i < positions.length; i++) {
      for (let j = 0; j < positions.length; j++) {
        // The three corners are already occupied by finder patterns.
        const isFinderCorner =
          (i === 0 && j === 0) ||
          (i === 0 && j === positions.length - 1) ||
          (i === positions.length - 1 && j === 0);
        if (!isFinderCorner) this.drawAlignmentPattern(positions[i], positions[j]);
      }
    }

    this.drawFormatBits(0); // placeholder; rewritten once the mask is chosen
    this.drawVersionBits();
  }

  /** Lay the codewords into the symbol in the standard two-module-wide zigzag, bottom-right
   * upward, skipping every module already claimed by a function pattern. */
  drawCodewords(data: number[]): void {
    let i = 0;
    for (let right = this.size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // the vertical timing pattern isn't part of a column pair
      for (let vert = 0; vert < this.size; vert++) {
        for (let j = 0; j < 2; j++) {
          const x = right - j;
          const upward = ((right + 1) & 2) === 0;
          const y = upward ? this.size - 1 - vert : vert;
          if (!this.isFunction[y][x] && i < data.length * 8) {
            this.modules[y][x] = getBit(data[i >>> 3], 7 - (i & 7));
            i++;
          }
        }
      }
    }
  }

  /** XOR the data region with one of the 8 mask patterns. Self-inverse, so calling it twice with
   * the same mask restores the symbol -- which is how the trial loop below backs out. */
  private applyMask(mask: number): void {
    for (let y = 0; y < this.size; y++) {
      for (let x = 0; x < this.size; x++) {
        if (this.isFunction[y][x]) continue;
        let invert: boolean;
        switch (mask) {
          case 0: invert = (x + y) % 2 === 0; break;
          case 1: invert = y % 2 === 0; break;
          case 2: invert = x % 3 === 0; break;
          case 3: invert = (x + y) % 3 === 0; break;
          case 4: invert = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
          case 5: invert = ((x * y) % 2) + ((x * y) % 3) === 0; break;
          case 6: invert = (((x * y) % 2) + ((x * y) % 3)) % 2 === 0; break;
          default: invert = (((x + y) % 2) + ((x * y) % 3)) % 2 === 0; break;
        }
        if (invert) this.modules[y][x] = !this.modules[y][x];
      }
    }
  }

  /** Try all 8 masks and keep the lowest-penalty one. The mask exists to break up runs, large
   * same-colour blocks and finder-lookalikes that would otherwise confuse a scanner. */
  chooseMask(): void {
    let bestMask = 0;
    let bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      this.applyMask(mask);
      this.drawFormatBits(mask);
      const penalty = this.penaltyScore();
      if (penalty < bestPenalty) {
        bestPenalty = penalty;
        bestMask = mask;
      }
      this.applyMask(mask);
    }
    this.applyMask(bestMask);
    this.drawFormatBits(bestMask);
  }

  private penaltyScore(): number {
    let result = 0;

    // Rule 1 (runs of 5+ same-coloured modules) and rule 3 (finder-like 1:1:3:1:1 sequences),
    // both scanned along rows and then along columns.
    for (let y = 0; y < this.size; y++) {
      let runColor = false;
      let runLength = 0;
      const runHistory = [0, 0, 0, 0, 0, 0, 0];
      for (let x = 0; x < this.size; x++) {
        if (this.modules[y][x] === runColor) {
          runLength++;
          if (runLength === 5) result += PENALTY_N1;
          else if (runLength > 5) result++;
        } else {
          this.addRunToHistory(runLength, runHistory);
          if (!runColor) result += this.countFinderLikePatterns(runHistory) * PENALTY_N3;
          runColor = this.modules[y][x];
          runLength = 1;
        }
      }
      result += this.terminateRunAndCount(runColor, runLength, runHistory) * PENALTY_N3;
    }
    for (let x = 0; x < this.size; x++) {
      let runColor = false;
      let runLength = 0;
      const runHistory = [0, 0, 0, 0, 0, 0, 0];
      for (let y = 0; y < this.size; y++) {
        if (this.modules[y][x] === runColor) {
          runLength++;
          if (runLength === 5) result += PENALTY_N1;
          else if (runLength > 5) result++;
        } else {
          this.addRunToHistory(runLength, runHistory);
          if (!runColor) result += this.countFinderLikePatterns(runHistory) * PENALTY_N3;
          runColor = this.modules[y][x];
          runLength = 1;
        }
      }
      result += this.terminateRunAndCount(runColor, runLength, runHistory) * PENALTY_N3;
    }

    // Rule 2: solid 2x2 blocks of one colour.
    for (let y = 0; y < this.size - 1; y++) {
      for (let x = 0; x < this.size - 1; x++) {
        const color = this.modules[y][x];
        if (color === this.modules[y][x + 1] && color === this.modules[y + 1][x] && color === this.modules[y + 1][x + 1]) {
          result += PENALTY_N2;
        }
      }
    }

    // Rule 4: overall dark/light imbalance, in 5% steps away from an even split.
    let dark = 0;
    for (const row of this.modules) {
      for (const cell of row) if (cell) dark++;
    }
    const total = this.size * this.size;
    const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
    result += k * PENALTY_N4;

    return result;
  }

  private addRunToHistory(runLength: number, history: number[]): void {
    if (history[0] === 0) runLength += this.size; // the quiet zone counts as light border
    history.pop();
    history.unshift(runLength);
  }

  private terminateRunAndCount(runColor: boolean, runLength: number, history: number[]): number {
    if (runColor) {
      this.addRunToHistory(runLength, history);
      runLength = 0;
    }
    runLength += this.size; // light quiet zone past the edge
    this.addRunToHistory(runLength, history);
    return this.countFinderLikePatterns(history);
  }

  /** How many finder-lookalike (dark:light:dark:light:dark = 1:1:3:1:1, with a wide light margin
   * on one side) sequences end at the current position. */
  private countFinderLikePatterns(history: number[]): number {
    const n = history[1];
    const core = n > 0 && history[2] === n && history[3] === n * 3 && history[4] === n && history[5] === n;
    return (
      (core && history[0] >= n * 4 && history[6] >= n ? 1 : 0) +
      (core && history[6] >= n * 4 && history[0] >= n ? 1 : 0)
    );
  }
}

export class QrTooLongError extends Error {
  constructor(byteLength: number) {
    super(`${byteLength} bytes does not fit in a version-${MAX_VERSION} QR code at error-correction level M`);
    this.name = "QrTooLongError";
  }
}

/**
 * Encode `text` and return the finished symbol as a square grid of booleans, true meaning a dark
 * module. The quiet zone is *not* included -- callers add it at render time (see qrRows()'s
 * consumers), since how much white space to leave is a presentation decision.
 *
 * Throws QrTooLongError if the text is too long for a version-15 symbol.
 */
export function qrModules(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);

  let version = MIN_VERSION;
  for (; ; version++) {
    if (version > MAX_VERSION) throw new QrTooLongError(bytes.length);
    const capacityBits = dataCodewords(version) * 8;
    if (4 + charCountBits(version) + bytes.length * 8 <= capacityBits) break;
  }

  const symbol = new Symbol_(version);
  symbol.drawFunctionPatterns();
  symbol.drawCodewords(addEccAndInterleave(encodeBits(bytes, version), version));
  symbol.chooseMask();
  return symbol.modules;
}

/**
 * The same symbol as qrModules(), flattened to one "0"/"1" string per row -- a compact,
 * JSON-safe shape to hand a browser (a ~50x50 symbol costs ~2.5KB) that carries no markup, so
 * the client can build the image out of DOM nodes it constructs itself instead of parsing
 * server-supplied HTML.
 */
export function qrRows(text: string): { size: number; rows: string[] } {
  const modules = qrModules(text);
  return { size: modules.length, rows: modules.map((row) => row.map((dark) => (dark ? "1" : "0")).join("")) };
}
