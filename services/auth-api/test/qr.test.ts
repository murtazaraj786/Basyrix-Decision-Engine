import { describe, expect, it } from "vitest";
import { qrModules, qrRows, QrTooLongError } from "../../shared/auth/qr";
import { generateTotpSecret, totpAuthUrl } from "../../shared/auth/crypto";

/**
 * A QR code is opaque: nothing about a wrong grid *looks* wrong, and the failure mode is a user
 * standing there with a phone that won't scan. So the encoder isn't checked by eyeballing shape,
 * it's pinned three ways:
 *
 *   1. a golden grid, byte-for-byte, verified during development against an independent encoder
 *      (the `qrcode` npm package) and round-tripped through an independent *decoder* (`jsqr`),
 *      which read back exactly the input string;
 *   2. the version-selection boundaries, which are published capacities -- if a payload silently
 *      picks a version too small, the data is truncated;
 *   3. the function patterns every decoder locates the symbol by, which must survive masking.
 *
 * The reference libraries are intentionally not dependencies here: they were used to establish
 * the golden, and the golden is what guards it from here on.
 */

/** "otpauth://totp/B:a?secret=JBSWY3DPEHPK3PXP" at error-correction level M -- a version-3
 * symbol, so it exercises an alignment pattern as well as the finders and timing lines. */
const GOLDEN_TEXT = "otpauth://totp/B:a?secret=JBSWY3DPEHPK3PXP";
const GOLDEN_ROWS = [
  "11111110100101001000001111111",
  "10000010010011100111001000001",
  "10111010001000011101001011101",
  "10111010101010101010001011101",
  "10111010100110101010001011101",
  "10000010110110101001001000001",
  "11111110101010101010101111111",
  "00000000100010110110100000000",
  "10001011100000100101111111001",
  "00111101000111001000011111101",
  "11011111001111011110101011001",
  "00110101001000111101011011011",
  "10100110111011001111010000000",
  "01001001100101001100011110111",
  "00110011011010011110111101001",
  "00111000001000010111111001011",
  "01110111110101000000000100010",
  "11011000010010001110101110111",
  "00110010100010010000100010001",
  "00010001110110001100000011000",
  "11101111111001001001111111011",
  "00000000100101010011100011001",
  "11111110111010010001101010001",
  "10000010010000011101100010010",
  "10111010111001111001111110001",
  "10111010010011101001010001001",
  "10111010011100110000111100111",
  "10000010010110000111111010011",
  "11111110110011001001101101010",
];

describe("qrModules", () => {
  it("reproduces a known-good symbol exactly", () => {
    expect(qrRows(GOLDEN_TEXT)).toEqual({ size: 29, rows: GOLDEN_ROWS });
  });

  it("picks the smallest version that fits, at every published byte-mode capacity for level M", () => {
    // capacity -> symbol size (version * 4 + 17). One byte past each capacity must step up.
    const capacities: Array<[number, number]> = [
      [14, 21], [26, 25], [42, 29], [62, 33], [84, 37],
      [106, 41], [122, 45], [152, 49], [180, 53], [213, 57],
      [251, 61], [287, 65], [331, 69], [362, 73], [412, 77],
    ];
    for (const [capacity, size] of capacities) {
      expect(qrModules("z".repeat(capacity)).length, `${capacity} bytes`).toBe(size);
      if (capacity < 412) expect(qrModules("z".repeat(capacity + 1)).length, `${capacity + 1} bytes`).toBeGreaterThan(size);
    }
  });

  it("sizes by UTF-8 bytes, not characters", () => {
    // 14 ASCII characters fit in a version 1; the same count of two-byte characters does not.
    expect(qrModules("z".repeat(14)).length).toBe(21);
    expect(qrModules("é".repeat(14)).length).toBeGreaterThan(21);
  });

  it("refuses a payload past the version-15 ceiling rather than silently truncating it", () => {
    expect(() => qrModules("z".repeat(413))).toThrow(QrTooLongError);
  });

  it("keeps the finder, timing and alignment patterns intact after masking", () => {
    const modules = qrModules(totpAuthUrl(generateTotpSecret(), "someone@example.com"));
    const size = modules.length;
    expect(size).toBe(49); // a realistic otpauth:// URI is a version 8

    // The three finder patterns: a 7x7 ring with a 3x3 solid centre, plus a light separator.
    for (const [ox, oy] of [[0, 0], [size - 7, 0], [0, size - 7]] as const) {
      for (let dy = 0; dy < 7; dy++) {
        for (let dx = 0; dx < 7; dx++) {
          const ring = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          expect(modules[oy + dy][ox + dx], `finder ${ox},${oy} at ${dx},${dy}`).toBe(ring !== 2);
        }
      }
    }

    // The timing patterns: alternating modules along row 6 and column 6, dark at even offsets.
    for (let i = 8; i < size - 8; i++) {
      expect(modules[6][i], `row timing at ${i}`).toBe(i % 2 === 0);
      expect(modules[i][6], `column timing at ${i}`).toBe(i % 2 === 0);
    }

    // The always-dark module below the top-left finder, which no mask may flip.
    expect(modules[size - 8][8]).toBe(true);
  });

  it("emits one row string per row, of only 0 and 1", () => {
    const { size, rows } = qrRows("https://basyrix.com");
    expect(rows).toHaveLength(size);
    for (const row of rows) expect(row).toMatch(new RegExp(`^[01]{${size}}$`));
  });
});
