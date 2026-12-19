/**
 * Zero-dependency ISO/IEC 18004 QR Code Encoder (Byte Mode, Error Correction Level M).
 * Supports Versions 1–10 (up to 213 UTF-8 bytes) — ideal for SendFile share URLs
 * without relying on any external CDN or third-party QR library.
 */

interface VersionSpec {
  version: number;
  totalCodewords: number;
  ecPerBlock: number;
  blocks: Array<{ count: number; dataCodewords: number }>;
  alignment: number[];
}

// ISO/IEC 18004 Table 9 (Error Correction Level M, Versions 1..10)
const VERSION_SPECS: VersionSpec[] = [
  { version: 1, totalCodewords: 26, ecPerBlock: 10, blocks: [{ count: 1, dataCodewords: 16 }], alignment: [] },
  { version: 2, totalCodewords: 44, ecPerBlock: 16, blocks: [{ count: 1, dataCodewords: 28 }], alignment: [6, 18] },
  { version: 3, totalCodewords: 70, ecPerBlock: 26, blocks: [{ count: 1, dataCodewords: 44 }], alignment: [6, 22] },
  { version: 4, totalCodewords: 100, ecPerBlock: 18, blocks: [{ count: 2, dataCodewords: 32 }], alignment: [6, 26] },
  { version: 5, totalCodewords: 134, ecPerBlock: 24, blocks: [{ count: 2, dataCodewords: 43 }], alignment: [6, 30] },
  { version: 6, totalCodewords: 172, ecPerBlock: 16, blocks: [{ count: 4, dataCodewords: 27 }], alignment: [6, 34] },
  { version: 7, totalCodewords: 196, ecPerBlock: 18, blocks: [{ count: 4, dataCodewords: 31 }], alignment: [6, 22, 38] },
  { version: 8, totalCodewords: 242, ecPerBlock: 22, blocks: [{ count: 2, dataCodewords: 38 }, { count: 2, dataCodewords: 39 }], alignment: [6, 24, 42] },
  { version: 9, totalCodewords: 292, ecPerBlock: 22, blocks: [{ count: 3, dataCodewords: 36 }, { count: 2, dataCodewords: 37 }], alignment: [6, 26, 46] },
  { version: 10, totalCodewords: 346, ecPerBlock: 26, blocks: [{ count: 4, dataCodewords: 43 }, { count: 1, dataCodewords: 44 }], alignment: [6, 28, 50] },
];

// GF(256) lookup tables with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecLen - 1] = gfMul(gen[ecLen], factor);
  }
  return rem;
}

function totalDataCodewords(spec: VersionSpec): number {
  return spec.blocks.reduce((sum, b) => sum + b.count * b.dataCodewords, 0);
}

function selectVersion(byteLength: number): VersionSpec {
  for (const spec of VERSION_SPECS) {
    const charCountBits = spec.version <= 9 ? 8 : 16;
    const capacityBits = totalDataCodewords(spec) * 8;
    const neededBits = 4 + charCountBits + byteLength * 8;
    if (neededBits <= capacityBits) {
      return spec;
    }
  }
  throw new Error('QR payload exceeds supported Version 10 capacity (213 bytes).');
}

function buildCodewords(utf8: Uint8Array, spec: VersionSpec): Uint8Array {
  const capacity = totalDataCodewords(spec);
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Mode indicator: Byte mode = 0100
  pushBits(0b0100, 4);
  pushBits(utf8.length, spec.version <= 9 ? 8 : 16);
  for (let i = 0; i < utf8.length; i++) {
    pushBits(utf8[i], 8);
  }

  // Terminator (up to 4 zero bits)
  const capBits = capacity * 8;
  const termLen = Math.min(4, capBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);

  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(capacity);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let b = 0; b < 8; b++) {
      byte = (byte << 1) | bits[i + b];
    }
    data[idx++] = byte;
  }

  // Pad codewords 0xEC, 0x11 alternating
  const pads = [0xec, 0x11];
  let p = 0;
  while (idx < capacity) {
    data[idx++] = pads[p++ & 1];
  }

  // Split into RS blocks & interleave
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (const grp of spec.blocks) {
    for (let c = 0; c < grp.count; c++) {
      const slice = data.subarray(offset, offset + grp.dataCodewords);
      offset += grp.dataCodewords;
      dataBlocks.push(slice);
      ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
    }
  }

  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  const out = new Uint8Array(spec.totalCodewords);
  let outIdx = 0;

  for (let col = 0; col < maxDataLen; col++) {
    for (const blk of dataBlocks) {
      if (col < blk.length) out[outIdx++] = blk[col];
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (const ec of ecBlocks) {
      out[outIdx++] = ec[col];
    }
  }

  return out;
}

function bchFormatBits(ecLevelBits: number, mask: number): number {
  const data = (ecLevelBits << 3) | mask;
  let rem = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) {
      rem ^= poly << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) {
      rem ^= poly << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(grid: boolean[][]): number {
  const n = grid.length;
  let score = 0;

  // Rule 1: 5+ consecutive same-color modules in rows/cols
  for (let r = 0; r < n; r++) {
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c] === grid[r][c - 1]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === grid[r - 1][c]) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (grid[r][c + 1] === v && grid[r + 1][c] === v && grid[r + 1][c + 1] === v) {
        score += 3;
      }
    }
  }

  // Rule 3: Finder-like patterns 10111010000 or 00001011101
  const matchPattern = (arr: boolean[]) => {
    let hits = 0;
    for (let i = 0; i <= arr.length - 11; i++) {
      const p1 =
        arr[i] && !arr[i + 1] && arr[i + 2] && arr[i + 3] && arr[i + 4] && !arr[i + 5] && arr[i + 6] &&
        !arr[i + 7] && !arr[i + 8] && !arr[i + 9] && !arr[i + 10];
      const p2 =
        !arr[i] && !arr[i + 1] && !arr[i + 2] && !arr[i + 3] &&
        arr[i + 4] && !arr[i + 5] && arr[i + 6] && arr[i + 7] && arr[i + 8] && !arr[i + 9] && arr[i + 10];
      if (p1 || p2) hits++;
    }
    return hits * 40;
  };
  for (let r = 0; r < n; r++) score += matchPattern(grid[r]);
  for (let c = 0; c < n; c++) {
    const col: boolean[] = [];
    for (let r = 0; r < n; r++) col.push(grid[r][c]);
    score += matchPattern(col);
  }

  // Rule 4: Dark/light balance
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (grid[r][c]) dark++;
    }
  }
  const pct = (dark * 100) / (n * n);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  score += k * 10;

  return score;
}

export interface QrMatrix {
  version: number;
  size: number;
  modules: boolean[][];
}

export function generateQrMatrix(text: string): QrMatrix {
  const utf8 = new TextEncoder().encode(text);
  const spec = selectVersion(utf8.length);
  const size = 17 + 4 * spec.version;
  const codewords = buildCodewords(utf8, spec);

  const isFunc = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const base = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFunc = (r: number, c: number, val: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      base[r][c] = val;
      isFunc[r][c] = true;
    }
  };

  // Finder patterns + separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inCenter));
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = spec.alignment;
  for (const cr of centers) {
    for (const cc of centers) {
      // Skip if overlapping any of the 3 finder patterns
      const overlapsTL = cr <= 8 && cc <= 8;
      const overlapsTR = cr <= 8 && cc >= size - 9;
      const overlapsBL = cr >= size - 9 && cc <= 8;
      if (overlapsTL || overlapsTR || overlapsBL) continue;

      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(cr + dr, cc + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info areas + mandatory dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i++) {
    setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true); // Dark module

  // Version info for version >= 7
  if (spec.version >= 7) {
    const vBits = bchVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place data bits in upward/downward 2-column zig-zag
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // Skip vertical timing column
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (!isFunc[r][c]) {
          let bit = false;
          if (bitIndex < totalBits) {
            const byte = codewords[bitIndex >>> 3];
            bit = ((byte >>> (7 - (bitIndex & 7))) & 1) === 1;
            bitIndex++;
          }
          base[r][c] = bit;
        }
      }
    }
    upward = !upward;
  }

  // Evaluate all 8 masks and select the lowest penalty score
  // Error Correction Level M format indicator bits = 00
  const EC_LEVEL_M_BITS = 0b00;
  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid: boolean[][] = base;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map((row) => row.slice());
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r][c] && maskBit(mask, r, c)) {
          candidate[r][c] = !candidate[r][c];
        }
      }
    }

    // Write format info bits (bit 14 is MSB -> written first around top-left)
    const fmt = bchFormatBits(EC_LEVEL_M_BITS, mask);
    const fmtBit = (i: number) => ((fmt >>> i) & 1) === 1;

    // Top-left vertical (bits 0..5 at r=0..5, bit 6 at r=7, bit 7 at r=8)
    for (let i = 0; i <= 5; i++) candidate[i][8] = fmtBit(i);
    candidate[7][8] = fmtBit(6);
    candidate[8][8] = fmtBit(7);
    candidate[8][7] = fmtBit(8);
    for (let i = 9; i <= 14; i++) candidate[8][14 - i] = fmtBit(i);

    // Bottom-left vertical (bits 14..8 at r=size-7..size-1) & Top-right horizontal (bits 7..0 at c=size-8..size-1)
    for (let i = 0; i < 8; i++) candidate[8][size - 1 - i] = fmtBit(i);
    for (let i = 0; i < 7; i++) candidate[size - 1 - i][8] = fmtBit(14 - i);

    const score = penaltyScore(candidate);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestGrid = candidate;
    }
  }

  void bestMask;
  return { version: spec.version, size, modules: bestGrid };
}

/**
 * Generates a single-path crisp SVG string for the QR matrix with 4-module quiet zone.
 */
export function generateQrSvgPath(matrix: QrMatrix, quietZone = 4): {
  viewBoxSize: number;
  pathD: string;
} {
  const { size, modules } = matrix;
  const viewBoxSize = size + quietZone * 2;
  const parts: string[] = [];

  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r][c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < size && modules[r][c]) c++;
      const runWidth = c - start;
      parts.push(`M${start + quietZone} ${r + quietZone}h${runWidth}v1h-${runWidth}z`);
    }
  }

  return { viewBoxSize, pathD: parts.join('') };
}
