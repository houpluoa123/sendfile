import test from 'node:test';
import assert from 'node:assert/strict';
import { generateQrMatrix, generateQrSvgPath } from './qrcode';

test('generateQrMatrix produces valid QR matrix with finder patterns and dark module', () => {
  const url = 'https://sendfile.example.com/?code=123456789012';
  const qr = generateQrMatrix(url);

  assert.ok(qr.version >= 2 && qr.version <= 10);
  assert.equal(qr.size, 17 + 4 * qr.version);
  assert.equal(qr.modules.length, qr.size);
  assert.equal(qr.modules[0].length, qr.size);

  // Check top-left 7x7 finder pattern outer border & center
  for (let i = 0; i < 7; i++) {
    assert.equal(qr.modules[0][i], true);
    assert.equal(qr.modules[6][i], true);
    assert.equal(qr.modules[i][0], true);
    assert.equal(qr.modules[i][6], true);
  }
  assert.equal(qr.modules[3][3], true);
  assert.equal(qr.modules[1][1], false);

  // Check mandatory dark module at (size - 8, 8)
  assert.equal(qr.modules[qr.size - 8][8], true);
});

test('generateQrMatrix handles long deployment URLs up to Version 10', () => {
  const longUrl =
    'https://ais-pre-ycyqski6u7mpjmdfrrgbet-914176156127.asia-east1.run.app/?code=987654321098';
  const qr = generateQrMatrix(longUrl);
  assert.ok(qr.version >= 4 && qr.version <= 10);

  const svg = generateQrSvgPath(qr, 4);
  assert.equal(svg.viewBoxSize, qr.size + 8);
  assert.ok(svg.pathD.startsWith('M'));
  assert.ok(svg.pathD.length > 200);
});
