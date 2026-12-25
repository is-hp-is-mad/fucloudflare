// For the tests (worker.test.mjs, scripts/ui/shots-auth.mjs): a phone's camera.
import assert from "node:assert/strict";

// The text in a code's picture, read back from it (error correction M): the
// format says the mask, the data comes off in the standard's order. Written
// from the reading side, so it shares nothing with the encoder.
export function readQr(svg) {
  const size = Number(/viewBox="0 0 (\d+)/.exec(svg)[1]);
  const n = size - 8;
  const m = Array.from({ length: n }, () => new Array(n).fill(0));
  for (const [, x, y, w] of /fill="#000" d="([^"]+)"/.exec(svg)[1].matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    for (let i = 0; i < Number(w); i++) m[Number(y) - 4][Number(x) - 4 + i] = 1;
  }
  const v = (n - 17) / 4;
  let fmt = 0;
  for (const [r, c] of [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]]) fmt = (fmt << 1) | m[r][c];
  fmt ^= 0x5412;
  assert.equal(fmt >> 13, 0, "error correction M");
  const mask = (fmt >> 10) & 7;
  const flip = [(r, c) => !((r + c) % 2), (r) => !(r % 2), (r, c) => !(c % 3), (r, c) => !((r + c) % 3), (r, c) => !((Math.floor(r / 2) + Math.floor(c / 3)) % 2),
    (r, c) => !((r * c) % 2 + (r * c) % 3), (r, c) => !(((r * c) % 2 + (r * c) % 3) % 2), (r, c) => !(((r + c) % 2 + (r * c) % 3) % 2)][mask];
  const centre = v === 1 ? [] : [6, 4 * v + 10];
  const taken = (r, c) => r === 6 || c === 6 || (r < 9 && c < 9) || (r < 9 && c > n - 9) || (r > n - 9 && c < 9)
    || centre.some((a) => centre.some((b) => !(a === 6 && b === 6) && !(a === 6 && b > 6) && !(b === 6 && a > 6) && Math.abs(r - a) < 3 && Math.abs(c - b) < 3));
  assert.ok(v < 7, "versions this reader knows");
  let bits = "";
  for (let right = n - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right--;
    for (let i = 0; i < n; i++) for (const c of [right, right - 1]) {
      const r = up ? n - 1 - i : i;
      if (!taken(r, c)) bits += m[r][c] ^ (flip(r, c) ? 1 : 0);
    }
  }
  const words = bits.match(/.{8}/g).map((b) => parseInt(b, 2));
  const [k, d] = [null, [1, 16], [1, 28], [1, 44], [2, 32], [2, 43], [4, 27]][v];
  let data = "";
  for (let b = 0; b < k; b++) for (let i = 0; i < d; i++) data += words[i * k + b].toString(2).padStart(8, "0");
  assert.equal(data.slice(0, 4), "0100", "bytes");
  const len = parseInt(data.slice(4, 12), 2);
  return Buffer.from(data.slice(12, 12 + len * 8).match(/.{8}/g).map((b) => parseInt(b, 2))).toString();
}
