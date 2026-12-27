// Beside the machine (vm.rs), where speed counts: nothing here is of the
// ticket. In the way of ../challenge-stage.js: `$name` gets a new name and
// `@"text"` goes into an encoded table in every script, and the parts
// between the marks come in another order.
/*<<*/
// proof of work: the first n from 0 on for which sha256(text + n) begins with `bits` zero bits
function $nat_work($text, $bits, $done) {
  var $K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  var $X = new $W[@"Uint32Array"](64), $H = new $W[@"Int32Array"](8), $Wd = new $W[@"Uint32Array"](32), $head = new $W[@"Uint32Array"](16);
  function $block($H, $Wd, $off) {
    var $i;
    for ($i = 0; $i < 16; $i++) $X[$i] = $Wd[$off + $i];
    for ($i = 16; $i < 64; $i++) {
      var $p = $X[$i - 15], $q = $X[$i - 2];
      $X[$i] = ($X[$i - 16] + (($p >>> 7 | $p << 25) ^ ($p >>> 18 | $p << 14) ^ ($p >>> 3)) + $X[$i - 7] + (($q >>> 17 | $q << 15) ^ ($q >>> 19 | $q << 13) ^ ($q >>> 10))) | 0;
    }
    var $a = $H[0], $b = $H[1], $c = $H[2], $d = $H[3], $e = $H[4], $f = $H[5], $g = $H[6], $h = $H[7];
    for ($i = 0; $i < 64; $i++) {
      var $t1 = ($h + (($e >>> 6 | $e << 26) ^ ($e >>> 11 | $e << 21) ^ ($e >>> 25 | $e << 7)) + (($e & $f) ^ (~$e & $g)) + $K[$i] + $X[$i]) | 0;
      var $t2 = ((($a >>> 2 | $a << 30) ^ ($a >>> 13 | $a << 19) ^ ($a >>> 22 | $a << 10)) + (($a & $b) ^ ($a & $c) ^ ($b & $c))) | 0;
      $h = $g; $g = $f; $f = $e; $e = ($d + $t1) | 0; $d = $c; $c = $b; $b = $a; $a = ($t1 + $t2) | 0;
    }
    $H[0] = ($H[0] + $a) | 0; $H[1] = ($H[1] + $b) | 0; $H[2] = ($H[2] + $c) | 0; $H[3] = ($H[3] + $d) | 0;
    $H[4] = ($H[4] + $e) | 0; $H[5] = ($H[5] + $f) | 0; $H[6] = ($H[6] + $g) | 0; $H[7] = ($H[7] + $h) | 0;
  }
  // the text's whole blocks are hashed once
  var $pre = new $W[@"TextEncoder"]()[@"encode"]($text), $full = $pre[@"length"] & ~63, $i, $j;
  var $mid = new $W[@"Int32Array"]([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]), $tail = $pre[@"subarray"]($full);
  for ($i = 0; $i < $full; $i += 64) {
    for ($j = 0; $j < 16; $j++) $head[$j] = ($pre[$i + 4 * $j] << 24 | $pre[$i + 4 * $j + 1] << 16 | $pre[$i + 4 * $j + 2] << 8 | $pre[$i + 4 * $j + 3]) >>> 0;
    $block($mid, $head, 0);
  }
  function $zeros($n) {
    var $s = $W[@"String"]($n), $l = $tail[@"length"] + $s[@"length"], $w = $l + 9 > 64 ? 32 : 16, $k, $m, $z, $sum = 0;
    for ($k = 0; $k < 32; $k++) $Wd[$k] = 0;
    for ($k = 0; $k < $tail[@"length"]; $k++) $Wd[$k >> 2] |= $tail[$k] << (24 - ($k & 3) * 8);
    for ($m = 0; $m < $s[@"length"]; $m++, $k++) $Wd[$k >> 2] |= $s[@"charCodeAt"]($m) << (24 - ($k & 3) * 8);
    $Wd[$k >> 2] |= 128 << (24 - ($k & 3) * 8);
    $Wd[$w - 1] = ($full + $l) * 8;
    $H[@"set"]($mid);
    $block($H, $Wd, 0);
    if ($w === 32) $block($H, $Wd, 16);
    for ($k = 0; $k < 8; $k++) { $z = $W[@"Math"][@"clz32"]($H[$k]); $sum += $z; if ($z < 32) break; }
    return $sum;
  }
  var $n = 0, $P = $W[@"performance"], $st = $P[@"now"]();
  (function $step() {
    // (a tab in the background may only run once a second: it works longer each time)
    var $u = $P[@"now"]() + ($W[@"document"][@"hidden"] ? 400 : 40);
    while ($P[@"now"]() < $u) {
      for (var $k = 0; $k < 1024; $k++, $n++) if ($zeros($n) >= $bits) { $done($n, $P[@"now"]() - $st); return; }
    }
    $W[@"setTimeout"]($step, 0);
  })();
}
/*--*/
// what a picture or a sound comes as: bytes under a key the first questions come to
function $data($key) {
  var $r = $W[@"atob"](#data), $u = new $W[@"Uint8Array"]($r.length), $i, $k = $key | 1;
  for ($i = 0; $i < $r.length; $i++) {
    if (($i & 3) === 0) { $k ^= $k << 13; $k ^= $k >>> 17; $k ^= $k << 5; }
    $u[$i] = $r.charCodeAt($i) ^ ($k >>> (($i & 3) * 8) & 255);
  }
  return $u;
}
/*--*/
// frames of one bit for each dot, shown forwards and backwards in turn; the answer stops them
function $nat_show($canvas, $key) {
  var $d = $data($key), $w = #wide, $h = #high, $size = $w * $h / 8, $n = $d.length / $size, $f = 0, $by = 1, $x, $img, $i, $on = true;
  $canvas[@"width"] = $w; $canvas[@"height"] = $h;
  $x = $canvas[@"getContext"](@"2d"); $img = $x[@"createImageData"]($w, $h);
  function $draw() {
    if (!$on) return;
    for ($i = 0; $i < $w * $h; $i++) {
      var $v = $d[$f * $size + ($i >> 3)] >> (7 - ($i & 7)) & 1;
      $img[@"data"][4 * $i] = $v ? 216 : 104; $img[@"data"][4 * $i + 1] = $v ? 212 : 100; $img[@"data"][4 * $i + 2] = $v ? 200 : 92; $img[@"data"][4 * $i + 3] = 255;
    }
    $x[@"putImageData"]($img, 0, 0);
    if ($f + $by < 0 || $f + $by >= $n) $by = -$by;
    $f += $by;
    $W[@"setTimeout"]($draw, 62);
  }
  $draw();
  return function () { $on = false; };
}
/*--*/
// a sound of 8000 bytes a second, each played three times (some browsers refuse so low a rate)
function $nat_play($key) {
  var $d = $data($key), $A = $W[@"AudioContext"] || $W[@"webkitAudioContext"], $a = new $A(), $b = $a[@"createBuffer"](1, $d.length * 3, 24000), $c = $b[@"getChannelData"](0), $s = $a[@"createBufferSource"](), $i;
  for ($i = 0; $i < $c.length; $i++) $c[$i] = ($d[$i / 3 | 0] - 128) / 128;
  $s[@"buffer"] = $b; $s[@"connect"]($a[@"destination"]); $s[@"start"]();
  return function () { try { $a[@"close"](); } catch ($e) {} };
}
/*>>*/
