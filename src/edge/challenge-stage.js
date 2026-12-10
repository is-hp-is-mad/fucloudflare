// The human check's stage script: the template every ticket's own script is
// made from (see poly.rs). What this file says is not what a browser gets:
// - `$name` is a name, given a new one in every script;
// - `@"text"` is a string, kept in a table encoded anew in every script;
// - `#{slot}` is code made for the ticket (its puzzles, its cipher, how and
//   where it answers, the order of its steps);
// - `#k{name}` is a field of the answer, under a name of the ticket's own;
// - a hexadecimal number is written as some other sum in every script;
// - the function declarations between the shuffle marks come in another
//   order every time, with decoys among them.
// Plain JavaScript string literals and regular expression literals are not
// used here: every string goes through the table.
(function () {
#{table}
var $W = this;
#{prelude}
var $D = $W[@"document"], $N = $W[@"navigator"], $P = $W[@"performance"], $M = $W[@"Math"], $J = $W[@"JSON"];
var $t0 = $now();
var $eM = 0, $eD = 0, $eLx = -1, $eLy = -1, $eF = 0, $eK = 0, $eT = 0, $eS = 0, $eTu = 0, $ePx = 0, $ePy = 0;
var $K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
var $X = new $W[@"Uint32Array"](64);
var $sol = 0, $solMs = 0, $sig = null, $pz = null, $hk = null, $ui = null, $shown = 0, $prT = 0, $prU = 0, $prC = false, $busy = false;
/*<<*/
function $now() { return $P[@"now"](); }
/*--*/
// what a person leaves behind: pointer movement, touches, keys, scrolling
function $moved($e) {
  if (!$e[@"isTrusted"]) return;
  var $cx = $e[@"clientX"], $cy = $e[@"clientY"];
  // a move that goes nowhere (some browsers send them as the page changes under a still pointer) is no move
  if ($cx === $eLx && $cy === $eLy) return;
  $eM++;
  if (!$eF) $eF = $now() - $t0;
  if ($eLx >= 0) {
    var $dx = $cx - $eLx, $dy = $cy - $eLy, $hy = $M[@"hypot"];
    $eD += $hy($dx, $dy);
    // a hand never moves along a ruler: count the bends
    if ($M[@"abs"]($dx * $ePy - $dy * $ePx) > 0.5 * $hy($dx, $dy) * $hy($ePx, $ePy) * 0.05) $eTu++;
    $ePx = $dx; $ePy = $dy;
  }
  $eLx = $cx; $eLy = $cy;
}
/*--*/
function $events() {
  var $o = {};
  $o[#k{moves}] = $eM; $o[#k{dist}] = $M[@"round"]($eD); $o[#k{first}] = $M[@"round"]($eF); $o[#k{keys}] = $eK; $o[#k{touch}] = $eT;
  $o[#k{scroll}] = $eS; $o[#k{age}] = $M[@"round"]($now() - $t0); $o[#k{lin}] = $eM > 12 && $eTu === 0;
  return $o;
}
/*--*/
// proof of work: sha256(ticket ":" n) with the ticket's number of leading zero bits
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
/*--*/
function $zeros($H) {
  var $n = 0;
  for (var $i = 0; $i < 8; $i++) { var $z = $M[@"clz32"]($H[$i]); $n += $z; if ($z < 32) break; }
  return $n;
}
/*--*/
// sha256(prefix + digits(n)) with the prefix's whole blocks hashed once
function $hasher($text) {
  var $pre = new $W[@"TextEncoder"]()[@"encode"]($text), $full = $pre[@"length"] & ~63, $i, $j;
  var $mid = new $W[@"Int32Array"]([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  var $Wd = new $W[@"Uint32Array"](32), $H = new $W[@"Int32Array"](8), $tail = $pre[@"subarray"]($full), $head = new $W[@"Uint32Array"](16);
  for ($i = 0; $i < $full; $i += 64) {
    for ($j = 0; $j < 16; $j++) $head[$j] = ($pre[$i + 4 * $j] << 24 | $pre[$i + 4 * $j + 1] << 16 | $pre[$i + 4 * $j + 2] << 8 | $pre[$i + 4 * $j + 3]) >>> 0;
    $block($mid, $head, 0);
  }
  return function ($n) {
    var $s = $W[@"String"]($n), $l = $tail[@"length"] + $s[@"length"], $w = $l + 9 > 64 ? 32 : 16, $k, $m;
    for ($k = 0; $k < 32; $k++) $Wd[$k] = 0;
    for ($k = 0; $k < $tail[@"length"]; $k++) $Wd[$k >> 2] |= $tail[$k] << (24 - ($k & 3) * 8);
    for ($m = 0; $m < $s[@"length"]; $m++, $k++) $Wd[$k >> 2] |= $s[@"charCodeAt"]($m) << (24 - ($k & 3) * 8);
    $Wd[$k >> 2] |= 128 << (24 - ($k & 3) * 8);
    $Wd[$w - 1] = ($full + $l) * 8;
    $H[@"set"]($mid);
    $block($H, $Wd, 0);
    if ($w === 32) $block($H, $Wd, 16);
    return $H;
  };
}
/*--*/
function $work($done) {
  var $h = $hasher(#{sealed} + @":"), $n = 0, $st = $now();
  (function $step() {
    var $u = $now() + 40;
    while ($now() < $u) {
      for (var $k = 0; $k < 1024; $k++, $n++) if ($zeros($h($n)) >= #{bits}) { $done($n, $now() - $st); return; }
    }
    $W[@"setTimeout"]($step, 0);
  })();
}
/*--*/
function $native($f) {
  try {
    return typeof $f === @"function" && new $W[@"RegExp"](@"\\{\\s*\\[native code\\]\\s*\\}\\s*$")[@"test"]($W[@"Function"][@"prototype"][@"toString"][@"call"]($f));
  } catch ($e) { return false; }
}
/*--*/
// the environment, the way automation gives itself away
function $environment() {
  var $n = $N, $s = {};
  function $g($k, $f) { try { $s[$k] = $f(); } catch ($e) { $s[$k] = null; } }
  $g(#k{wd}, function () { return $n[@"webdriver"] === true; });
  $g(#k{auto}, function () {
    var $found = [], $names = [@"__playwright__binding__", @"__pwInitScripts", @"_phantom", @"callPhantom", @"__nightmare", @"domAutomation",
      @"domAutomationController", @"_selenium", @"__selenium_unwrapped", @"__webdriver_evaluate", @"__driver_evaluate", @"__webdriver_script_fn",
      @"__fxdriver_unwrapped", @"_Selenium_IDE_Recorder", @"__lastWatirAlert", @"Cypress", @"__puppeteer_evaluation_script__"];
    for (var $i = 0; $i < $names[@"length"]; $i++) if ($names[$i] in $W) $found[@"push"]($names[$i]);
    var $O = $W[@"Object"], $keys = $O[@"getOwnPropertyNames"]($W)[@"concat"]($O[@"getOwnPropertyNames"]($D)), $re = new $W[@"RegExp"](@"^\\$?cdc_|^\\$wdc_|^__webdriver", @"i");
    for (var $j = 0; $j < $keys[@"length"]; $j++) if ($re[@"test"]($keys[$j])) $found[@"push"]($keys[$j]);
    return $found[@"slice"](0, 8);
  });
  $g(#k{ua}, function () { return $n[@"userAgent"]; });
  $g(#k{uad}, function () {
    var $u = $n[@"userAgentData"], $o;
    if (!$u) return null;
    $o = {};
    $o[#k{m}] = !!$u[@"mobile"]; $o[#k{p}] = $u[@"platform"] || @"";
    $o[#k{b}] = ($u[@"brands"] || [])[@"map"](function ($x) { return $x[@"brand"]; })[@"slice"](0, 4);
    return $o;
  });
  $g(#k{langs}, function () { return ($n[@"languages"] || [])[@"length"]; });
  $g(#k{plug}, function () { return $n[@"plugins"] ? $n[@"plugins"][@"length"] : -1; });
  $g(#k{hc}, function () { return $n[@"hardwareConcurrency"] || 0; });
  $g(#k{scr}, function () { var $c = $W[@"screen"]; return [$c[@"width"], $c[@"height"], $c[@"availWidth"], $c[@"availHeight"], $c[@"colorDepth"]]; });
  $g(#k{win}, function () { return [$W[@"innerWidth"], $W[@"innerHeight"], $W[@"outerWidth"], $W[@"outerHeight"]]; });
  $g(#k{tz}, function () { return $W[@"Intl"][@"DateTimeFormat"]()[@"resolvedOptions"]()[@"timeZone"] || @""; });
  $g(#k{touch}, function () { return $n[@"maxTouchPoints"] || 0; });
  $g(#k{chrome}, function () { var $c = $W[@"chrome"]; return typeof $c === @"object" && $c !== null; });
  $g(#k{own}, function () { return $W[@"Object"][@"getOwnPropertyNames"]($n)[@"length"]; });
  $g(#k{wdp}, function () { var $d = $W[@"Object"][@"getOwnPropertyDescriptor"]($W[@"Navigator"][@"prototype"], @"webdriver"); return $d ? $native($d[@"get"]) : null; });
  $g(#k{nat}, function () {
    var $pr = @"prototype", $pm = $n[@"permissions"], $lg = $n[@"__lookupGetter__"];
    var $list = [$W[@"Function"][$pr][@"toString"], $W[@"HTMLCanvasElement"][$pr][@"toDataURL"], $pm && $pm[@"query"],
      $W[@"Element"][$pr][@"getBoundingClientRect"], $W[@"Date"][$pr][@"getTimezoneOffset"], $lg && $W[@"Navigator"][$pr][@"__lookupGetter__"](@"languages")];
    var $bad = 0;
    for (var $i = 0; $i < $list[@"length"]; $i++) if ($list[$i] && !$native($list[$i])) $bad++;
    return $bad;
  });
  $g(#k{gl}, function () {
    var $c = $D[@"createElement"](@"canvas"), $x = $c[@"getContext"](@"webgl") || $c[@"getContext"](@"experimental-webgl");
    if (!$x) return @"";
    var $e = $x[@"getExtension"](@"WEBGL_debug_renderer_info");
    return $e ? $x[@"getParameter"]($e[@"UNMASKED_VENDOR_WEBGL"]) + @" / " + $x[@"getParameter"]($e[@"UNMASKED_RENDERER_WEBGL"]) : $W[@"String"]($x[@"getParameter"]($x[@"RENDERER"]));
  });
  $g(#k{cdp}, function () {
    // a debugger protocol client (what drives headless browsers) asks for the stack of what is logged
    var $hit = false, $e = new $W[@"Error"](@""), $desc = {};
    $desc[@"configurable"] = true;
    $desc[@"get"] = function () { $hit = true; return @""; };
    $W[@"Object"][@"defineProperty"]($e, @"stack", $desc);
    $W[@"console"][@"debug"]($e);
    return $hit;
  });
  $g(#k{notif}, function () { var $c = $W[@"Notification"]; return typeof $c === @"undefined" ? null : $c[@"permission"]; });
  // which engine runs this, whatever the User-Agent says: how it words an error, how it prints a native function
  $g(#k{eng}, function () {
    var $z = null;
    try { $z[@"f"](); } catch ($e) {
      var $m = $W[@"String"]($e && $e[@"message"]), $R = $W[@"RegExp"];
      return new $R(@"Cannot read propert")[@"test"]($m) ? @"v8" : new $R(@"null is not an object")[@"test"]($m) ? @"jsc" : new $R(@"null has no properties|is null")[@"test"]($m) ? @"sm" : @"";
    }
    return @"";
  });
  $g(#k{evl}, function () { return $W[@"eval"][@"toString"]()[@"length"]; });
  $g(#k{plat}, function () { return $n[@"platform"] || @""; });
  $g(#k{l0}, function () { return $n[@"language"] || @""; });
  $g(#k{dpr}, function () { return $W[@"devicePixelRatio"] || 0; });
  $g(#k{mem}, function () { return $n[@"deviceMemory"] || 0; });
  $g(#k{cnv}, function () {
    // the same drawing twice: anti-detect browsers add noise, so the two differ
    function $draw() {
      var $c = $D[@"createElement"](@"canvas"); $c[@"width"] = 220; $c[@"height"] = 40;
      var $x = $c[@"getContext"](@"2d"); if (!$x) return @"";
      var $gr = $x[@"createLinearGradient"](0, 0, 220, 0); $gr[@"addColorStop"](0, @"#c46849"); $gr[@"addColorStop"](1, @"#2f7a52");
      $x[@"fillStyle"] = $gr; $x[@"fillRect"](0, 0, 220, 40); $x[@"fillStyle"] = @"#111"; $x[@"font"] = @"16px Arial"; $x[@"fillText"](@"fucf 人机 😀 Wj", 6, 26);
      return $c[@"toDataURL"]();
    }
    var $a = $draw();
    return $a === @"" ? null : $a === $draw();
  });
  $g(#k{ifr}, function () {
    // a fresh frame's navigator: spoofing scripts tend to patch only the top window
    if (!$D[@"body"]) return null;
    var $f = $D[@"createElement"](@"iframe");
    $f[@"style"][@"display"] = @"none"; $f[@"setAttribute"](@"aria-hidden", @"true");
    $D[@"body"][@"appendChild"]($f);
    try {
      var $w = $f[@"contentWindow"];
      $s[#k{ifwd}] = $w[@"navigator"][@"webdriver"] === true;
      return $w[@"navigator"][@"userAgent"];
    } finally { $f[@"remove"](); }
  });
  return $s;
}
/*--*/
// what takes a moment: a worker's view of the browser, the media devices it has
function $extras($s, $next) {
  var $left = 2, $over = false;
  function $one() { if (--$left === 0 && !$over) { $over = true; $next(); } }
  $W[@"setTimeout"](function () { if (!$over) { $over = true; $next(); } }, 800);
  try {
    var $U = $W[@"URL"], $bl = {};
    $bl[@"type"] = @"text/javascript";
    var $url = $U[@"createObjectURL"](new $W[@"Blob"]([@"var n=navigator;postMessage(JSON.stringify([n.userAgent,n.hardwareConcurrency||0,n.platform||'',(n.languages||[]).length,n.webdriver===true]))"], $bl));
    var $wk = new $W[@"Worker"]($url);
    $wk[@"onmessage"] = function ($e) {
      try {
        var $a = $J[@"parse"]($W[@"String"]($e[@"data"])), $o = {};
        $o[#k{ua}] = $a[0]; $o[#k{hc}] = $a[1]; $o[#k{plat}] = $a[2]; $o[#k{langs}] = $a[3]; $o[#k{wd}] = $a[4];
        $s[#k{wk}] = $o;
      } catch ($x) {}
      $wk[@"terminate"](); $U[@"revokeObjectURL"]($url); $one();
    };
    $wk[@"onerror"] = function () { $one(); };
  } catch ($e) { $one(); }
  try {
    $N[@"mediaDevices"][@"enumerateDevices"]()[@"then"](function ($d) { $s[#k{dev}] = $d[@"length"]; $one(); }, $one);
  } catch ($e) { $one(); }
}
/*--*/
// headless browsers deny notifications while claiming that they would ask
function $permissions($s, $next) {
  try {
    var $q = {};
    $q[@"name"] = @"notifications";
    $N[@"permissions"][@"query"]($q)[@"then"](function ($p) { $s[#k{perm}] = $p[@"state"]; $next(); }, function () { $next(); });
  } catch ($e) { $next(); }
}
/*--*/
function $collect($next) {
  var $s = $environment();
  $permissions($s, function () { $extras($s, function () { $next($s); }); });
}
/*--*/
// the press behind a click: how long the button was held, and whether it landed on the exact centre
// of what it hit (where automation clicks); a click from the keyboard or a screen reader has no press
function $watchPress($el) {
  $el[@"addEventListener"](@"pointerdown", function ($e) {
    if (!$e[@"isTrusted"]) return;
    $prT = $now(); $prU = 0;
    var $t = $e[@"target"], $r = $t && $t[@"getBoundingClientRect"] ? $t[@"getBoundingClientRect"]() : null, $ab = $M[@"abs"];
    $prC = !!$r && $r[@"width"] > 4 && $r[@"height"] > 4 && $ab($e[@"clientX"] - ($r[@"left"] + $r[@"width"] / 2)) < 0.5 && $ab($e[@"clientY"] - ($r[@"top"] + $r[@"height"] / 2)) < 0.5;
  }, true);
  $el[@"addEventListener"](@"pointerup", function ($e) { if ($e[@"isTrusted"] && $prT) $prU = $now(); }, true);
}
/*--*/
function $clickOf($e) {
  var $t = $now(), $pressed = $prT && $prU && $t - $prT < 3000, $o = {};
  $o[#k{trusted}] = $e[@"isTrusted"]; $o[#k{dt}] = $M[@"round"]($t - $shown); $o[#k{detail}] = $e[@"detail"]; $o[#k{pt}] = $e[@"pointerType"] || @"";
  $o[#k{x}] = $M[@"round"]($e[@"offsetX"] || 0); $o[#k{y}] = $M[@"round"]($e[@"offsetY"] || 0);
  $o[#k{hold}] = $pressed ? $M[@"round"]($prU - $prT) : -1; $o[#k{ctr}] = $pressed ? $prC : false;
  return $o;
}
/*--*/
// the ticket's puzzles run in a blank frame of their own, so that the site's style sheets and zoom cannot change them
function $frame($run) {
  var $f = null, $d = $D, $r = null, $h = null, $res = null, $imp = @"!important;";
  var $host = $D[@"body"] || $D[@"documentElement"];
  try {
    $f = $D[@"createElement"](@"iframe");
    $f[@"setAttribute"](@"aria-hidden", @"true"); $f[@"tabIndex"] = -1;
    $f[@"style"][@"cssText"] = @"position:absolute" + $imp + @"left:-10000px" + $imp + @"top:0" + $imp + @"width:400px" + $imp + @"height:200px" + $imp + @"border:0" + $imp + @"visibility:hidden" + $imp + @"display:block" + $imp;
    $host[@"appendChild"]($f);
    $d = $f[@"contentDocument"];
    $r = $d && ($d[@"body"] || $d[@"documentElement"]);
  } catch ($e) { $r = null; }
  if (!$r) {
    // no frame (or none that can be reached): a box of our own on the page, out of the site's style sheets' reach
    $d = $D;
    $h = $D[@"createElement"](@"fcf-probe");
    $h[@"style"][@"cssText"] = @"position:absolute" + $imp + @"left:-10000px" + $imp + @"top:0" + $imp + @"visibility:hidden" + $imp + @"display:block" + $imp;
    $host[@"appendChild"]($h);
    var $mo = {};
    $mo[@"mode"] = @"closed";
    $r = $h[@"attachShadow"] ? $h[@"attachShadow"]($mo) : $h;
  }
  try { $res = $run($d, $r); } catch ($e) { $res = null; }
  $rm($f); $rm($h);
  return $res;
}
/*--*/
function $mk($d, $p, $css) {
  var $e = $d[@"createElement"](@"div");
  $e[@"style"][@"cssText"] = @"display:block;margin:0;padding:0;border:0 solid;box-sizing:content-box;float:none;position:static;min-width:0;max-width:none;zoom:1;" + $css;
  $p[@"appendChild"]($e);
  return $e;
}
/*--*/
function $wd($e) { return $M[@"round"]($e[@"getBoundingClientRect"]()[@"width"]); }
/*--*/
function $rm($e) { if ($e && $e[@"parentNode"]) $e[@"parentNode"][@"removeChild"]($e); }
/*--*/
function $fnv($t) {
  var $h = 0x811c9dc5;
  for (var $i = 0; $i < $t[@"length"]; $i++) { $h ^= $t[@"charCodeAt"]($i); $h = $M[@"imul"]($h, 0x01000193); }
  return $h >>> 0;
}
/*--*/
function $Z($d, $r) {
  var $o = [], $x, $y, $z, $i, $s, $p, $c;
  #{puzzles}
  return $o;
}
/*--*/
function $F($h) {
  #{mix}
  return $h;
}
/*--*/
function $key($v) {
  var $h = #{k0};
  for (var $i = 0; $i < $v[@"length"]; $i++) $h = $F(($h ^ $v[$i]) >>> 0);
  return $h;
}
/*--*/
function $seal($obj, $h) {
  var $b = new $W[@"TextEncoder"]()[@"encode"]($J[@"stringify"]($obj)), $out = @"", $w = 0, $fc = $W[@"String"][@"fromCharCode"];
  for (var $i = 0; $i < $b[@"length"]; $i++) {
    if (($i & 3) === 0) $w = $F(($h + $M[@"imul"](($i >>> 2) + 1, #{g})) >>> 0);
    $out += $fc($b[$i] ^ (($w >>> (($i & 3) * 8)) & 255));
  }
  return $W[@"btoa"]($out);
}
/*--*/
function $report($mode, $clk) {
  var $o = {};
  $o[#k{n}] = $sol; $o[#k{m}] = $mode; $o[#k{ms}] = $M[@"round"]($solMs); $o[#k{s}] = $sig;
  $o[#k{c}] = $mode === @"click" ? $clk : null; $o[#k{ev}] = $events(); $o[#k{mg}] = #{magic};
  return $o;
}
/*--*/
function $send($b, $then) {
  var $x = new $W[@"XMLHttpRequest"]();
  $x[@"open"](@"POST", #{path});
  $x[@"onload"] = function () { var $r = null; try { $r = $J[@"parse"]($x[@"responseText"]); } catch ($e) {} $then($r || {}); };
  $x[@"onerror"] = function () { var $r = {}; $r[@"code"] = @"network"; $then($r); };
  #{body}
}
/*--*/
function $answered($r) {
  $busy = false;
  if (!$r || typeof $r !== @"object") $r = {};
  if ($r[@"ok"] === true) { $ui[@"done"]($r); return; }
  if ($r[@"need"] === @"click") { $ask(); return; }
  if (typeof $r[@"more"] === @"string") { $ui[@"next"]($r[@"more"], $r[@"k"]); return; }
  $ui[@"done"]($r);
}
/*--*/
function $ask() {
  if (!$ui[@"mayAsk"]) { var $r = {}; $r[@"ok"] = false; $r[@"code"] = @"click"; $ui[@"done"]($r); return; }
  $shown = $now();
  var $el = $ui[@"ask"](function ($e) {
    if ($busy) return;
    $busy = true;
    $ui[@"state"](@"verifying");
    $post(@"click", $clickOf($e));
  });
  if ($el) $watchPress($el);
}
/*--*/
function $post($m, $c) {
  if ($hk === null) $hk = $key($pz || []);
  $send($seal($report($m, $c), $hk), $answered);
}
/*--*/
function $go() { if (#{click}) $ask(); else $post(@"auto", null); }
/*>>*/
var $lo = {};
$lo[@"passive"] = true;
$W[@"addEventListener"](@"pointermove", $moved, $lo);
$W[@"addEventListener"](@"touchstart", function ($e) { if ($e[@"isTrusted"]) $eT++; }, $lo);
$W[@"addEventListener"](@"keydown", function ($e) { if ($e[@"isTrusted"]) $eK++; });
$W[@"addEventListener"](@"scroll", function () { $eS++; }, $lo);
var $reg = $W[@"__fcfh"];
if (typeof $reg === @"function") $reg(#{key}, function ($u) { $ui = $u; #{flow} });
})();
