# boa_engine 0.22.0, patched

A copy of the published `boa_engine` 0.22.0 (Unlicense OR MIT, see LICENSE),
without its tests and benchmarks, with these changes:

- Inline caches (`src/vm/inline_cache/mod.rs`, `src/vm/opcode/set/property.rs`,
  `src/object/shape/unique_shape.rs`). The published crate keeps the place of a
  property by the shape of the object alone, and as it was before a getter or
  setter ran. So after a method was deleted from a class, another one was called
  in its place; a getter that replaces itself by its value (as many libraries
  have them) ended in "not a callable function" the second time; and other
  changes to a prototype ended the thread. Now an entry also holds the shape of
  the prototype, is only made when what was found is still true, and is never
  made for storing an array's `length`.
- `Error.prototype.stack` (`src/builtins/error/mod.rs`) begins with the error's
  name and message, as in V8.
- What errors say (`src/vm/said.rs`, new, and its calls in `src/vm/opcode/`):
  "Cannot read properties of undefined (reading 'x')", "x is not a function" and
  so on, with the names from the source, as V8 has them; libraries look for these
  words.
- Nesting (`src/error/mod.rs` `too_deep`, `src/object/internal_methods/mod.rs`,
  `src/vm/mod.rs`, `src/bytecompiler/mod.rs`, `src/builtins/{array,json}/mod.rs`):
  before it calls itself the engine asks how much of the thread's stack is left,
  and too little is a `RangeError` that a script can catch. The published crate
  overflows the stack, which takes the whole process with it.
- `JSON.parse` (`src/builtins/json/parse.rs`, new): straight to values, without
  recursion, with V8's error texts. The published crate compiles the text as a
  script. `JSON.stringify` of a BigInt or a circular value says what V8 says.
- `RegExp.$1` to `$9`, `lastMatch`, `input`, `leftContext`, `rightContext`
  (`src/builtins/regexp/mod.rs`).
- `source` of a regular expression (`src/builtins/regexp/mod.rs`): a slash that is
  escaped already, or stands in a class, is not escaped once more. Libraries make
  larger expressions out of the sources of smaller ones.
- What took time by the square of its size: a match turned the whole text into
  UTF-16 each time, copied the compiled expression, and looked through the text
  for `y` (`src/builtins/regexp/mod.rs`, with ../regress; compiled expressions are
  also kept, for literals in loops); `split` by an expression asked at each place;
  `indexOf`, `includes`, `split`, `replaceAll` walked from the beginning
  (`src/builtins/string/mod.rs` `find`); `unshift` and `splice` moved one element
  at a time (`src/builtins/array/mod.rs`); a `Map` or `Set` moved all that follow a
  removed entry (`src/builtins/{map,set}/ordered_*.rs`); `x + y` copied `x`
  (`src/value/operations.rs`, `src/vm/opcode/concat/mod.rs`, with ../boa_string).
- A match spends the instructions of the script (`src/builtins/regexp/mod.rs`), so
  that one without end is stopped as a loop is.
- Work inside one built-in is counted as instructions too (`Context::charge`:
  properties read and written, long searches, sorting, BigInts), and the host is
  asked now and then whether a script had its time or its memory
  (`Context::set_watch`, `set_memory_watch`, `look` in `src/context/mod.rs`; every
  32768 instructions in `src/vm/mod.rs`, at every native function, and before a long
  text or argument list is made).
- Strings are at most as long as in V8, 2^29 - 24, whatever makes them
  (`src/builtins/string/mod.rs` `fits`, `join`, `concat`, `repeat`, `pad*`); lists of
  arguments hold 2^22 (`src/object/operations.rs`), BigInts 2^23 bits
  (`src/bigint.rs`; V8 has 2^30, with which one multiplication takes minutes).
  `BigInt.asIntN` and `asUintN` of a number that fits do not make 2^n first.
- No recursion over what a script can make long: proxies of proxies in
  `Array.isArray`, the realm of a bound function of a bound function
  (`src/object/operations.rs`).
- An array whose `length` is read-only refuses `unshift` and `splice`
  (`src/builtins/array/mod.rs`); `clear()` of a `Map` or `Set` that is being walked
  (`src/builtins/{map,set}/ordered_*.rs`); a method found on a prototype with many
  properties is not remembered by its place (`src/vm/inline_cache/mod.rs`); an async
  generator that is stopped inside does not end the thread
  (`src/builtins/async_generator/mod.rs`).
- `toString()` of a class is its source (`src/bytecompiler/class.rs`,
  `src/spanned_source_text.rs`).
- Object rest after computed names (`src/bytecompiler/declaration/declaration_pattern.rs`),
  parameters with defaults next to a `var` of the same name
  (`src/bytecompiler/declarations.rs`), assignment to a name that is not there in
  strict mode (`src/vm/opcode/set/name.rs`), `new Function` with patterns and
  comments in its parameters (`src/builtins/function/mod.rs`).
- `ArrayBuffer.prototype.slice` and `transfer` (`src/builtins/array_buffer/mod.rs`),
  the message of a value that is not iterable (`src/builtins/iterable/mod.rs`).
- `Module::imports_or_exports` (`src/module/`): is this text a module at all?
- `src/lib.rs`: `allow(warnings)`, so that the upstream code builds quietly here.

`workers::tests::workers_answer_what_cloudflares_runtime_answers` (the `engine-*`
cases), `…::what_a_script_repeats_takes_time_in_proportion` and
`…::nothing_a_script_nests_ends_the_process` look at these, as do
`…::a_script_that_holds_too_much_is_stopped_and_one_that_lets_go_is_not` and
`…::runaway_scripts_are_stopped_at_their_cpu_limit_and_the_thread_comes_back`. Drop this
copy (and the `[patch]` in the top-level Cargo.toml) once a released
boa_engine passes them.
