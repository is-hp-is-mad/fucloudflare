# boa_parser 0.22.0, patched

A copy of the published `boa_parser` 0.22.0 (Unlicense OR MIT, see
../boa_engine/LICENSE), without its tests, with these changes:

- `src/nesting.rs` (new), and calls of `Cursor::open`, `close` and `deepen` in
  the parser: a script that is nested too deeply is a `SyntaxError`. In the
  published crate it overflows the thread's stack, which takes the whole process
  with it. The engine (../boa_engine) asks the same limit before it calls itself.
- `using` is a name like any other where no declaration can begin with it
  (`function using() {}`, `using.bind(…)`), as bundlers write their helpers.
- A line break ends a statement before `++`, `--` and after a name in parentheses
  where the standard says so (`src/parser/statement/mod.rs`, `src/parser/expression/`).
- `class { "constructor"() {} }`: a quoted `constructor` is the constructor; the
  parser keeps where a class ends, for its `toString()`
  (`src/parser/statement/declaration/hoistable/class_decl/mod.rs`).
- Parameters may be parsed on their own, for `new Function` (`src/parser/function/mod.rs`).
- `src/lib.rs`: `allow(warnings)`, so that the upstream code builds quietly here.

`workers::tests::workers_answer_what_cloudflares_runtime_answers` (the `engine-*`
cases) and `…::nothing_a_script_nests_ends_the_process` look at these. Drop this
copy (and the `[patch]` in the top-level Cargo.toml) once a released
boa_parser passes them.
