# boa_ast 0.22.0, patched

A copy of the published `boa_ast` 0.22.0 (Unlicense OR MIT, see
../boa_engine/LICENSE), without its tests, with these changes:

- `src/scope.rs`, `src/scope_analyzer.rs`: `this` in an arrow function inside
  another arrow function. The published crate takes the outer arrow function for
  the one whose `this` it is, so `this` was `undefined` in
  `[1].map((a) => [2].map((b) => this.x))` in a method.
- `src/scope_analyzer.rs`: the computed name of a method of a class is looked at
  too. A function in one (`class { [(f = function () { for (let i …) }, name)]() {} }`,
  as TypeScript writes private methods) ended the thread.
- `src/expression/literal/{array,object}.rs`: targets of destructuring that are
  no names (`({ [k]: o.p, a: [o.q] } = v)`), and ones in parentheses.
- `src/pattern.rs`: a rest target that is no name (`({ a, ...o.rest } = v)`) is a rest.
- `src/function/class.rs`: a class knows its place in the source, for `toString()`.
- `src/lib.rs`: `allow(warnings)`, so that the upstream code builds quietly here.

`workers::tests::workers_answer_what_cloudflares_runtime_answers` (the `engine-*`
cases) and `…::nothing_a_script_nests_ends_the_process` look at these. Drop this
copy (and the `[patch]` in the top-level Cargo.toml) once a released
boa_ast passes them.
