# boa_string 0.22.0, patched

A copy of the published `boa_string` 0.22.0 (Unlicense OR MIT, see
../boa_engine/LICENSE), without its tests, with these changes:

- `src/vtable/grown.rs` (new) and `JsString::append`: a string that grows at its
  end (`s += x` in a loop) keeps room for more. The published crate copies all of
  it each time, so making the base64 of a picture byte by byte, or a long page
  piece by piece, took time by the square of its length.
- `src/vtable/slice.rs`: a slice of a slice keeps the text itself, not the slice:
  a chain of a million of them (`s = s.slice(1)`) overflowed the stack as it was dropped.
- `src/lib.rs`: `allow(warnings)`, so that the upstream code builds quietly here.

`workers::tests::what_a_script_repeats_takes_time_in_proportion` looks at this. Drop this copy (and the
`[patch]` in the top-level Cargo.toml) once a released boa_string passes it.
