# regress 0.12.0, patched

A copy of the published `regress` 0.12.0 (MIT OR Apache-2.0, see LICENSE-MIT and
LICENSE-APACHE), the regular expressions of ../boa_engine, without its tests, with
these changes:

- `src/steps.rs` (new), and its use in `src/classicalbacktrack.rs`: a match takes
  only so many steps back. The engine gives it what is left of a script's
  instructions, so an expression that would take hours for some text
  (`/(a+)+$/`) ends with the script's time, and does not hold its thread.
- Times round a loop and characters looked through are steps too, and there are none
  left once what there is to go back to takes 256 MB (V8 gives up at 64).
- `BacktrackExecutor::match_at` (and `Matches::into_executor`): a match at one
  place only, for the flag `y`. Looking through the whole text for one that
  begins elsewhere made every tokenizer that uses `y` slow.
- `src/lib.rs`: `allow(warnings)`, so that the upstream code builds quietly here.

`workers::tests::what_a_script_repeats_takes_time_in_proportion` and
`…::runaway_scripts_are_stopped_at_their_cpu_limit_and_the_thread_comes_back` look at these. Drop this
copy (and the `[patch]` in the top-level Cargo.toml) once a released regress
passes it.
