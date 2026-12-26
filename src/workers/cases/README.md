# Cases

Each `NAME.js` is a Worker that tries many small things and answers with a
JSON object of what came out. `NAME.json` is what Cloudflare's own runtime
(workerd through Miniflare, compatibility date 2026-08-01, `nodejs_compat` for
the `node-*` ones) answered to the same script, and `NAME.differs` lists the
places in it where fucf answers something else, so that a change in either
direction is seen (`node-names.json` was asked for one module at a time, see
scripts/node-modules/names.mjs):

```
cargo test workers_answer_what_cloudflares_runtime_answers
FUCF_CASES_WRITE=1 cargo test workers_answer_what_cloudflares_runtime_answers   # writes the .differs files anew
```

A line of `.differs` is the path of the value and what fucf has there. Only
write them anew after looking at each new line.
