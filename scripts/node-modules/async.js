// AsyncLocalStorage on the engine's own context (cpu.rs, Hooks): a map of
// storage to value, which goes with every promise callback and `await`.
const get = globalThis.__asyncContext, set = globalThis.__asyncContext;
const within = (context, f) => { const before = get(); set(context); try { return f(); } finally { set(before); } };
export class AsyncLocalStorage {
  #default; #name;
  constructor(o) { this.#default = o && o.defaultValue; this.#name = (o && o.name) || ""; }
  get name() { return this.#name; }
  getStore() { const m = get(); return m !== undefined && m.has(this) ? m.get(this) : this.#default; }
  run(store, f, ...a) { const m = new Map(get()); m.set(this, store); return within(m, () => f(...a)); }
  exit(f, ...a) { const m = new Map(get()); m.delete(this); return within(m, () => f(...a)); }
  enterWith(store) { const m = new Map(get()); m.set(this, store); set(m); }
  disable() { const m = new Map(get()); m.delete(this); set(m); }
  static bind(f) { const c = get(); return function (...a) { return within(c, () => Reflect.apply(f, this, a)); }; }
  static snapshot() { const c = get(); return (f, ...a) => within(c, () => f(...a)); }
}
export class AsyncResource {
  #context = get(); #type;
  constructor(type) { this.#type = type; }
  get type() { return this.#type; }
  runInAsyncScope(f, self, ...a) { return within(this.#context, () => Reflect.apply(f, self, a)); }
  bind(f, self) { const r = this; return function (...a) { return r.runInAsyncScope(f, self === undefined ? this : self, ...a); }; }
  static bind(f, type, self) { return new AsyncResource(type || f.name).bind(f, self); }
  emitDestroy() { return this; } asyncId() { return 0; } triggerAsyncId() { return 0; }
}
const hook = { enable() { return hook; }, disable() { return hook; } };
export const asyncHooks = { AsyncLocalStorage, AsyncResource, createHook: () => hook, executionAsyncId: () => 0, triggerAsyncId: () => 0, executionAsyncResource: () => ({}), asyncWrapProviders: {} };
