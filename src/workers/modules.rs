//! Scripts that are ES modules. They run as modules of the engine, with the
//! runtime's own modules (`cloudflare:workers` and its like, see `modules` in
//! `prelude.js`) to import from. A module of any other name is not there: a
//! Worker is one file, so the upload is refused with that name.

use super::{cpu, describe, fail, throw};
use boa_engine::builtins::promise::PromiseState;
use boa_engine::module::{ModuleLoader, ModuleRequest, Referrer, SyntheticModuleInitializer};
use boa_engine::{js_string, Context, JsObject, JsResult, JsString, JsValue, Module, Source};
use std::cell::RefCell;
use std::rc::Rc;

/// The loader of every context a script is loaded into: it asks the prelude.
#[derive(Default)]
pub(super) struct Runtime {
    /// The prelude's `moduleOf(name)`: an object of what the module exports, or null.
    hooks: RefCell<Option<JsObject>>,
    made: RefCell<Vec<(JsString, Module)>>,
}

impl Runtime {
    pub(super) fn set_hooks(&self, hooks: JsObject) {
        *self.hooks.borrow_mut() = Some(hooks);
    }

    fn module(&self, name: &JsString, ctx: &mut Context) -> JsResult<Module> {
        if let Some((_, module)) = self.made.borrow().iter().find(|(n, _)| n == name) {
            return Ok(module.clone());
        }
        let none = || throw(format!("No such module \"{}\". A Worker here is one file: bundle what it imports into it.", name.to_std_string_lossy()));
        let hooks = self.hooks.borrow().clone().ok_or_else(none)?;
        let of = hooks.get(js_string!("moduleOf"), ctx)?.as_callable().ok_or_else(none)?;
        let exports = of.call(&JsValue::undefined(), &[name.clone().into()], ctx)?.as_object().ok_or_else(none)?;
        let mut names: Vec<JsString> = exports.own_property_keys(ctx)?.iter().filter_map(|k| k.to_string().parse::<u32>().is_err().then(|| JsString::from(k.to_string().as_str()))).collect();
        let default = js_string!("default");
        if !names.contains(&default) {
            names.push(default.clone());
        }
        let module = Module::synthetic(
            &names.clone(),
            SyntheticModuleInitializer::from_copy_closure_with_captures(
                move |module, (exports, names), ctx| {
                    for name in names {
                        let has = exports.has_own_property(name.clone(), ctx)?;
                        let value = if has { exports.get(name.clone(), ctx)? } else { exports.clone().into() };
                        module.set_export(name, value)?;
                    }
                    Ok(())
                },
                (exports, names),
            ),
            None,
            None,
            ctx,
        );
        self.made.borrow_mut().push((name.clone(), module.clone()));
        Ok(module)
    }
}

impl ModuleLoader for Runtime {
    async fn load_imported_module(self: Rc<Self>, _: Referrer, request: ModuleRequest, context: &RefCell<&mut Context>) -> JsResult<Module> {
        self.module(request.specifier(), &mut context.borrow_mut())
    }
}

/// The globals of Node's that `src` uses as they are, without asking whether
/// they are there: `Buffer.from(…)` works in it without an import, as with
/// Cloudflare's `nodejs_compat`. One that asks (`typeof process`) means to
/// tell runtimes apart, and is told that this is not Node.
pub(super) fn node_globals(src: &str) -> String {
    let uses = |name: &str| {
        src.match_indices(name).any(|(at, _)| src[at + name.len()..].starts_with('.') && !src[..at].ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.')))
    };
    ["Buffer", "process"].into_iter().filter(|name| uses(name) && !src.contains(&format!("typeof {name}"))).collect::<Vec<_>>().join(",")
}

/// Does the script say `import` or `export` where a module may?
fn looks_like_one(src: &str) -> bool {
    use std::sync::LazyLock;
    static WORDS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?:^|[;}\s])(?:export\s*(?:default\b|\{|\*|async\b|function\b|class\b|const\b|let\b|var\b)|import\s*(?:[\w$*{"']))"#).expect("regex"));
    WORDS.is_match(src)
}

/// Parse `src` as a module, if it is one: `None` when it does not look like
/// one, an error when it is one that does not parse.
pub(super) fn parse(src: &str, ctx: &mut Context) -> Option<Result<Module, String>> {
    if !looks_like_one(src) {
        return None;
    }
    match Module::parse(Source::from_bytes(src).with_path(std::path::Path::new("worker.js")), None, ctx) {
        // (the words were in a string)
        Ok(module) if !module.imports_or_exports() => None,
        Ok(module) => Some(Ok(module)),
        Err(e) => Some(Err(describe(e, ctx))),
    }
}

/// Find and tie together what `module` imports.
pub(super) fn link(module: &Module, ctx: &mut Context) -> Result<(), String> {
    let loading = module.load(ctx);
    ctx.run_jobs().map_err(|e| fail(e, ctx))?;
    if let PromiseState::Rejected(e) = loading.state() {
        return Err(describe(boa_engine::JsError::from_opaque(e), ctx));
    }
    module.link(ctx).map_err(|e| describe(e, ctx))
}

/// Run the top level of `module`, and leave what it exports where the
/// prelude looks for it (`__default`, `__exports`).
pub(super) fn run(module: &Module, ctx: &mut Context) -> Result<(), String> {
    link(module, ctx)?;
    let running = module.evaluate(ctx).map_err(|e| fail(e, ctx))?;
    ctx.run_jobs().map_err(|e| fail(e, ctx))?;
    if cpu::ran_out(ctx) {
        return Err(cpu::exceeded().to_string());
    }
    match running.state() {
        PromiseState::Fulfilled(_) => {}
        PromiseState::Rejected(e) => return Err(fail(boa_engine::JsError::from_opaque(e), ctx)),
        PromiseState::Pending => return Err("the script's top level waits for something that never comes".into()),
    }
    let exports = module.namespace(ctx);
    let global = ctx.global_object();
    let default = exports.get(js_string!("default"), ctx).map_err(|e| describe(e, ctx))?;
    global.set(js_string!("__default"), default, true, ctx).map_err(|e| describe(e, ctx))?;
    global.set(js_string!("__exports"), exports, true, ctx).map_err(|e| describe(e, ctx))?;
    Ok(())
}
