use anyhow::{Result, bail};
use std::{
    cell::RefCell,
    collections::HashMap,
    future::Future,
    iter,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

// Assuming other modules are correctly set up in `super` or `crate::script`
use super::stdlib;
use super::value::Value; // Value is stored in ScriptContext // For Default impl

/// Maximum number of nested evaluation frames (`Value::type_of`/`value_of`
/// and let-binding evaluations) allowed within one top-level evaluation.
///
/// The interpreter is a recursive tree walker, so every frame consumes real
/// stack. The limit is chosen to stay well below the 2 MiB default stack of a
/// tokio worker thread in an unoptimized (debug) build: measured worst case
/// was about 4.7 KiB of stack per frame (recursion through `reduce` with a
/// user function), i.e. about 1.2 MiB at this limit. Release builds use far
/// less. Exceeding it yields a "recursion limit exceeded" error. See
/// `tests::depth_limit_is_stack_safe_on_2mib_thread`.
pub const MAX_EVAL_DEPTH: usize = 256;

/// Default maximum number of evaluation frames entered (in total, not
/// nested) within one top-level evaluation.
///
/// The depth limit alone does not bound the total work: a program such as
/// `let f(n) = if n == 0 then 0 else f(n-1) + f(n-1) in f(54)` stays shallow
/// but makes 2^54 calls. Every [`EvalFrame::enter`] counts as one step;
/// exceeding the budget yields an "evaluation step budget exceeded" error.
///
/// Measured (value evaluation / type checking): the rule filters from the
/// configuration guide take 7-17 / 16-35 steps, heavier realistic filters and
/// access-log templates up to 68 / 131, the e2e test table at most ~1.8k, and
/// `fib(15)` about 26.6k. The default is ~1900x the largest realistic filter
/// and ~9x `fib(15)`, and exhausting it took ~15 ms in a release build (~60
/// ms in a debug build). See `tests::step_budget_has_headroom_for_realistic_filters`.
pub const DEFAULT_EVAL_STEP_BUDGET: u64 = 250_000;

/// Resource limits for one top-level evaluation; see [`eval_root_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalLimits {
    /// Maximum number of nested evaluation frames.
    pub max_depth: usize,
    /// Maximum total number of evaluation frames entered.
    pub max_steps: u64,
}

impl Default for EvalLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_EVAL_DEPTH,
            max_steps: DEFAULT_EVAL_STEP_BUDGET,
        }
    }
}

/// Identifies which kind of evaluation a let binding is in, so that type
/// checking and value evaluation are tracked independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalMode {
    Type,
    Value,
}

/// A let binding currently being evaluated: (identity, mode, name).
type ActiveBinding = (usize, EvalMode, String);

/// Per-evaluation bookkeeping. It lives in [`EVAL_STATE`] only while the
/// owning [`EvalScope`] future is being polled, which makes it behave like a
/// task-local that follows the evaluation across threads and await points
/// without depending on a particular async runtime.
#[derive(Debug)]
struct EvalState {
    limits: EvalLimits,
    depth: usize,
    steps: u64,
    bindings: Vec<ActiveBinding>,
}

impl EvalState {
    fn new(limits: EvalLimits) -> Self {
        Self {
            limits,
            depth: 0,
            steps: 0,
            bindings: Vec::new(),
        }
    }
}

thread_local! {
    static EVAL_STATE: RefCell<Option<EvalState>> = const { RefCell::new(None) };
}

fn swap_state(state: Option<EvalState>) -> Option<EvalState> {
    EVAL_STATE.with(|s| s.replace(state))
}

/// Installs `state` into [`EVAL_STATE`] for its lifetime and restores the
/// previous content on drop.
struct StateSlot<'a> {
    owner: &'a mut Option<EvalState>,
    prev: Option<Option<EvalState>>,
}

impl<'a> StateSlot<'a> {
    fn install(owner: &'a mut Option<EvalState>) -> Self {
        let prev = Some(swap_state(owner.take()));
        Self { owner, prev }
    }
}

impl Drop for StateSlot<'_> {
    fn drop(&mut self) {
        if let Some(prev) = self.prev.take() {
            *self.owner = swap_state(prev);
        }
    }
}

/// Boxed evaluation future, as produced by the `async_trait` methods.
pub type EvalFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Root future of one top-level evaluation; carries its [`EvalState`].
struct EvalScope<'a, T> {
    state: Option<EvalState>,
    fut: Option<EvalFuture<'a, T>>,
}

impl<T> Future for EvalScope<'_, T> {
    type Output = Result<T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<T>> {
        let this = self.get_mut();
        let _slot = StateSlot::install(&mut this.state);
        match this.fut.as_mut() {
            Some(fut) => fut.as_mut().poll(cx),
            None => Poll::Ready(Err(anyhow::anyhow!("evaluation polled after completion"))),
        }
    }
}

impl<T> Drop for EvalScope<'_, T> {
    fn drop(&mut self) {
        // Drop the inner future with our state installed, so frame guards
        // released on cancellation update this evaluation's counters.
        if let Some(fut) = self.fut.take() {
            let _slot = StateSlot::install(&mut self.state);
            drop(fut);
        }
    }
}

/// Runs `fut` as the root of a new evaluation with the default limits
/// ([`MAX_EVAL_DEPTH`], [`DEFAULT_EVAL_STEP_BUDGET`]) and an empty set of
/// in-progress bindings.
pub fn eval_root<'a, T: 'a>(fut: EvalFuture<'a, T>) -> impl Future<Output = Result<T>> + Send + 'a {
    eval_root_with_limits(fut, EvalLimits::default())
}

/// Runs `fut` as the root of a new evaluation with the given `limits`.
///
/// `fut` is typically `value.value_of(ctx)` or `value.type_of(ctx)`; each
/// such call wrapped here gets its own, fresh budget. When called outside of
/// any evaluation, `type_of`/`value_of` start their own root with the default
/// limits, so wrapping is only needed to use non-default limits.
pub fn eval_root_with_limits<'a, T: 'a>(
    fut: EvalFuture<'a, T>,
    limits: EvalLimits,
) -> impl Future<Output = Result<T>> + Send + 'a {
    EvalScope {
        state: Some(EvalState::new(limits)),
        fut: Some(fut),
    }
}

/// RAII marker for one nested evaluation frame; see [`EvalFrame::enter`].
pub struct EvalFrame {
    binding: bool,
}

impl EvalFrame {
    /// Enters one evaluation frame of the current evaluation.
    ///
    /// Returns `Ok(None)` when called outside of any evaluation; the caller
    /// must then re-run itself under [`eval_root`]. Fails when the depth would
    /// exceed the depth limit, when the total number of frames entered would
    /// exceed the step budget (see [`EvalLimits`]) or, if `binding = (identity, mode, name)` is
    /// given, when that binding is already being evaluated in the same mode
    /// (a cyclic `let` binding). Bookkeeping is undone when the frame drops.
    ///
    /// This is a plain synchronous call so that guarding a frame does not add
    /// extra future layers (and stack usage) to the recursive evaluator.
    pub fn enter(binding: Option<(usize, EvalMode, &str)>) -> Result<Option<Self>> {
        EVAL_STATE.with(|s| {
            let mut s = s.borrow_mut();
            let Some(state) = s.as_mut() else {
                return Ok(None);
            };
            if state.steps >= state.limits.max_steps {
                bail!(
                    "evaluation step budget exceeded: {} steps",
                    state.limits.max_steps
                );
            }
            state.steps += 1;
            if state.depth >= state.limits.max_depth {
                bail!(
                    "recursion limit exceeded: evaluation depth reached {}",
                    state.limits.max_depth
                );
            }
            if let Some((id, mode, name)) = binding {
                if let Some(pos) = state
                    .bindings
                    .iter()
                    .position(|(bid, bmode, _)| *bid == id && *bmode == mode)
                {
                    let chain: Vec<&str> = state.bindings[pos..]
                        .iter()
                        .filter(|(_, bmode, _)| *bmode == mode)
                        .map(|(_, _, n)| n.as_str())
                        .chain(iter::once(name))
                        .collect();
                    bail!("cyclic binding: {}", chain.join(" -> "));
                }
                state.bindings.push((id, mode, name.to_owned()));
            }
            state.depth += 1;
            Ok(Some(Self {
                binding: binding.is_some(),
            }))
        })
    }
}

impl Drop for EvalFrame {
    fn drop(&mut self) {
        EVAL_STATE.with(|s| {
            if let Some(state) = s.borrow_mut().as_mut() {
                state.depth = state.depth.saturating_sub(1);
                if self.binding {
                    state.bindings.pop();
                }
            }
        })
    }
}

#[derive(Debug)]
pub struct ScriptContext {
    parent: Option<ScriptContextRef>,
    pub varibles: HashMap<String, Value>, // Made varibles public
}

pub type ScriptContextRef = Arc<ScriptContext>;
pub type ScriptContextWeakRef = Weak<ScriptContext>;

impl ScriptContext {
    pub fn new(parent: Option<ScriptContextRef>) -> Self {
        Self {
            parent,
            varibles: Default::default(),
        }
    }

    pub fn lookup(&self, id: &str) -> Result<Value> {
        if let Some(r) = self.varibles.get(id) {
            tracing::trace!("lookup({})={}", id, r);
            Ok(r.clone())
        } else if let Some(p) = &self.parent {
            p.lookup(id)
        } else {
            bail!("\"{}\" is undefined", id)
        }
    }

    pub fn set(&mut self, id: String, value: Value) {
        self.varibles.insert(id, value);
    }
}

impl Default for ScriptContext {
    fn default() -> Self {
        let mut map = HashMap::default();

        // These paths should work due to re-exports in stdlib/mod.rs
        map.insert("to_string".to_string(), stdlib::ToString::stub().into());
        map.insert("to_integer".to_string(), stdlib::ToInteger::stub().into());
        map.insert("split".to_string(), stdlib::Split::stub().into());
        map.insert("strcat".to_string(), stdlib::StringConcat::stub().into());
        map.insert("like".to_string(), stdlib::Like::stub().into());
        map.insert("not_like".to_string(), stdlib::NotLike::stub().into());
        map.insert("char_at".to_string(), stdlib::StringCharAt::stub().into());
        map.insert(
            "char_code_at".to_string(),
            stdlib::StringCharCodeAt::stub().into(),
        );
        map.insert(
            "ends_with".to_string(),
            stdlib::StringEndsWith::stub().into(),
        );
        map.insert(
            "includes".to_string(),
            stdlib::StringIncludes::stub().into(),
        ); // String includes
        map.insert("index_of".to_string(), stdlib::StringIndexOf::stub().into()); // String index_of
        map.insert("match_str".to_string(), stdlib::StringMatch::stub().into());
        map.insert("replace".to_string(), stdlib::StringReplace::stub().into());
        map.insert(
            "replace_regex".to_string(),
            stdlib::StringReplaceRegex::stub().into(),
        );
        map.insert("slice".to_string(), stdlib::StringSlice::stub().into()); // String slice
        map.insert(
            "starts_with".to_string(),
            stdlib::StringStartsWith::stub().into(),
        );
        map.insert(
            "substring".to_string(),
            stdlib::StringSubstring::stub().into(),
        );
        map.insert(
            "lower_case".to_string(),
            stdlib::StringLowerCase::stub().into(),
        );
        map.insert(
            "upper_case".to_string(),
            stdlib::StringUpperCase::stub().into(),
        );
        map.insert("trim".to_string(), stdlib::StringTrim::stub().into());
        map.insert("map".to_string(), stdlib::Map::stub().into());
        map.insert("reduce".to_string(), stdlib::Reduce::stub().into());
        map.insert("filter".to_string(), stdlib::Filter::stub().into());
        map.insert("find".to_string(), stdlib::Find::stub().into());
        map.insert("find_index".to_string(), stdlib::FindIndex::stub().into());
        map.insert("for_each".to_string(), stdlib::ForEach::stub().into());
        map.insert("array_index_of".to_string(), stdlib::IndexOf::stub().into()); // Array IndexOf
        map.insert(
            "array_includes".to_string(),
            stdlib::Includes::stub().into(),
        ); // Array Includes
        map.insert("join".to_string(), stdlib::Join::stub().into());
        map.insert("array_slice".to_string(), stdlib::Slice::stub().into()); // Array Slice

        // Note: The original Default impl did not include core operators like Plus, Minus, etc.
        // or control flow like If, Scope, Index, Access. These are typically handled by the parser
        // creating Value::OpCall directly rather than being looked up by name in context.
        // If they were meant to be here, they'd be added like:
        // map.insert("Plus".to_string(), stdlib::Plus::stub().into());

        Self {
            parent: None,
            varibles: map,
        }
    }
}
