use crate::{args, function, function_head}; // Added macro imports
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use std::convert::TryInto;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc; // For IsMemberOf if it takes Arc<Vec<Value>>

use crate::script::{Callable, EvalFrame, Evaluatable, ScriptContextRef, Type, Value, eval_root};

// Note: The function! and function_head! macros are defined in stdlib/mod.rs

// --- Core Operations ---

function!(Not(b:Boolean)=>Boolean, {
    let b:bool = b.try_into()?;
    Ok((!b).into())
});

function!(BitNot(b:Integer)=>Integer, {
    let b:i64 = b.try_into()?;
    Ok((!b).into())
});

function!(Negative(b:Integer)=>Integer, {
    let b:i64 = b.try_into()?;
    match b.checked_neg() {
        Some(v) => Ok(v.into()),
        None => bail!("integer overflow in Negative: -({})", b),
    }
});

/// Integer binary operation that fails with an error instead of panicking or wrapping.
/// `$checked` is an expression of type `fn(i64, i64) -> Option<i64>`; `None` means overflow.
macro_rules! checked_int_op {
    ($name:ident, $sym:literal, $checked:expr) => {
        function!($name(a: Integer, b: Integer) => Integer, {
            let a_val: i64 = a.clone().try_into().map_err(|_| anyhow::anyhow!(format!("type mismatch: expected Integer for LHS, got {:?}", a)))?;
            let b_val: i64 = b.clone().try_into().map_err(|_| anyhow::anyhow!(format!("type mismatch: expected Integer for RHS, got {:?}", b)))?;
            let op: fn(i64, i64) -> Result<Option<i64>> = $checked;
            match op(a_val, b_val)? {
                Some(v) => Ok(v.into()),
                None => bail!("integer overflow in {}: {} {} {}", stringify!($name), a_val, $sym, b_val),
            }
        });
    }
}

macro_rules! int_op {
    ($name:ident, $op:tt) => {
        function!($name(a: Integer, b: Integer) => Integer, {
            let a_val: i64 = a.clone().try_into().map_err(|_| anyhow::anyhow!(format!("type mismatch: expected Integer for LHS, got {:?}", a)))?;
            let b_val: i64 = b.clone().try_into().map_err(|_| anyhow::anyhow!(format!("type mismatch: expected Integer for RHS, got {:?}", b)))?;
            Ok((a_val $op b_val).into())
        });
    }
}

fn check_divisor(b: i64) -> Result<()> {
    if b == 0 {
        bail!("division by zero");
    }
    Ok(())
}

fn check_shift_amount(op: &str, b: i64) -> Result<u32> {
    if !(0..64).contains(&b) {
        bail!(
            "Shift amount for {} must be between 0 and 63, got {}",
            op,
            b
        );
    }
    Ok(b as u32)
}

checked_int_op!(Plus, "+", |a, b| Ok(a.checked_add(b)));
checked_int_op!(Minus, "-", |a, b| Ok(a.checked_sub(b)));
checked_int_op!(Multiply, "*", |a, b| Ok(a.checked_mul(b)));
checked_int_op!(Divide, "/", |a, b| {
    check_divisor(b)?;
    Ok(a.checked_div(b))
});
checked_int_op!(Mod, "%", |a, b| {
    check_divisor(b)?;
    Ok(a.checked_rem(b))
});
// Bitwise and/or/xor cannot overflow.
int_op!(BitAnd,&);
int_op!(BitOr,|);
int_op!(BitXor,^);
checked_int_op!(ShiftLeft, "<<", |a, b| Ok(
    a.checked_shl(check_shift_amount("ShiftLeft", b)?)
));
checked_int_op!(ShiftRight, ">>", |a, b| Ok(
    a.checked_shr(check_shift_amount("ShiftRight", b)?)
));

function!(ShiftRightUnsigned(a: Integer, b: Integer)=>Integer, {
    let a:i64 = a.try_into()?;
    let b:i64 = b.try_into()?;
    if !(0..64).contains(&b) {
        bail!("Shift amount for ShiftRightUnsigned must be between 0 and 63, got {}", b);
    }
    let val_a = a as u64; // Cast to u64 for unsigned shift
    let result = (val_a >> b) as i64; // Shift and cast back to i64
    Ok(result.into())
});

function!(And(a: Boolean, b: Boolean)=>Boolean, ctx=ctx, arg_opts=raw,{
    {
        let a_val: bool = a.real_value_of(ctx.clone()).await?.try_into()?;
        if !a_val {
            return Ok(false.into());
        }
        let b_val: bool = b.real_value_of(ctx).await?.try_into()?;
        Ok(b_val.into())
    }
});

function!(Or(a: Boolean, b: Boolean)=>Boolean, ctx=ctx, arg_opts=raw,{
    {
        let a_val: bool = a.real_value_of(ctx.clone()).await?.try_into()?;
        if a_val {
            return Ok(true.into());
        }
        let b_val: bool = b.real_value_of(ctx).await?.try_into()?;
        Ok(b_val.into())
    }
});

function!(Xor(a: Boolean, b: Boolean)=>Boolean, ctx=ctx, arg_opts=raw,{
    let a_val:bool = a.real_value_of(ctx.clone()).await?.try_into()?;
    let b_val:bool = b.real_value_of(ctx).await?.try_into()?;
    let ret:bool = a_val ^ b_val;
    Ok(ret.into())
});

/// Structural equality used by `==`, `!=`, `_:` and the array search functions.
///
/// Integers, strings and booleans compare by value. Arrays and tuples compare
/// element-wise and recursively; elements may be unevaluated expressions, so each one
/// is evaluated with `real_value_of` first. An array never equals a tuple. Values of
/// different types (e.g. `1 == "1"`) and any other kind of value compare unequal.
pub fn values_equal<'a>(
    ctx: ScriptContextRef,
    a: &'a Value,
    b: &'a Value,
) -> Pin<Box<dyn Future<Output = Result<bool>> + Send + 'a>> {
    Box::pin(async move {
        // Hold an evaluation frame across the whole comparison, including the recursive
        // calls below. Evaluating an element releases its own frames before we recurse,
        // so without this a self-referential value such as `let a = (a, 1) in a == a`
        // would recurse here forever, unseen by MAX_EVAL_DEPTH, and overflow the stack.
        let Some(_frame) = EvalFrame::enter(None)? else {
            return eval_root(values_equal(ctx, a, b)).await;
        };
        match (a, b) {
            (Value::Integer(x), Value::Integer(y)) => Ok(x == y),
            (Value::String(x), Value::String(y)) => Ok(x == y),
            (Value::Boolean(x), Value::Boolean(y)) => Ok(x == y),
            (Value::Array(xs), Value::Array(ys)) | (Value::Tuple(xs), Value::Tuple(ys)) => {
                if xs.len() != ys.len() {
                    return Ok(false);
                }
                for (x, y) in xs.iter().zip(ys.iter()) {
                    let x = x.real_value_of(ctx.clone()).await?;
                    let y = y.real_value_of(ctx.clone()).await?;
                    if !values_equal(ctx.clone(), &x, &y).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    })
}

/// Membership test shared by `_:`, `indexOf` and `includes`: structural equality,
/// falling back to `Value`'s derived equality for other kinds of values (e.g. native
/// objects) to keep their existing behavior.
pub async fn values_match(ctx: ScriptContextRef, a: &Value, b: &Value) -> Result<bool> {
    Ok(a == b || values_equal(ctx, a, b).await?)
}

function!(Equal(a: Any, b: Any) => Boolean, ctx=ctx, {
    Ok(values_equal(ctx, &a, &b).await?.into())
});

function!(NotEqual(a: Any, b: Any) => Boolean, ctx=ctx, {
    Ok((!values_equal(ctx, &a, &b).await?).into())
});

macro_rules! old_compare_op_behavior {
    ($name:ident, $op:tt) => {
        function!($name(a: Any, b: Any) => Boolean, {
            match (a,b) {
                (Value::Integer(a_val),Value::Integer(b_val)) => Ok((a_val $op b_val).into()),
                (Value::String(a_val),Value::String(b_val)) => Ok((a_val $op b_val).into()),
                (Value::Boolean(a_val),Value::Boolean(b_val)) => Ok((a_val $op b_val).into()),
                (a_v,b_v) => bail!("Comparison not implemented for these types: {:?} and {:?}", a_v.type_of_simple(), b_v.type_of_simple())
            }
        });
    }
}

old_compare_op_behavior!(Greater, >);
old_compare_op_behavior!(GreaterOrEqual, >=);
old_compare_op_behavior!(Lesser, <);
old_compare_op_behavior!(LesserOrEqual, <=);

function!(Like(a: String, b: String)=>Boolean, {
    let a_str:String = a.try_into()?;
    let b_str:String = b.try_into()?;
    let re = regex::Regex::new(&b_str).context("failed to compile regex")?;
    Ok(re.is_match(&a_str).into())
});

function!(NotLike(a: String, b: String)=>Boolean, {
    let a_str:String = a.try_into()?;
    let b_str:String = b.try_into()?;
    let re = regex::Regex::new(&b_str).context("failed to compile regex")?;
    Ok((!re.is_match(&a_str)).into())
});

function!(ToString(s: Any)=>String, {
    Ok(s.to_string().into())
});

function!(ToInteger(s: String)=>Integer, {
    let s_val:String = s.try_into()?;
    s_val.parse::<i64>().map(Into::into)
        .context(format!("failed to parse integer: {}", s_val))
});

function_head!(IsMemberOf(a: Any, ary: Type::array_of(Type::Any)) => Boolean);
#[async_trait]
impl Callable for IsMemberOf {
    async fn signature(&self, ctx: ScriptContextRef, args: &[Value]) -> Result<Type> {
        let mut targs: Vec<Type> = Vec::with_capacity(args.len());
        for x in args {
            targs.push(x.type_of(ctx.clone()).await?);
        }
        args!(targs, a, ary);
        let ary_type = if let Type::Array(inner_type) = ary {
            *inner_type
        } else {
            bail!("argument type {:?} is not an Array", ary);
        };
        if a != ary_type {
            bail!(
                "subject must have on same type with array: subj={:?} array_member_type={:?}",
                a,
                ary_type
            );
        }
        Ok(Type::Boolean)
    }
    async fn call(&self, ctx: ScriptContextRef, args: &[Value]) -> Result<Value> {
        args!(args, ctx = ctx, a, ary);
        let vec: Arc<Vec<Value>> = ary.try_into()?;
        for v_val_in_array in vec.iter() {
            let v_eval = v_val_in_array.real_value_of(ctx.clone()).await?;
            if values_match(ctx.clone(), &v_eval, &a).await? {
                return Ok(true.into());
            }
        }
        Ok(false.into())
    }
}
