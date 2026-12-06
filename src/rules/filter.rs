use std::str::FromStr;

use anyhow::{Result, ensure};
use milu::script::{CompileError, Program, Type};
use tracing::trace;

use crate::context::Context;
use crate::rules::script_ext::{compile_script, script_globals};

/// A rule filter, compiled when the configuration is loaded.
#[derive(Debug)]
pub struct Filter {
    program: Program,
}

impl Filter {
    /// Checks that the filter evaluates to a boolean.
    pub async fn validate(&self) -> Result<()> {
        let rtype = self.program.output_type();
        ensure!(
            *rtype == Type::Boolean,
            "filter return type mismatch: required boolean, got {}",
            rtype
        );
        Ok(())
    }

    pub async fn evaluate(&self, request: &Context) -> Result<bool> {
        let globals = script_globals(request.props().clone());
        let ret = self.program.eval(&globals).await?.try_into()?;
        trace!("filter eval: {:?} => {}", request, ret);
        Ok(ret)
    }
}

impl FromStr for Filter {
    type Err = CompileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        compile_script(s).map(|program| Filter { program })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_boolean_filters_are_rejected() {
        let f: Filter = "request.listener == \"http\"".parse().unwrap();
        f.validate().await.unwrap();
        for src in [
            "request.listener",
            "request.target.port",
            // `find` on a non-boolean array may return the element or false.
            "find([1, 2], (let even(x) = x % 2 == 0 in even))",
        ] {
            let f: Filter = src.parse().unwrap();
            let e = f.validate().await.unwrap_err();
            assert!(e.to_string().contains("required boolean"), "{src}: {e}");
        }
    }

    #[test]
    fn compile_errors_are_reported_at_load() {
        let e = "request.target.hots == \"x\""
            .parse::<Filter>()
            .unwrap_err();
        assert!(e.to_string().contains("has no field `hots`"), "{e}");
        let e = "request.target.host =~ \"[\""
            .parse::<Filter>()
            .unwrap_err();
        assert!(e.to_string().contains("invalid regex"), "{e}");
    }
}
