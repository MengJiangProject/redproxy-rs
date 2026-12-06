//! The previous nom-based parser, kept only for the differential test
//! against the hand-written parser.

use nom_language::error::{VerboseError, convert_error};
use nom_locate::LocatedSpan;

use crate::script::Value;

pub mod rules;
mod string;
mod template;

pub type Span<'s> = LocatedSpan<&'s str>;

pub fn parse(input: &str) -> Result<Value, String> {
    rules::root::<VerboseError<Span>>(Span::new(input))
        .map(|x| x.1)
        .map_err(|e| match e {
            nom::Err::Error(e) | nom::Err::Failure(e) => convert_error(
                input,
                VerboseError {
                    errors: e.errors.into_iter().map(|(s, k)| (*s, k)).collect(),
                },
            ),
            e => e.to_string(),
        })
}
