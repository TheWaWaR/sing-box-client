//! Core domain model and deterministic configuration compiler for `sbx`.
//! Terminology strictly follows `CONTEXT.md`.

pub mod compiler;
pub mod model;

pub use compiler::{
    CompileError, CompileInput, CompileOptions, attribute_error, compile_profile,
};
pub use model::*;
