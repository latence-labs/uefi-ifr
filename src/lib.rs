//! Pure-Rust UEFI IFR bytecode parser, HII string package decoder, and
//! EFI/Tiano firmware decompressor.

pub mod decompress;
pub mod hii;
pub mod ifr;

pub use decompress::{decompress, parse_header, CompressionType, DecompressError, EfiHeader};
pub use hii::{
    parse_string_blocks, parse_string_package, parse_string_packages, preferred_strings,
    resolve_questions, ResolvedQuestion, StringPackage,
};
pub use ifr::{
    evaluate_condition, parse_ifr, question_is_guarded_now, validate_write,
    validate_write_with_state, IfrCondition, IfrOption, IfrQuestion, IfrQuestionKind, IfrSchema,
    IfrVarStore, WriteRejection,
};
