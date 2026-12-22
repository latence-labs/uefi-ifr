# uefi-ifr

Pure-Rust UEFI IFR bytecode parser, HII string package (SIBT) decoder, and EFI/Tiano firmware decompressor. Zero `unsafe`, zero platform-specific dependencies.

## Features

- Parse UEFI IFR opcodes (`VARSTORE`, `ONE_OF`, `CHECKBOX`, `NUMERIC`, `ONE_OF_OPTION`, `DEFAULT`, and guard scopes) into a typed `IfrSchema` (UEFI Spec §33).
- Evaluate `SuppressIf` / `GrayOutIf` / `DisableIf` condition ASTs against a varstore blob and validate candidate writes (`OneOf`, `Checkbox`, `Numeric`, width, step, guard state).
- Decode HII `STRINGS` packages and SIBT blocks (UCS-2, font-tagged, bulk, `DUPLICATE`, `SKIP1`/`SKIP2`, `EXT1`/`EXT2`/`EXT4`) and resolve prompt/help labels for parsed questions.
- Decompress EFI Standard and Tiano compressed firmware sections with bounds and allocation limits.

## Installation

This crate is not yet published on crates.io. Add it directly from Git:

```toml
[dependencies]
uefi-ifr = { git = "https://github.com/latence-labs/uefi-ifr", tag = "v0.1.0" }
```

## Example

```rust
use uefi_ifr::{parse_ifr, parse_string_packages, preferred_strings, resolve_questions, validate_write};

let schema = parse_ifr(ifr_bytes);
let packages = parse_string_packages(hii_bytes);
let strings = preferred_strings(&packages);

for q in resolve_questions(&schema, &strings) {
    println!("0x{:04X} (offset +0x{:02X}): {}", q.question_id, q.offset, q.name);
}

if let Some(q) = schema.question(0x10) {
    assert!(validate_write(q, 1).is_ok());
}
```

Run the bundled synthetic example:

```sh
cargo run --example parse_ifr
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

`src/decompress.rs` is a port of EDK2 `BaseTools/Source/C/Common/Decompress.c` (via `efi-compress` 0.1.0) under [BSD-2-Clause-Patent](LICENSE-BSD-2-CLAUSE-PATENT).
