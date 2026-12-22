use uefi_ifr::{
    parse_ifr, parse_string_packages, preferred_strings, resolve_questions, validate_write,
};

fn build_synthetic_ifr() -> Vec<u8> {
    let mut ifr = Vec::new();

    // VARSTORE: id=1, size=64, name="Setup"
    let mut vs_body = Vec::new();
    vs_body.extend_from_slice(&[0u8; 16]);
    vs_body.extend_from_slice(&1u16.to_le_bytes());
    vs_body.extend_from_slice(&64u16.to_le_bytes());
    vs_body.extend_from_slice(b"Setup\0");
    ifr.extend([0x24, (2 + vs_body.len()) as u8]);
    ifr.extend(vs_body);

    // ONE_OF (scoped): prompt=1, help=2, qid=0x10, vs=1, offset=0x04, width=1
    ifr.extend([0x05, 0x80 | 13]);
    for field in [1u16, 2, 0x10, 1, 0x04] {
        ifr.extend(field.to_le_bytes());
    }
    ifr.push(0); // NUM_SIZE_8
    for (str_id, val) in [(3u16, 0u8), (4, 1)] {
        ifr.extend([0x09, 7]);
        ifr.extend(str_id.to_le_bytes());
        ifr.extend([0, 0, val]); // flags, NUM_SIZE_8, value
    }
    ifr.extend([0x5B, 6]); // DEFAULT = 1
    ifr.extend(0u16.to_le_bytes());
    ifr.extend([0, 1]);
    ifr.extend([0x29, 2]); // END

    // CHECKBOX: prompt=5, help=6, qid=0x11, vs=1, offset=0x05
    ifr.extend([0x06, 13]);
    for field in [5u16, 6, 0x11, 1, 0x05] {
        ifr.extend(field.to_le_bytes());
    }
    ifr.push(0);

    ifr
}

fn build_synthetic_hii() -> Vec<u8> {
    let mut blocks = Vec::new();
    for s in [
        "Package C-State Limit",
        "Controls the deepest package C-state.",
        "Disabled",
        "Enabled",
        "Fast Boot",
        "Skip optional boot checks.",
    ] {
        blocks.push(0x14); // SIBT_STRING_UCS2
        for unit in s.encode_utf16() {
            blocks.extend(unit.to_le_bytes());
        }
        blocks.extend([0, 0]);
    }
    blocks.push(0x00); // SIBT_END

    let mut pkg = vec![0u8; 46];
    pkg.extend_from_slice(b"en-US\0");
    let blocks_offset = pkg.len() as u32;
    pkg.extend(blocks);

    let header = (pkg.len() as u32 & 0x00FF_FFFF) | (0x04u32 << 24);
    pkg[0..4].copy_from_slice(&header.to_le_bytes());
    pkg[8..12].copy_from_slice(&blocks_offset.to_le_bytes());
    pkg
}

fn main() {
    let schema = parse_ifr(&build_synthetic_ifr());
    let packages = parse_string_packages(&build_synthetic_hii());
    let strings = preferred_strings(&packages);

    println!(
        "VarStores: {}",
        schema
            .var_stores
            .iter()
            .map(|vs| format!("{} (id={}, size={})", vs.name, vs.id, vs.size))
            .collect::<Vec<_>>()
            .join(", ")
    );

    for q in resolve_questions(&schema, &strings) {
        println!(
            "Question 0x{:04X} @ +0x{:02X} ({}B): {} — {}",
            q.question_id, q.offset, q.width, q.name, q.help
        );
    }

    if let Some(q) = schema.question(0x10) {
        println!("validate(0x10, 1) = {:?}", validate_write(q, 1));
        println!("validate(0x10, 9) = {:?}", validate_write(q, 9));
    }
}
