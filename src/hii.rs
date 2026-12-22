//! HII String Package (SIBT) decoder and IFR label resolver.
//!
//! Reference: UEFI Specification §33.3.6 (`EFI_HII_SIBT_*`).

use crate::ifr::IfrSchema;
use serde::Serialize;
use std::collections::HashMap;

const SIBT_END: u8 = 0x00;
const SIBT_STRING_UCS2: u8 = 0x14;
const SIBT_STRING_UCS2_FONT: u8 = 0x15;
const SIBT_STRINGS_UCS2: u8 = 0x16;
const SIBT_DUPLICATE: u8 = 0x20;
const SIBT_SKIP2: u8 = 0x21;
const SIBT_SKIP1: u8 = 0x22;
const SIBT_EXT1: u8 = 0x28;
const SIBT_EXT2: u8 = 0x29;
const SIBT_EXT4: u8 = 0x2A;

const HII_PACKAGE_STRINGS: u8 = 0x04;

fn read_ucs2(buf: &[u8], at: usize) -> Option<(String, usize)> {
    let mut units: Vec<u16> = Vec::new();
    let mut p = at;
    loop {
        if p + 2 > buf.len() {
            return Some((String::from_utf16_lossy(&units), buf.len()));
        }
        let unit = u16::from_le_bytes([buf[p], buf[p + 1]]);
        p += 2;
        if unit == 0 {
            return Some((String::from_utf16_lossy(&units), p));
        }
        units.push(unit);
    }
}

/// Parse a sequence of HII String Information Blocks into a `string_id -> text` map.
///
/// String IDs start at 1. Stops safely on unknown or truncated blocks.
pub fn parse_string_blocks(buf: &[u8]) -> HashMap<u16, String> {
    let mut map = HashMap::new();
    let mut current_id: u16 = 1;
    let mut pos = 0usize;
    while pos < buf.len() {
        let block = buf[pos];
        match block {
            SIBT_END => break,
            SIBT_STRING_UCS2 => {
                let Some((text, next)) = read_ucs2(buf, pos + 1) else {
                    break;
                };
                map.insert(current_id, text);
                current_id = current_id.wrapping_add(1);
                pos = next;
            }
            SIBT_STRING_UCS2_FONT => {
                let Some((text, next)) = read_ucs2(buf, pos + 2) else {
                    break;
                };
                map.insert(current_id, text);
                current_id = current_id.wrapping_add(1);
                pos = next;
            }
            SIBT_STRINGS_UCS2 => {
                if pos + 3 > buf.len() {
                    break;
                }
                let count = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]);
                let mut p = pos + 3;
                for _ in 0..count {
                    let Some((text, next)) = read_ucs2(buf, p) else {
                        break;
                    };
                    map.insert(current_id, text);
                    current_id = current_id.wrapping_add(1);
                    p = next;
                }
                pos = p;
            }
            SIBT_DUPLICATE => {
                if pos + 3 > buf.len() {
                    break;
                }
                let src = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]);
                let text = map.get(&src).cloned().unwrap_or_default();
                map.insert(current_id, text);
                current_id = current_id.wrapping_add(1);
                pos += 3;
            }
            SIBT_SKIP2 => {
                if pos + 3 > buf.len() {
                    break;
                }
                let skip = u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]);
                current_id = current_id.wrapping_add(skip);
                pos += 3;
            }
            SIBT_SKIP1 => {
                if pos + 2 > buf.len() {
                    break;
                }
                let skip = buf[pos + 1] as u16;
                current_id = current_id.wrapping_add(skip);
                pos += 2;
            }
            SIBT_EXT1 => {
                let len = *buf.get(pos + 2).unwrap_or(&0) as usize;
                if len == 0 {
                    break;
                }
                pos += len;
            }
            SIBT_EXT2 => {
                if pos + 4 > buf.len() {
                    break;
                }
                let len = u16::from_le_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
                if len == 0 {
                    break;
                }
                pos += len;
            }
            SIBT_EXT4 => {
                if pos + 6 > buf.len() {
                    break;
                }
                let len =
                    u32::from_le_bytes([buf[pos + 2], buf[pos + 3], buf[pos + 4], buf[pos + 5]])
                        as usize;
                if len == 0 {
                    break;
                }
                pos += len;
            }
            _ => break,
        }
    }
    map
}

/// Decoded HII `STRINGS` package containing its RFC 4646 language tag and string table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StringPackage {
    pub language: String,
    #[serde(skip)]
    pub strings: HashMap<u16, String>,
}

/// Parse a single HII `STRINGS` package (`EFI_HII_STRING_PACKAGE_HDR` + SIBT blocks).
///
/// Returns `None` if the package header is invalid or not of type `STRINGS`.
pub fn parse_string_package(buf: &[u8]) -> Option<StringPackage> {
    if buf.len() < 12 {
        return None;
    }
    let header = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let length = (header & 0x00FF_FFFF) as usize;
    let package_type = (header >> 24) as u8;
    if package_type != HII_PACKAGE_STRINGS {
        return None;
    }
    let string_info_offset = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    // Language string starts at offset 46 (after header, hdrSize, stringInfoOffset,
    // LanguageWindow[16], and LanguageName).
    let language = buf
        .get(46..)
        .map(|rest| {
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).into_owned()
        })
        .unwrap_or_default();
    let end = length.min(buf.len());
    let blocks = buf.get(string_info_offset..end)?;
    Some(StringPackage {
        language,
        strings: parse_string_blocks(blocks),
    })
}

/// Parse consecutive HII packages, returning all valid `STRINGS` packages.
pub fn parse_string_packages(buf: &[u8]) -> Vec<StringPackage> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= buf.len() {
        let header = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        let length = (header & 0x00FF_FFFF) as usize;
        if length < 4 || pos + length > buf.len() {
            break;
        }
        if let Some(pkg) = parse_string_package(&buf[pos..pos + length]) {
            out.push(pkg);
        }
        pos += length;
    }
    out
}

/// Select the English string table (`en*`) if present, otherwise the first package.
pub fn preferred_strings(packages: &[StringPackage]) -> HashMap<u16, String> {
    packages
        .iter()
        .find(|p| p.language.to_ascii_lowercase().starts_with("en"))
        .or_else(|| packages.first())
        .map(|p| p.strings.clone())
        .unwrap_or_default()
}

/// IFR question paired with resolved prompt and help strings.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedQuestion {
    pub question_id: u16,
    pub offset: u16,
    pub width: u8,
    pub name: String,
    pub help: String,
    pub guarded: bool,
}

/// Resolve prompt and help string IDs in `schema` using `strings`.
///
/// Missing or empty prompt strings fall back to `"#<id>"`.
pub fn resolve_questions(
    schema: &IfrSchema,
    strings: &HashMap<u16, String>,
) -> Vec<ResolvedQuestion> {
    schema
        .questions
        .iter()
        .map(|q| ResolvedQuestion {
            question_id: q.question_id,
            offset: q.offset,
            width: q.width,
            name: strings
                .get(&q.prompt_string_id)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("#{}", q.prompt_string_id)),
            help: strings.get(&q.help_string_id).cloned().unwrap_or_default(),
            guarded: q.guarded,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ucs2(text: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for u in text.encode_utf16() {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v.extend_from_slice(&[0, 0]);
        v
    }

    #[test]
    fn parses_sequential_ucs2_strings() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("Package C-State Limit"));
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("ErP Ready"));
        blocks.push(SIBT_END);
        let map = parse_string_blocks(&blocks);
        assert_eq!(
            map.get(&1).map(String::as_str),
            Some("Package C-State Limit")
        );
        assert_eq!(map.get(&2).map(String::as_str), Some("ErP Ready"));
    }

    #[test]
    fn skip_advances_string_ids() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("First"));
        blocks.push(SIBT_SKIP2);
        blocks.extend_from_slice(&5u16.to_le_bytes());
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("Seventh"));
        blocks.push(SIBT_END);
        let map = parse_string_blocks(&blocks);
        assert_eq!(map.get(&1).map(String::as_str), Some("First"));
        assert_eq!(map.get(&7).map(String::as_str), Some("Seventh"));
        assert!(!map.contains_key(&2));
    }

    #[test]
    fn skip1_advances_by_bytes() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("A"));
        blocks.push(SIBT_SKIP1);
        blocks.push(3);
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("E"));
        blocks.push(SIBT_END);
        let map = parse_string_blocks(&blocks);
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        assert_eq!(map.get(&5).map(String::as_str), Some("E"));
    }

    #[test]
    fn strings_ucs2_block_assigns_multiple_ids() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRINGS_UCS2);
        blocks.extend_from_slice(&3u16.to_le_bytes());
        blocks.extend(ucs2("Auto"));
        blocks.extend(ucs2("Enabled"));
        blocks.extend(ucs2("Disabled"));
        blocks.push(SIBT_END);
        let map = parse_string_blocks(&blocks);
        assert_eq!(map.get(&1).map(String::as_str), Some("Auto"));
        assert_eq!(map.get(&2).map(String::as_str), Some("Enabled"));
        assert_eq!(map.get(&3).map(String::as_str), Some("Disabled"));
    }

    #[test]
    fn ext2_block_is_skipped_by_length() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("Before"));
        blocks.push(SIBT_EXT2);
        blocks.push(0x99);
        blocks.extend_from_slice(&6u16.to_le_bytes());
        blocks.extend_from_slice(&[0xAA, 0xBB]);
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("After"));
        blocks.push(SIBT_END);
        let map = parse_string_blocks(&blocks);
        assert_eq!(map.get(&1).map(String::as_str), Some("Before"));
        assert_eq!(map.get(&2).map(String::as_str), Some("After"));
    }

    #[test]
    fn unknown_block_stops_safely() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("Kept"));
        blocks.push(0x7F);
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("Lost"));
        let map = parse_string_blocks(&blocks);
        assert_eq!(map.get(&1).map(String::as_str), Some("Kept"));
        assert!(!map.contains_key(&2));
    }

    #[test]
    fn truncated_input_never_panics() {
        let mut blocks = vec![SIBT_STRING_UCS2];
        blocks.extend_from_slice(&[0x41, 0x00, 0x42]);
        let _ = parse_string_blocks(&blocks);
        let junk: Vec<u8> = (0..400u16).map(|i| (i % 251) as u8).collect();
        let _ = parse_string_blocks(&junk);
    }

    #[test]
    fn resolve_questions_maps_names() {
        use crate::ifr::{IfrQuestion, IfrQuestionKind};
        let mut schema = IfrSchema::default();
        schema.questions.push(IfrQuestion {
            question_id: 0x10,
            var_store_id: 3,
            offset: 4,
            width: 1,
            kind: IfrQuestionKind::OneOf,
            prompt_string_id: 1,
            help_string_id: 2,
            options: Vec::new(),
            min: None,
            max: None,
            step: None,
            default_value: None,
            guarded: true,
            guard_conditions: Vec::new(),
        });
        let mut strings = HashMap::new();
        strings.insert(1u16, "Package C-State Limit".to_string());
        strings.insert(2u16, "Controls the deepest package C-state.".to_string());
        let resolved = resolve_questions(&schema, &strings);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name, "Package C-State Limit");
        assert_eq!(resolved[0].help, "Controls the deepest package C-state.");
        assert!(resolved[0].guarded);
    }

    #[test]
    fn resolve_falls_back_when_string_missing() {
        use crate::ifr::{IfrQuestion, IfrQuestionKind};
        let mut schema = IfrSchema::default();
        schema.questions.push(IfrQuestion {
            question_id: 0x11,
            var_store_id: 3,
            offset: 6,
            width: 1,
            kind: IfrQuestionKind::Checkbox,
            prompt_string_id: 4212,
            help_string_id: 0,
            options: Vec::new(),
            min: None,
            max: None,
            step: None,
            default_value: None,
            guarded: false,
            guard_conditions: Vec::new(),
        });
        let resolved = resolve_questions(&schema, &HashMap::new());
        assert_eq!(resolved[0].name, "#4212");
        assert_eq!(resolved[0].help, "");
    }

    #[test]
    fn preferred_strings_picks_english() {
        let packages = vec![
            StringPackage {
                language: "fr-FR".into(),
                strings: HashMap::from([(1, "Bonjour".to_string())]),
            },
            StringPackage {
                language: "en-US".into(),
                strings: HashMap::from([(1, "Hello".to_string())]),
            },
        ];
        assert_eq!(
            preferred_strings(&packages).get(&1).map(String::as_str),
            Some("Hello")
        );
    }

    #[test]
    fn full_string_package_parses_language_and_blocks() {
        let mut blocks = Vec::new();
        blocks.push(SIBT_STRING_UCS2);
        blocks.extend(ucs2("XMP Profile"));
        blocks.push(SIBT_END);

        let mut pkg = Vec::new();
        pkg.extend_from_slice(&[0, 0, 0, 0]);
        pkg.extend_from_slice(&0u32.to_le_bytes());
        let string_info_offset_pos = pkg.len();
        pkg.extend_from_slice(&0u32.to_le_bytes());
        pkg.extend_from_slice(&[0u8; 32 + 2]);
        assert_eq!(pkg.len(), 46);
        pkg.extend_from_slice(b"en-US\0");
        let blocks_offset = pkg.len();
        pkg.extend_from_slice(&blocks);
        pkg[string_info_offset_pos..string_info_offset_pos + 4]
            .copy_from_slice(&(blocks_offset as u32).to_le_bytes());
        let header = (pkg.len() as u32 & 0x00FF_FFFF) | ((HII_PACKAGE_STRINGS as u32) << 24);
        pkg[0..4].copy_from_slice(&header.to_le_bytes());

        let parsed = parse_string_package(&pkg).unwrap();
        assert_eq!(parsed.language, "en-US");
        assert_eq!(
            parsed.strings.get(&1).map(String::as_str),
            Some("XMP Profile")
        );

        let all = parse_string_packages(&pkg);
        assert_eq!(all.len(), 1);
        assert_eq!(
            preferred_strings(&all).get(&1).map(String::as_str),
            Some("XMP Profile")
        );
    }
}
