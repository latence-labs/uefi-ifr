//! UEFI IFR (Internal Forms Representation) bytecode parser and write validator.
//!
//! Reference: UEFI Specification §33 (HII).

use serde::Serialize;
use thiserror::Error;

// EFI_IFR_* opcodes (UEFI Spec §33.3.8).
const OP_ONE_OF: u8 = 0x05;
const OP_CHECKBOX: u8 = 0x06;
const OP_NUMERIC: u8 = 0x07;
const OP_ONE_OF_OPTION: u8 = 0x09;
const OP_SUPPRESS_IF: u8 = 0x0A;
const OP_EQ_ID_VAL: u8 = 0x12;
const OP_EQ_ID_ID: u8 = 0x13;
const OP_EQ_ID_LIST: u8 = 0x14;
const OP_AND: u8 = 0x15;
const OP_OR: u8 = 0x16;
const OP_NOT: u8 = 0x17;
const OP_GRAY_OUT_IF: u8 = 0x19;
const OP_DISABLE_IF: u8 = 0x1E;
const OP_VARSTORE: u8 = 0x24;
const OP_END: u8 = 0x29;
const OP_TRUE: u8 = 0x46;
const OP_FALSE: u8 = 0x47;
const OP_DEFAULT: u8 = 0x5B;

// EFI_IFR_OP_HEADER: OpCode(1) + Length:7 | Scope:1 (1).
const OP_HEADER_LEN: usize = 2;
// EFI_IFR_QUESTION_HEADER: Prompt(2) + Help(2) + QuestionId(2) + VarStoreId(2) + VarOffset(2).
const QUESTION_HEADER_LEN: usize = 10;

/// Kind of writable IFR question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum IfrQuestionKind {
    OneOf,
    Checkbox,
    Numeric,
}

/// Option belonging to an `EFI_IFR_ONE_OF` question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IfrOption {
    pub value: u64,
    pub text_string_id: u16,
}

/// UEFI variable store (`EFI_IFR_VARSTORE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IfrVarStore {
    pub id: u16,
    pub guid: [u8; 16],
    pub size: u16,
    pub name: String,
}

/// Guard expression AST from `SuppressIf`, `GrayOutIf`, or `DisableIf` scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum IfrCondition {
    Unknown,
    True,
    False,
    EqIdVal {
        question_id: u16,
        value: u64,
    },
    EqIdId {
        left_question_id: u16,
        right_question_id: u16,
    },
    EqIdList {
        question_id: u16,
        values: Vec<u64>,
    },
    Not {
        expr: Box<IfrCondition>,
    },
    And {
        left: Box<IfrCondition>,
        right: Box<IfrCondition>,
    },
    Or {
        left: Box<IfrCondition>,
        right: Box<IfrCondition>,
    },
}

/// Decoded IFR question (`ONE_OF`, `CHECKBOX`, or `NUMERIC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IfrQuestion {
    pub question_id: u16,
    pub var_store_id: u16,
    /// Byte offset inside the backing varstore.
    pub offset: u16,
    /// Value width in bytes (1, 2, 4, or 8).
    pub width: u8,
    pub kind: IfrQuestionKind,
    pub prompt_string_id: u16,
    pub help_string_id: u16,
    /// Legal options for `OneOf` questions; empty otherwise.
    pub options: Vec<IfrOption>,
    /// Minimum bound for `Numeric` questions.
    pub min: Option<u64>,
    /// Maximum bound for `Numeric` questions.
    pub max: Option<u64>,
    /// Step size for `Numeric` questions.
    pub step: Option<u64>,
    /// Default value declared via `EFI_IFR_DEFAULT`, if present.
    pub default_value: Option<u64>,
    /// True when nested inside a `SuppressIf`, `GrayOutIf`, or `DisableIf` scope.
    pub guarded: bool,
    /// Conditions collected from enclosing guard scopes.
    pub guard_conditions: Vec<IfrCondition>,
}

/// Parsed IFR schema containing varstores and questions.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IfrSchema {
    pub var_stores: Vec<IfrVarStore>,
    pub questions: Vec<IfrQuestion>,
}

impl IfrSchema {
    /// Look up a varstore by ID.
    pub fn var_store(&self, id: u16) -> Option<&IfrVarStore> {
        self.var_stores.iter().find(|vs| vs.id == id)
    }

    /// Look up a question by question ID.
    pub fn question(&self, question_id: u16) -> Option<&IfrQuestion> {
        self.questions.iter().find(|q| q.question_id == question_id)
    }
}

/// Reason a candidate write value was rejected by validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Error)]
#[serde(rename_all = "camelCase")]
pub enum WriteRejection {
    #[error("question is guarded by an active or unevaluated condition")]
    Guarded,
    #[error("value is not in the question's option set")]
    NotInOptionSet,
    #[error("value is out of the numeric range")]
    OutOfRange,
    #[error("value is not aligned to the numeric step")]
    NotOnStep,
    #[error("checkbox value must be 0 or 1")]
    NotBoolean,
    #[error("value exceeds the field width")]
    ExceedsWidth,
}

fn read_question_value(schema: &IfrSchema, blob: &[u8], question_id: u16) -> Option<u64> {
    let question = schema.question(question_id)?;
    read_uint(blob, question.offset as usize, question.width as usize)
}

/// Evaluate an [`IfrCondition`] against a varstore byte slice.
///
/// Returns `None` when the condition cannot be evaluated from the provided data.
pub fn evaluate_condition(
    condition: &IfrCondition,
    schema: &IfrSchema,
    blob: &[u8],
) -> Option<bool> {
    match condition {
        IfrCondition::Unknown => None,
        IfrCondition::True => Some(true),
        IfrCondition::False => Some(false),
        IfrCondition::EqIdVal { question_id, value } => {
            Some(read_question_value(schema, blob, *question_id)? == *value)
        }
        IfrCondition::EqIdId {
            left_question_id,
            right_question_id,
        } => Some(
            read_question_value(schema, blob, *left_question_id)?
                == read_question_value(schema, blob, *right_question_id)?,
        ),
        IfrCondition::EqIdList {
            question_id,
            values,
        } => {
            let current = read_question_value(schema, blob, *question_id)?;
            Some(values.contains(&current))
        }
        IfrCondition::Not { expr } => Some(!evaluate_condition(expr, schema, blob)?),
        IfrCondition::And { left, right } => Some(
            evaluate_condition(left, schema, blob)? && evaluate_condition(right, schema, blob)?,
        ),
        IfrCondition::Or { left, right } => Some(
            evaluate_condition(left, schema, blob)? || evaluate_condition(right, schema, blob)?,
        ),
    }
}

/// Return `true` if `question` is currently guarded against writes given `blob`.
///
/// Unknown or unevaluated conditions are treated conservatively as guarded.
pub fn question_is_guarded_now(question: &IfrQuestion, schema: &IfrSchema, blob: &[u8]) -> bool {
    if !question.guarded {
        return false;
    }
    if question.guard_conditions.is_empty() {
        return true;
    }
    question
        .guard_conditions
        .iter()
        .any(|condition| evaluate_condition(condition, schema, blob) != Some(false))
}

/// Validate a candidate write value without evaluating runtime guard conditions.
///
/// Any question with `guarded == true` is rejected with [`WriteRejection::Guarded`].
pub fn validate_write(question: &IfrQuestion, value: u64) -> Result<(), WriteRejection> {
    if question.guarded {
        return Err(WriteRejection::Guarded);
    }
    validate_write_domain(question, value)
}

/// Validate a candidate write value, evaluating guard conditions against `blob`.
pub fn validate_write_with_state(
    question: &IfrQuestion,
    schema: &IfrSchema,
    blob: &[u8],
    value: u64,
) -> Result<(), WriteRejection> {
    if question_is_guarded_now(question, schema, blob) {
        return Err(WriteRejection::Guarded);
    }
    validate_write_domain(question, value)
}

fn validate_write_domain(question: &IfrQuestion, value: u64) -> Result<(), WriteRejection> {
    if question.width < 8 && value > max_for_width(question.width) {
        return Err(WriteRejection::ExceedsWidth);
    }
    match question.kind {
        IfrQuestionKind::Checkbox => {
            if value > 1 {
                return Err(WriteRejection::NotBoolean);
            }
            Ok(())
        }
        IfrQuestionKind::OneOf => {
            if question.options.iter().any(|opt| opt.value == value) {
                Ok(())
            } else {
                Err(WriteRejection::NotInOptionSet)
            }
        }
        IfrQuestionKind::Numeric => {
            let min = question.min.unwrap_or(0);
            let max = question
                .max
                .unwrap_or_else(|| max_for_width(question.width));
            if value < min || value > max {
                return Err(WriteRejection::OutOfRange);
            }
            if let Some(step) = question.step {
                if step > 1 && value.wrapping_sub(min) % step != 0 {
                    return Err(WriteRejection::NotOnStep);
                }
            }
            Ok(())
        }
    }
}

fn max_for_width(width: u8) -> u64 {
    match width {
        1 => u8::MAX as u64,
        2 => u16::MAX as u64,
        4 => u32::MAX as u64,
        _ => u64::MAX,
    }
}

// EFI_IFR_NUMERIC_SIZE (low 2 bits of Flags) -> byte width.
fn width_from_size_flags(flags: u8) -> u8 {
    match flags & 0x03 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    }
}

fn read_uint(buf: &[u8], at: usize, width: usize) -> Option<u64> {
    if width > 8 {
        return None;
    }
    let end = at.checked_add(width)?;
    let slice = buf.get(at..end)?;
    let mut value: u64 = 0;
    for (i, byte) in slice.iter().enumerate() {
        value |= (*byte as u64) << (8 * i);
    }
    Some(value)
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    read_uint(buf, at, 2).map(|v| v as u16)
}

/// Parse an IFR opcode stream into an [`IfrSchema`].
///
/// Stops cleanly on truncated or malformed opcodes and returns the partial schema.
pub fn parse_ifr(buf: &[u8]) -> IfrSchema {
    let mut schema = IfrSchema::default();
    let mut scopes: Vec<ScopeFrame> = Vec::new();
    let mut open_question: Option<usize> = None;
    let mut open_one_of: Option<usize> = None;

    let mut pos = 0usize;
    while pos + OP_HEADER_LEN <= buf.len() {
        let opcode = buf[pos];
        let length = (buf[pos + 1] & 0x7F) as usize;
        let scope = (buf[pos + 1] & 0x80) != 0;
        if length < OP_HEADER_LEN || pos + length > buf.len() {
            break;
        }
        let body = &buf[pos..pos + length];
        let guard_conditions = current_guard_conditions(&scopes);
        let guarded_now = !guard_conditions.is_empty();

        match opcode {
            OP_VARSTORE => {
                if let Some(vs) = parse_varstore(body) {
                    schema.var_stores.push(vs);
                }
                open_one_of = None;
            }
            OP_ONE_OF => {
                if let Some(q) =
                    parse_question(body, IfrQuestionKind::OneOf, guarded_now, guard_conditions)
                {
                    schema.questions.push(q);
                    let idx = schema.questions.len() - 1;
                    open_question = if scope { Some(idx) } else { None };
                    open_one_of = Some(idx);
                } else {
                    open_question = None;
                    open_one_of = None;
                }
            }
            OP_CHECKBOX => {
                if let Some(mut q) = parse_question(
                    body,
                    IfrQuestionKind::Checkbox,
                    guarded_now,
                    guard_conditions,
                ) {
                    q.width = 1;
                    schema.questions.push(q);
                    open_question = if scope {
                        Some(schema.questions.len() - 1)
                    } else {
                        None
                    };
                } else {
                    open_question = None;
                }
                open_one_of = None;
            }
            OP_NUMERIC => {
                if let Some(q) = parse_numeric(body, guarded_now, guard_conditions) {
                    schema.questions.push(q);
                    open_question = if scope {
                        Some(schema.questions.len() - 1)
                    } else {
                        None
                    };
                } else {
                    open_question = None;
                }
                open_one_of = None;
            }
            OP_ONE_OF_OPTION => {
                if let (Some(idx), Some(opt)) = (open_one_of, parse_one_of_option(body)) {
                    schema.questions[idx].options.push(opt);
                }
            }
            OP_DEFAULT => {
                if let (Some(idx), Some(default_value)) = (open_question, parse_default(body)) {
                    if schema.questions[idx].default_value.is_none() {
                        schema.questions[idx].default_value = Some(default_value);
                    }
                }
            }
            _ => apply_expression_opcode(&mut scopes, opcode, body),
        }

        if scope {
            let conditional = matches!(opcode, OP_SUPPRESS_IF | OP_GRAY_OUT_IF | OP_DISABLE_IF);
            scopes.push(ScopeFrame::new(conditional));
        }
        if opcode == OP_END {
            scopes.pop();
            open_question = None;
            open_one_of = None;
        }

        pos += length;
    }

    schema
}

#[derive(Debug, Clone)]
struct ScopeFrame {
    conditional: bool,
    stack: Vec<IfrCondition>,
    unknown: bool,
}

impl ScopeFrame {
    fn new(conditional: bool) -> Self {
        Self {
            conditional,
            stack: Vec::new(),
            unknown: false,
        }
    }

    fn condition(&self) -> IfrCondition {
        if !self.conditional {
            return IfrCondition::False;
        }
        if self.unknown || self.stack.len() != 1 {
            IfrCondition::Unknown
        } else {
            self.stack[0].clone()
        }
    }
}

fn current_guard_conditions(scopes: &[ScopeFrame]) -> Vec<IfrCondition> {
    scopes
        .iter()
        .filter(|scope| scope.conditional)
        .map(ScopeFrame::condition)
        .collect()
}

fn apply_expression_opcode(scopes: &mut [ScopeFrame], opcode: u8, body: &[u8]) {
    let Some(scope) = scopes.iter_mut().rev().find(|scope| scope.conditional) else {
        return;
    };
    let parsed = match opcode {
        OP_EQ_ID_VAL => {
            let Some(question_id) = read_u16(body, OP_HEADER_LEN) else {
                scope.unknown = true;
                return;
            };
            let Some(value) = read_u16(body, OP_HEADER_LEN + 2).map(u64::from) else {
                scope.unknown = true;
                return;
            };
            Some(IfrCondition::EqIdVal { question_id, value })
        }
        OP_EQ_ID_ID => {
            let Some(left_question_id) = read_u16(body, OP_HEADER_LEN) else {
                scope.unknown = true;
                return;
            };
            let Some(right_question_id) = read_u16(body, OP_HEADER_LEN + 2) else {
                scope.unknown = true;
                return;
            };
            Some(IfrCondition::EqIdId {
                left_question_id,
                right_question_id,
            })
        }
        OP_EQ_ID_LIST => {
            let Some(question_id) = read_u16(body, OP_HEADER_LEN) else {
                scope.unknown = true;
                return;
            };
            let Some(list_len) = read_u16(body, OP_HEADER_LEN + 2) else {
                scope.unknown = true;
                return;
            };
            let mut values = Vec::with_capacity(list_len as usize);
            let mut at = OP_HEADER_LEN + 4;
            for _ in 0..list_len {
                let Some(value) = read_u16(body, at) else {
                    scope.unknown = true;
                    return;
                };
                values.push(value as u64);
                at += 2;
            }
            Some(IfrCondition::EqIdList {
                question_id,
                values,
            })
        }
        OP_TRUE => Some(IfrCondition::True),
        OP_FALSE => Some(IfrCondition::False),
        OP_NOT => {
            let Some(expr) = scope.stack.pop() else {
                scope.unknown = true;
                return;
            };
            Some(IfrCondition::Not {
                expr: Box::new(expr),
            })
        }
        OP_AND | OP_OR => {
            let Some(right) = scope.stack.pop() else {
                scope.unknown = true;
                return;
            };
            let Some(left) = scope.stack.pop() else {
                scope.unknown = true;
                return;
            };
            if opcode == OP_AND {
                Some(IfrCondition::And {
                    left: Box::new(left),
                    right: Box::new(right),
                })
            } else {
                Some(IfrCondition::Or {
                    left: Box::new(left),
                    right: Box::new(right),
                })
            }
        }
        _ => {
            if !is_non_expression_opcode(opcode) {
                scope.unknown = true;
            }
            None
        }
    };
    if let Some(condition) = parsed {
        scope.stack.push(condition);
    }
}

fn is_non_expression_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_VARSTORE
            | OP_ONE_OF
            | OP_CHECKBOX
            | OP_NUMERIC
            | OP_ONE_OF_OPTION
            | OP_DEFAULT
            | OP_SUPPRESS_IF
            | OP_GRAY_OUT_IF
            | OP_DISABLE_IF
            | OP_END
    )
}

// EFI_IFR_VARSTORE: Header(2) + Guid(16) + VarStoreId(2) + Size(2) + Name[](NUL).
fn parse_varstore(body: &[u8]) -> Option<IfrVarStore> {
    let guid_at = OP_HEADER_LEN;
    let guid: [u8; 16] = body.get(guid_at..guid_at + 16)?.try_into().ok()?;
    let id = read_u16(body, guid_at + 16)?;
    let size = read_u16(body, guid_at + 18)?;
    let name_bytes = body.get(guid_at + 20..)?;
    let end = name_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_bytes.len());
    let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
    Some(IfrVarStore {
        id,
        guid,
        size,
        name,
    })
}

fn parse_question(
    body: &[u8],
    kind: IfrQuestionKind,
    guarded: bool,
    guard_conditions: Vec<IfrCondition>,
) -> Option<IfrQuestion> {
    let q_at = OP_HEADER_LEN;
    if body.len() < q_at + QUESTION_HEADER_LEN {
        return None;
    }
    let prompt_string_id = read_u16(body, q_at)?;
    let help_string_id = read_u16(body, q_at + 2)?;
    let question_id = read_u16(body, q_at + 4)?;
    let var_store_id = read_u16(body, q_at + 6)?;
    let offset = read_u16(body, q_at + 8)?;
    let width = match kind {
        IfrQuestionKind::Checkbox => 1,
        IfrQuestionKind::OneOf => body
            .get(q_at + QUESTION_HEADER_LEN)
            .map(|flags| width_from_size_flags(*flags))
            .unwrap_or(1),
        IfrQuestionKind::Numeric => 1,
    };
    Some(IfrQuestion {
        question_id,
        var_store_id,
        offset,
        width,
        kind,
        prompt_string_id,
        help_string_id,
        options: Vec::new(),
        min: None,
        max: None,
        step: None,
        default_value: None,
        guarded,
        guard_conditions,
    })
}

fn parse_numeric(
    body: &[u8],
    guarded: bool,
    guard_conditions: Vec<IfrCondition>,
) -> Option<IfrQuestion> {
    let mut q = parse_question(body, IfrQuestionKind::Numeric, guarded, guard_conditions)?;
    let flags_at = OP_HEADER_LEN + QUESTION_HEADER_LEN;
    let flags = *body.get(flags_at)?;
    let width = width_from_size_flags(flags);
    q.width = width;
    let data_at = flags_at + 1;
    q.min = read_uint(body, data_at, width as usize);
    q.max = read_uint(body, data_at + width as usize, width as usize);
    q.step = read_uint(body, data_at + 2 * width as usize, width as usize);
    Some(q)
}

// EFI_IFR_ONE_OF_OPTION: Header(2) + Option(2) + Flags(1) + Type(1) + Value(var).
fn parse_one_of_option(body: &[u8]) -> Option<IfrOption> {
    let text_string_id = read_u16(body, OP_HEADER_LEN)?;
    let type_at = OP_HEADER_LEN + 3;
    let width = value_width(*body.get(type_at)?)?;
    let value = read_uint(body, type_at + 1, width)?;
    Some(IfrOption {
        value,
        text_string_id,
    })
}

// EFI_IFR_DEFAULT: Header(2) + DefaultId(2) + Type(1) + Value(var).
fn parse_default(body: &[u8]) -> Option<u64> {
    let width = value_width(*body.get(OP_HEADER_LEN + 2)?)?;
    read_uint(body, OP_HEADER_LEN + 3, width)
}

// EFI_IFR_TYPE_NUM_SIZE_{8,16,32,64} / BOOLEAN -> byte width.
fn value_width(value_type: u8) -> Option<usize> {
    match value_type {
        0 => Some(1),
        1 => Some(2),
        2 => Some(4),
        3 => Some(8),
        4 => Some(1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(op: u8, len: u8, scope: bool) -> Vec<u8> {
        vec![op, (len & 0x7F) | if scope { 0x80 } else { 0 }]
    }

    fn qhdr(prompt: u16, help: u16, qid: u16, vs: u16, offset: u16) -> Vec<u8> {
        let mut v = Vec::new();
        for x in [prompt, help, qid, vs, offset] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v
    }

    fn varstore_op(id: u16, size: u16, name: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        let len = (OP_HEADER_LEN + body.len()) as u8;
        let mut op = hdr(OP_VARSTORE, len, false);
        op.extend_from_slice(&body);
        op
    }

    fn one_of_option(text_id: u16, value: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&text_id.to_le_bytes());
        body.push(0);
        body.push(0);
        body.push(value);
        let len = (OP_HEADER_LEN + body.len()) as u8;
        let mut op = hdr(OP_ONE_OF_OPTION, len, false);
        op.extend_from_slice(&body);
        op
    }

    fn one_of(qid: u16, vs: u16, offset: u16, scope: bool) -> Vec<u8> {
        let mut body = qhdr(1, 2, qid, vs, offset);
        body.push(0);
        let len = (OP_HEADER_LEN + body.len()) as u8;
        let mut op = hdr(OP_ONE_OF, len, scope);
        op.extend_from_slice(&body);
        op
    }

    fn checkbox(qid: u16, vs: u16, offset: u16) -> Vec<u8> {
        let mut body = qhdr(1, 2, qid, vs, offset);
        body.push(0);
        let len = (OP_HEADER_LEN + body.len()) as u8;
        let mut op = hdr(OP_CHECKBOX, len, false);
        op.extend_from_slice(&body);
        op
    }

    fn numeric(qid: u16, vs: u16, offset: u16, min: u16, max: u16, step: u16) -> Vec<u8> {
        let mut body = qhdr(1, 2, qid, vs, offset);
        body.push(0x01);
        body.extend_from_slice(&min.to_le_bytes());
        body.extend_from_slice(&max.to_le_bytes());
        body.extend_from_slice(&step.to_le_bytes());
        let len = (OP_HEADER_LEN + body.len()) as u8;
        let mut op = hdr(OP_NUMERIC, len, false);
        op.extend_from_slice(&body);
        op
    }

    fn end_op() -> Vec<u8> {
        hdr(OP_END, OP_HEADER_LEN as u8, false)
    }

    fn eq_id_val(question_id: u16, value: u16) -> Vec<u8> {
        let mut op = hdr(OP_EQ_ID_VAL, 6, false);
        op.extend(question_id.to_le_bytes());
        op.extend(value.to_le_bytes());
        op
    }

    fn default_u8(value: u8) -> Vec<u8> {
        let mut op = hdr(OP_DEFAULT, 6, false);
        op.extend(0u16.to_le_bytes());
        op.push(0);
        op.push(value);
        op
    }

    #[test]
    fn parses_varstore() {
        let schema = parse_ifr(&varstore_op(3, 512, "Setup"));
        assert_eq!(schema.var_stores.len(), 1);
        let vs = &schema.var_stores[0];
        assert_eq!(vs.id, 3);
        assert_eq!(vs.size, 512);
        assert_eq!(vs.name, "Setup");
    }

    #[test]
    fn parses_one_of_with_options() {
        let mut ifr = one_of(0x10, 3, 0x2A, true);
        ifr.extend(one_of_option(100, 0));
        ifr.extend(one_of_option(101, 1));
        ifr.extend(one_of_option(102, 2));
        ifr.extend(end_op());
        let schema = parse_ifr(&ifr);
        assert_eq!(schema.questions.len(), 1);
        let q = &schema.questions[0];
        assert_eq!(q.kind, IfrQuestionKind::OneOf);
        assert_eq!(q.question_id, 0x10);
        assert_eq!(q.var_store_id, 3);
        assert_eq!(q.offset, 0x2A);
        assert_eq!(q.width, 1);
        assert_eq!(q.options.len(), 3);
        assert_eq!(q.options[2].value, 2);
        assert!(!q.guarded);
    }

    #[test]
    fn parses_numeric_bounds() {
        let schema = parse_ifr(&numeric(0x20, 3, 0x40, 800, 6000, 100));
        let q = &schema.questions[0];
        assert_eq!(q.kind, IfrQuestionKind::Numeric);
        assert_eq!(q.width, 2);
        assert_eq!(q.min, Some(800));
        assert_eq!(q.max, Some(6000));
        assert_eq!(q.step, Some(100));
    }

    #[test]
    fn parses_default_value_for_scoped_question() {
        let mut ifr = one_of(0x10, 3, 0x2A, true);
        ifr.extend(one_of_option(100, 0));
        ifr.extend(one_of_option(101, 1));
        ifr.extend(default_u8(1));
        ifr.extend(end_op());
        let schema = parse_ifr(&ifr);
        assert_eq!(schema.question(0x10).unwrap().default_value, Some(1));
    }

    #[test]
    fn marks_questions_under_suppress_if_as_guarded() {
        let mut ifr = hdr(OP_SUPPRESS_IF, OP_HEADER_LEN as u8, true);
        ifr.extend(one_of(0x30, 3, 0x50, true));
        ifr.extend(one_of_option(1, 0));
        ifr.extend(end_op());
        ifr.extend(end_op());
        let schema = parse_ifr(&ifr);
        assert_eq!(schema.questions.len(), 1);
        assert!(
            schema.questions[0].guarded,
            "one_of inside suppress_if must be guarded"
        );
    }

    #[test]
    fn validate_one_of_rejects_value_outside_option_set() {
        let mut ifr = one_of(0x10, 3, 0x2A, true);
        ifr.extend(one_of_option(100, 0));
        ifr.extend(one_of_option(101, 1));
        ifr.extend(end_op());
        let schema = parse_ifr(&ifr);
        let q = &schema.questions[0];
        assert!(validate_write(q, 0).is_ok());
        assert!(validate_write(q, 1).is_ok());
        assert_eq!(validate_write(q, 3), Err(WriteRejection::NotInOptionSet));
    }

    #[test]
    fn validate_numeric_enforces_range_and_step() {
        let schema = parse_ifr(&numeric(0x20, 3, 0x40, 800, 6000, 100));
        let q = &schema.questions[0];
        assert!(validate_write(q, 3000).is_ok());
        assert_eq!(validate_write(q, 7000), Err(WriteRejection::OutOfRange));
        assert_eq!(validate_write(q, 850), Err(WriteRejection::NotOnStep));
    }

    #[test]
    fn validate_checkbox_rejects_non_boolean() {
        let schema = parse_ifr(&checkbox(0x40, 3, 0x60));
        let q = &schema.questions[0];
        assert!(validate_write(q, 0).is_ok());
        assert!(validate_write(q, 1).is_ok());
        assert_eq!(validate_write(q, 2), Err(WriteRejection::NotBoolean));
    }

    #[test]
    fn validate_refuses_guarded_question() {
        let mut ifr = hdr(OP_SUPPRESS_IF, OP_HEADER_LEN as u8, true);
        ifr.extend(one_of(0x30, 3, 0x50, true));
        ifr.extend(one_of_option(1, 0));
        ifr.extend(end_op());
        ifr.extend(end_op());
        let schema = parse_ifr(&ifr);
        assert_eq!(
            validate_write(&schema.questions[0], 0),
            Err(WriteRejection::Guarded)
        );
    }

    #[test]
    fn evaluates_suppress_if_against_current_varstore() {
        let mut ifr = one_of(0x10, 3, 0x00, true);
        ifr.extend(one_of_option(1, 0));
        ifr.extend(one_of_option(2, 1));
        ifr.extend(end_op());
        ifr.extend(hdr(OP_SUPPRESS_IF, OP_HEADER_LEN as u8, true));
        ifr.extend(eq_id_val(0x10, 1));
        ifr.extend(one_of(0x20, 3, 0x01, true));
        ifr.extend(one_of_option(3, 0));
        ifr.extend(one_of_option(4, 1));
        ifr.extend(end_op());
        ifr.extend(end_op());

        let schema = parse_ifr(&ifr);
        let controlled = schema.question(0x20).unwrap();
        assert!(controlled.guarded);
        assert!(matches!(
            controlled.guard_conditions.as_slice(),
            [IfrCondition::EqIdVal {
                question_id: 0x10,
                value: 1
            }]
        ));

        let inactive_condition = vec![0, 0];
        assert!(!question_is_guarded_now(
            controlled,
            &schema,
            &inactive_condition
        ));
        assert!(validate_write_with_state(controlled, &schema, &inactive_condition, 1).is_ok());

        let active_condition = vec![1, 0];
        assert!(question_is_guarded_now(
            controlled,
            &schema,
            &active_condition
        ));
        assert_eq!(
            validate_write_with_state(controlled, &schema, &active_condition, 1),
            Err(WriteRejection::Guarded)
        );
    }

    #[test]
    fn unknown_condition_stays_guarded() {
        let mut ifr = hdr(OP_SUPPRESS_IF, OP_HEADER_LEN as u8, true);
        ifr.extend([0x21, 0x03, 1]);
        ifr.extend(one_of(0x20, 3, 0x01, true));
        ifr.extend(one_of_option(3, 0));
        ifr.extend(one_of_option(4, 1));
        ifr.extend(end_op());
        ifr.extend(end_op());

        let schema = parse_ifr(&ifr);
        let controlled = schema.question(0x20).unwrap();
        assert_eq!(controlled.guard_conditions, vec![IfrCondition::Unknown]);
        assert!(question_is_guarded_now(controlled, &schema, &[0, 0]));
    }

    #[test]
    fn malformed_ifr_never_panics_and_returns_partial() {
        let schema = parse_ifr(&[OP_ONE_OF, 0x7F, 0x00]);
        assert!(schema.questions.is_empty());
        let schema = parse_ifr(&[OP_END, 0x00]);
        assert!(schema.questions.is_empty());
        let junk: Vec<u8> = (0..255u16).map(|i| (i % 251) as u8).collect();
        let _ = parse_ifr(&junk);
    }

    #[test]
    fn full_menu_roundtrip() {
        let mut ifr = varstore_op(3, 1024, "Setup");
        ifr.extend(one_of(0x10, 3, 0x2A, true));
        ifr.extend(one_of_option(100, 0));
        ifr.extend(one_of_option(101, 1));
        ifr.extend(end_op());
        ifr.extend(checkbox(0x11, 3, 0x2C));
        ifr.extend(numeric(0x12, 3, 0x2E, 0, 15, 1));
        let schema = parse_ifr(&ifr);
        assert_eq!(schema.var_stores.len(), 1);
        assert_eq!(schema.questions.len(), 3);
        assert_eq!(schema.question(0x10).unwrap().options.len(), 2);
        assert_eq!(
            schema.question(0x11).unwrap().kind,
            IfrQuestionKind::Checkbox
        );
        assert_eq!(schema.question(0x12).unwrap().max, Some(15));
        assert_eq!(schema.var_store(3).unwrap().name, "Setup");
    }
}
