//! Post-processing of the compiled hook: strip everything the ledger does
//! not need, and report anything that looks wrong.

use anyhow::{bail, Result};
use wasm_encoder::{ExportKind, ExportSection, Module, RawSection};
use wasmparser::{ExternalKind, Operator, Parser, Payload, TypeRef};

/// Every host function named in the official headers.
pub const API: &[&str] = &[
    "_g",
    "accept",
    "rollback",
    "util_raddr",
    "util_accid",
    "util_verify",
    "util_sha512h",
    "util_keylet",
    "sto_validate",
    "sto_subfield",
    "sto_subarray",
    "sto_emplace",
    "sto_erase",
    "etxn_burden",
    "etxn_details",
    "etxn_fee_base",
    "etxn_reserve",
    "etxn_generation",
    "etxn_nonce",
    "emit",
    "float_set",
    "float_multiply",
    "float_mulratio",
    "float_negate",
    "float_compare",
    "float_sum",
    "float_sto",
    "float_sto_set",
    "float_invert",
    "float_divide",
    "float_one",
    "float_mantissa",
    "float_sign",
    "float_int",
    "float_log",
    "float_root",
    "fee_base",
    "ledger_seq",
    "ledger_last_time",
    "ledger_last_hash",
    "ledger_nonce",
    "ledger_keylet",
    "hook_account",
    "hook_hash",
    "hook_param_set",
    "hook_param",
    "hook_again",
    "hook_skip",
    "hook_pos",
    "slot",
    "slot_clear",
    "slot_count",
    "slot_set",
    "slot_size",
    "slot_subarray",
    "slot_subfield",
    "slot_type",
    "slot_float",
    "xpop_slot",
    "state_set",
    "state_foreign_set",
    "state",
    "state_foreign",
    "trace",
    "trace_num",
    "trace_float",
    "otxn_burden",
    "otxn_field",
    "otxn_generation",
    "otxn_id",
    "otxn_type",
    "otxn_slot",
    "otxn_param",
    "meta_slot",
    // legacy (hook-macros header only)
    "float_exponent",
    "float_exponent_set",
    "float_mantissa_set",
    "float_sign_set",
    "otxn_field_txt",
    "slot_id",
    "trace_slot",
    // unstable (xahaud dev header only)
    "prepare",
    "dice",
    "util_random",
];

/// The deepest block nesting the testnet has been seen to accept. A hook
/// nested 35 deep was rejected with temMALFORMED; the exact limit between
/// the two was not measured.
pub const MAX_TESTED_DEPTH: usize = 32;

/// The ledger's limit on a hook's worst-case execution count. On the testnet
/// a hook the node counted at 89144 was refused; this checker's estimate for
/// it was 91692.
pub const MAX_WORST_CASE: u64 = 65535;

#[derive(Default)]
pub struct Report {
    pub imports: Vec<String>,
    pub unknown_imports: Vec<String>,
    pub dropped_exports: Vec<String>,
    pub has_hook: bool,
    pub has_cbak: bool,
    pub has_guard: bool,
    pub loops: usize,
    pub unguarded_loops: usize,
    pub internal_calls: usize,
    pub indirect_calls: usize,
    pub bulk_memory_ops: usize,
    pub functions: usize,
    /// Deepest nesting of blocks, loops and ifs in any function.
    pub max_depth: usize,
    /// Estimate of the ledger's worst-case execution count.
    pub worst_case: u64,
}

impl Report {
    /// Problems that will very likely make the ledger reject the hook.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if !self.has_hook {
            w.push("no exported `hook` function".into());
        }
        if !self.has_guard {
            w.push("`_g` is never imported: call guard!(1) at the top of hook and cbak".into());
        }
        if !self.unknown_imports.is_empty() {
            w.push(format!(
                "imports not in the hook API: {}",
                self.unknown_imports.join(", ")
            ));
        }
        let allowed = self.has_hook as usize + self.has_cbak as usize;
        if self.functions > allowed {
            w.push(format!(
                "{} functions besides hook and cbak ({} calls to them)",
                self.functions - allowed,
                self.internal_calls
            ));
        }
        if self.unguarded_loops > 0 {
            w.push(format!(
                "{} of {} loops do not start with a guard call",
                self.unguarded_loops, self.loops
            ));
        }
        if self.indirect_calls > 0 {
            w.push(format!("{} indirect calls", self.indirect_calls));
        }
        if self.max_depth > MAX_TESTED_DEPTH {
            w.push(format!(
                "blocks are nested {} deep: the testnet accepted hooks nested up to {MAX_TESTED_DEPTH} deep and rejected one nested 35 deep (see the book, \"Nesting depth\")",
                self.max_depth
            ));
        }
        if self.worst_case > MAX_WORST_CASE {
            w.push(format!(
                "worst-case execution count is about {}: the ledger refuses a hook above {MAX_WORST_CASE}. Every instruction counts once, times the guard limit of the loop it is in, so lower a guard or shorten that loop's body",
                self.worst_case
            ));
        }
        if self.bulk_memory_ops > 0 {
            w.push(format!("{} bulk-memory instructions", self.bulk_memory_ops));
        }
        w
    }
}

/// Returns the module with only the `hook` and `cbak` exports and without
/// custom sections, plus a report on its contents.
pub fn clean(input: &[u8]) -> Result<(Vec<u8>, Report)> {
    let mut out = Module::new();
    let mut r = Report::default();
    let mut func_imports = 0u32;
    let mut guard_index = None;

    for payload in Parser::new(0).parse_all(input) {
        let payload = payload?;
        match &payload {
            Payload::ImportSection(reader) => {
                for import in reader.clone() {
                    let import = import?;
                    if import.module != "env" {
                        bail!(
                            "import {}.{}: hooks may only import from `env`",
                            import.module,
                            import.name
                        );
                    }
                    if !matches!(import.ty, TypeRef::Func(_)) {
                        bail!("import {}: hooks may only import functions", import.name);
                    }
                    if import.name == "_g" {
                        guard_index = Some(func_imports);
                        r.has_guard = true;
                    }
                    if !API.contains(&import.name) {
                        r.unknown_imports.push(import.name.to_string());
                    }
                    r.imports.push(import.name.to_string());
                    func_imports += 1;
                }
            }
            Payload::ExportSection(reader) => {
                let mut exports = ExportSection::new();
                for export in reader.clone() {
                    let export = export?;
                    let keep = export.kind == ExternalKind::Func
                        && (export.name == "hook" || export.name == "cbak");
                    if keep {
                        exports.export(export.name, ExportKind::Func, export.index);
                        r.has_hook |= export.name == "hook";
                        r.has_cbak |= export.name == "cbak";
                    } else {
                        r.dropped_exports.push(export.name.to_string());
                    }
                }
                out.section(&exports);
                continue;
            }
            Payload::CustomSection(_) => continue,
            Payload::CodeSectionEntry(body) => {
                r.functions += 1;
                let ops = body
                    .get_operators_reader()?
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()?;
                inspect(&ops, func_imports, guard_index, &mut r);
                continue;
            }
            _ => {}
        }
        if let Some((id, range)) = payload.as_section() {
            out.section(&RawSection {
                id,
                data: &input[range],
            });
        }
    }
    Ok((out.finish(), r))
}

fn inspect(ops: &[Operator], func_imports: u32, guard_index: Option<u32>, r: &mut Report) {
    // Nesting depth, and an estimate of the ledger's "worst-case execution
    // count": every instruction counts once, times the iteration limits of
    // the guarded loops around it.
    let mut depth = 0usize;
    let mut mults: Vec<u64> = vec![1];
    for (i, op) in ops.iter().enumerate() {
        let current = *mults.last().unwrap_or(&1);
        r.worst_case = r.worst_case.saturating_add(current);
        match op {
            Operator::Block { .. } | Operator::If { .. } => {
                depth += 1;
                r.max_depth = r.max_depth.max(depth);
                mults.push(current);
            }
            Operator::Loop { .. } => {
                depth += 1;
                r.max_depth = r.max_depth.max(depth);
                // guard!(n) compiles to `i32.const id; i32.const n; call _g`.
                let mut limit = 1u64;
                for (k, next) in ops[i + 1..].iter().take(8).enumerate() {
                    if let Operator::Call { function_index } = next {
                        if Some(*function_index) == guard_index && k >= 1 {
                            if let Operator::I32Const { value } = &ops[i + k] {
                                limit = (*value).max(1) as u64;
                            }
                        }
                        break;
                    }
                }
                mults.push(limit);
            }
            Operator::End => {
                depth = depth.saturating_sub(1);
                if mults.len() > 1 {
                    mults.pop();
                }
            }
            _ => {}
        }
    }
    for (i, op) in ops.iter().enumerate() {
        match op {
            Operator::Loop { .. } => {
                r.loops += 1;
                // The guard must be the first call inside the loop, before
                // any nested control flow.
                let guarded = ops[i + 1..].iter().take(8).find_map(|next| match next {
                    Operator::Call { function_index } => Some(Some(*function_index) == guard_index),
                    Operator::Loop { .. }
                    | Operator::Block { .. }
                    | Operator::If { .. }
                    | Operator::Br { .. }
                    | Operator::BrIf { .. }
                    | Operator::End => Some(false),
                    _ => None,
                });
                if guarded != Some(true) {
                    r.unguarded_loops += 1;
                }
            }
            Operator::Call { function_index } if *function_index >= func_imports => {
                r.internal_calls += 1;
            }
            Operator::CallIndirect { .. } => r.indirect_calls += 1,
            Operator::MemoryCopy { .. } | Operator::MemoryFill { .. } => r.bulk_memory_ops += 1,
            _ => {}
        }
    }
}
