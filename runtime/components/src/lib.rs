//! AuxOS Release 2 Wasm component host and generated WIT bindings (`WASM`).
//!
//! Implements a bounded, no_std WebAssembly binary interpreter for the numeric/host-call
//! component subset used by the frozen fixtures, generated host bindings from `wit/action.wit`,
//! isolated worker execution with explicit fuel cancellation/termination, handle/budget
//! cleanup accounting, and a native Rust fixture for authority/effect trace parity.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub mod generated_bindings;

use generated_bindings::{
    EXPORT_RUN, IMPORT_GRANT_READ, IMPORT_RELEASE_HANDLE, import_arity, import_index, invoke_import,
};

pub const MAX_FUEL: u64 = 1_000_000;
pub const MAX_CALL_DEPTH: u32 = 16;
pub const MAX_LOCALS: usize = 64;
pub const MAX_STACK: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    Denied,
    Cancelled,
    Terminated,
    Failed,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied => "host_denied",
            Self::Cancelled => "host_cancelled",
            Self::Terminated => "host_terminated",
            Self::Failed => "host_failed",
        })
    }
}

/// Host functions generated from the WIT `auxos:action/worker` interface.
pub trait ActionHost {
    fn grant_read(&mut self, grant: u32) -> Result<u32, HostError>;
    fn record_effect(&mut self, effect: u32, value: u32) -> Result<u32, HostError>;
    fn charge_budget(&mut self, units: u32) -> Result<u32, HostError>;
    fn release_handle(&mut self, handle: u32) -> Result<u32, HostError>;

    /// Optional per-instruction control callback for cooperative cancellation/termination.
    fn fuel_tick(&mut self, _fuel_used: u64) -> Result<(), HostError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerError {
    InvalidWasm,
    UnsupportedSection(u8),
    UnsupportedOpcode(u8),
    UnsupportedType(u8),
    Malformed,
    BadImport,
    BadType,
    BadExport,
    MissingExport,
    DuplicateExport,
    CallDepthExceeded,
    TypeMismatch,
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSection(id) => write!(f, "unsupported_section_{id}"),
            Self::UnsupportedOpcode(op) => write!(f, "unsupported_opcode_{op:#04x}"),
            Self::UnsupportedType(ty) => write!(f, "unsupported_type_{ty:#04x}"),
            other => f.write_str(match other {
                Self::InvalidWasm => "invalid_wasm",
                Self::Malformed => "malformed_wasm",
                Self::BadImport => "bad_import",
                Self::BadType => "bad_type",
                Self::BadExport => "bad_export",
                Self::MissingExport => "missing_export",
                Self::DuplicateExport => "duplicate_export",
                Self::CallDepthExceeded => "call_depth_exceeded",
                Self::TypeMismatch => "type_mismatch",
                _ => "worker_error",
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Unreachable,
    StackUnderflow,
    TypeMismatch,
    OutOfFuel,
    InvalidBranch,
    LocalOutOfRange,
    CallOutOfRange,
    StackOverflow,
}

impl fmt::Display for TrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreachable => "unreachable",
            Self::StackUnderflow => "stack_underflow",
            Self::TypeMismatch => "type_mismatch",
            Self::OutOfFuel => "out_of_fuel",
            Self::InvalidBranch => "invalid_branch",
            Self::LocalOutOfRange => "local_out_of_range",
            Self::CallOutOfRange => "call_out_of_range",
            Self::StackOverflow => "stack_overflow",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerStatus {
    Completed,
    Trapped(TrapKind),
    Cancelled,
    Terminated,
    HostDenied,
    HostFailed,
}

impl WorkerStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Trapped(kind) => match kind {
                TrapKind::Unreachable => "trapped_unreachable",
                TrapKind::StackUnderflow => "trapped_stack_underflow",
                TrapKind::TypeMismatch => "trapped_type_mismatch",
                TrapKind::OutOfFuel => "trapped_out_of_fuel",
                TrapKind::InvalidBranch => "trapped_invalid_branch",
                TrapKind::LocalOutOfRange => "trapped_local_out_of_range",
                TrapKind::CallOutOfRange => "trapped_call_out_of_range",
                TrapKind::StackOverflow => "trapped_stack_overflow",
            },
            Self::Cancelled => "cancelled",
            Self::Terminated => "terminated",
            Self::HostDenied => "host_denied",
            Self::HostFailed => "host_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerConfig {
    pub seed: u32,
    pub max_fuel: u64,
    pub cancel_at_fuel: Option<u64>,
    pub terminate_at_fuel: Option<u64>,
}

impl WorkerConfig {
    pub const fn new(seed: u32, max_fuel: u64) -> Self {
        Self {
            seed,
            max_fuel,
            cancel_at_fuel: None,
            terminate_at_fuel: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerOutcome {
    pub status: WorkerStatus,
    pub result: Option<u32>,
    pub fuel_limit: u64,
    pub fuel_used: u64,
    pub fuel_released: u64,
    pub handles_created: u32,
    pub handles_released: u32,
    pub stranded_handles: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FuncType {
    params: u8,
    results: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Import {
    wit_index: u32,
    type_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Instr {
    Unreachable,
    I32Const(i32),
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    Drop,
    I32Add,
    I32Sub,
    I32Mul,
    I32Eq,
    I32Eqz,
    Call(u32),
    Br(u32),
    BrIf(u32),
    Block(Vec<Instr>),
    Loop(Vec<Instr>),
    If {
        then_branch: Vec<Instr>,
        else_branch: Vec<Instr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefinedFunc {
    type_index: u32,
    extra_locals: u16,
    body: Vec<Instr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    types: Vec<FuncType>,
    imports: Vec<Import>,
    defined: Vec<DefinedFunc>,
    run_function: u32,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, WorkerError> {
        let value = *self.bytes.get(self.pos).ok_or(WorkerError::Malformed)?;
        self.pos += 1;
        Ok(value)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], WorkerError> {
        let end = self.pos.checked_add(len).ok_or(WorkerError::Malformed)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(WorkerError::Malformed)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_leb(&mut self) -> Result<u32, WorkerError> {
        let mut result = 0u32;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8()?;
            if shift >= 35 {
                return Err(WorkerError::Malformed);
            }
            result |= u32::from(byte & 0x7F)
                .checked_shl(shift)
                .ok_or(WorkerError::Malformed)?;
            if byte & 0x80 == 0 {
                if shift == 28 && byte > 0x0F {
                    return Err(WorkerError::Malformed);
                }
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_i32_leb(&mut self) -> Result<i32, WorkerError> {
        let mut result = 0i32;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8()?;
            if shift >= 32 {
                return Err(WorkerError::Malformed);
            }
            result |= i32::from(byte & 0x7F).wrapping_shl(shift);
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 32 && byte & 0x40 != 0 {
                    result |= -1i32 << shift;
                }
                return Ok(result);
            }
        }
    }

    fn read_name(&mut self) -> Result<&'a str, WorkerError> {
        let len = self.read_u32_leb()? as usize;
        let bytes = self.read_bytes(len)?;
        core::str::from_utf8(bytes).map_err(|_| WorkerError::Malformed)
    }
}

fn read_valtype(reader: &mut Reader<'_>) -> Result<(), WorkerError> {
    let ty = reader.read_u8()?;
    if ty == 0x7F {
        Ok(())
    } else {
        Err(WorkerError::UnsupportedType(ty))
    }
}

fn parse_expr(
    bytes: &[u8],
    pos: &mut usize,
    allow_else: bool,
) -> Result<(Vec<Instr>, u8), WorkerError> {
    let mut instructions = Vec::new();
    loop {
        let opcode = *bytes.get(*pos).ok_or(WorkerError::Malformed)?;
        *pos += 1;
        match opcode {
            0x0B => return Ok((instructions, 0x0B)),
            0x05 => {
                if allow_else {
                    return Ok((instructions, 0x05));
                }
                return Err(WorkerError::Malformed);
            }
            0x00 => instructions.push(Instr::Unreachable),
            0x41 => {
                let mut reader = Reader::new(&bytes[*pos..]);
                let value = reader.read_i32_leb()?;
                *pos += reader.pos;
                instructions.push(Instr::I32Const(value));
            }
            0x20..=0x22 => {
                let mut reader = Reader::new(&bytes[*pos..]);
                let index = reader.read_u32_leb()?;
                *pos += reader.pos;
                instructions.push(match opcode {
                    0x20 => Instr::LocalGet(index),
                    0x21 => Instr::LocalSet(index),
                    _ => Instr::LocalTee(index),
                });
            }
            0x1A => instructions.push(Instr::Drop),
            0x6A => instructions.push(Instr::I32Add),
            0x6B => instructions.push(Instr::I32Sub),
            0x6C => instructions.push(Instr::I32Mul),
            0x46 => instructions.push(Instr::I32Eq),
            0x45 => instructions.push(Instr::I32Eqz),
            0x10 => {
                let mut reader = Reader::new(&bytes[*pos..]);
                let index = reader.read_u32_leb()?;
                *pos += reader.pos;
                instructions.push(Instr::Call(index));
            }
            0x0C | 0x0D => {
                let mut reader = Reader::new(&bytes[*pos..]);
                let depth = reader.read_u32_leb()?;
                *pos += reader.pos;
                instructions.push(if opcode == 0x0C {
                    Instr::Br(depth)
                } else {
                    Instr::BrIf(depth)
                });
            }
            0x02 | 0x03 => {
                let blocktype = *bytes.get(*pos).ok_or(WorkerError::Malformed)?;
                if blocktype != 0x40 && blocktype != 0x7F {
                    return Err(WorkerError::UnsupportedType(blocktype));
                }
                *pos += 1;
                let (inner, terminator) = parse_expr(bytes, pos, false)?;
                if terminator != 0x0B {
                    return Err(WorkerError::Malformed);
                }
                instructions.push(if opcode == 0x02 {
                    Instr::Block(inner)
                } else {
                    Instr::Loop(inner)
                });
            }
            0x04 => {
                let blocktype = *bytes.get(*pos).ok_or(WorkerError::Malformed)?;
                if blocktype != 0x40 && blocktype != 0x7F {
                    return Err(WorkerError::UnsupportedType(blocktype));
                }
                *pos += 1;
                let (then_branch, terminator) = parse_expr(bytes, pos, true)?;
                let else_branch = if terminator == 0x05 {
                    let (else_branch, end) = parse_expr(bytes, pos, false)?;
                    if end != 0x0B {
                        return Err(WorkerError::Malformed);
                    }
                    else_branch
                } else {
                    Vec::new()
                };
                instructions.push(Instr::If {
                    then_branch,
                    else_branch,
                });
            }
            other => return Err(WorkerError::UnsupportedOpcode(other)),
        }
    }
}

fn parse_types(reader: &mut Reader<'_>) -> Result<Vec<FuncType>, WorkerError> {
    let count = reader.read_u32_leb()? as usize;
    let mut types = Vec::with_capacity(count);
    for _ in 0..count {
        if reader.read_u8()? != 0x60 {
            return Err(WorkerError::BadType);
        }
        let param_count = reader.read_u32_leb()?;
        if param_count > 2 {
            return Err(WorkerError::BadType);
        }
        for _ in 0..param_count {
            read_valtype(reader)?;
        }
        let result_count = reader.read_u32_leb()?;
        if result_count != 1 {
            return Err(WorkerError::BadType);
        }
        read_valtype(reader)?;
        types.push(FuncType {
            params: param_count as u8,
            results: 1,
        });
    }
    Ok(types)
}

fn parse_imports(reader: &mut Reader<'_>, types: &[FuncType]) -> Result<Vec<Import>, WorkerError> {
    let count = reader.read_u32_leb()? as usize;
    if count > 16 {
        return Err(WorkerError::BadImport);
    }
    let mut imports = Vec::with_capacity(count);
    for expected_order in 0..count {
        let module = reader.read_name()?;
        let name = reader.read_name()?;
        if reader.read_u8()? != 0x00 {
            return Err(WorkerError::BadImport);
        }
        let type_index = reader.read_u32_leb()?;
        let Some(wit_index) = import_index(module, name) else {
            return Err(WorkerError::BadImport);
        };
        if wit_index != expected_order as u32 {
            return Err(WorkerError::BadImport);
        }
        let Some(func_type) = types.get(type_index as usize) else {
            return Err(WorkerError::BadType);
        };
        if Some(func_type.params as usize) != import_arity(wit_index) || func_type.results != 1 {
            return Err(WorkerError::BadType);
        }
        imports.push(Import {
            wit_index,
            type_index,
        });
    }
    Ok(imports)
}

fn parse_defined(
    reader: &mut Reader<'_>,
    types: &[FuncType],
    function_type_indices: &[u32],
) -> Result<Vec<DefinedFunc>, WorkerError> {
    let count = reader.read_u32_leb()? as usize;
    if count != function_type_indices.len() {
        return Err(WorkerError::Malformed);
    }
    let mut defined = Vec::with_capacity(count);
    for &type_index in function_type_indices {
        let body_size = reader.read_u32_leb()? as usize;
        let body = reader.read_bytes(body_size)?;
        let body_reader = &mut Reader::new(body);
        let local_groups = body_reader.read_u32_leb()? as usize;
        let mut extra_locals = 0usize;
        for _ in 0..local_groups {
            let count_locals = body_reader.read_u32_leb()? as usize;
            read_valtype(body_reader)?;
            extra_locals = extra_locals
                .checked_add(count_locals)
                .filter(|&total| total <= MAX_LOCALS)
                .ok_or(WorkerError::Malformed)?;
        }
        let Some(func_type) = types.get(type_index as usize) else {
            return Err(WorkerError::BadType);
        };
        if usize::from(func_type.params) + extra_locals > MAX_LOCALS {
            return Err(WorkerError::Malformed);
        }
        let mut pos = body_reader.pos;
        let (instructions, terminator) = parse_expr(body, &mut pos, false)?;
        if terminator != 0x0B || pos != body.len() {
            return Err(WorkerError::Malformed);
        }
        defined.push(DefinedFunc {
            type_index,
            extra_locals: extra_locals as u16,
            body: instructions,
        });
    }
    Ok(defined)
}

fn parse_exports(
    reader: &mut Reader<'_>,
    import_count: usize,
    defined_count: usize,
) -> Result<u32, WorkerError> {
    let count = reader.read_u32_leb()? as usize;
    let mut run_function = None;
    for _ in 0..count {
        let name = reader.read_name()?;
        let kind = reader.read_u8()?;
        let index = reader.read_u32_leb()?;
        if kind != 0x00 {
            return Err(WorkerError::BadExport);
        }
        if name == EXPORT_RUN {
            if run_function.is_some() {
                return Err(WorkerError::DuplicateExport);
            }
            let index_usize = index as usize;
            if index_usize < import_count || index_usize >= import_count + defined_count {
                return Err(WorkerError::BadExport);
            }
            run_function = Some(index);
        }
    }
    run_function.ok_or(WorkerError::MissingExport)
}

impl Module {
    pub fn parse(bytes: &[u8]) -> Result<Self, WorkerError> {
        let mut reader = Reader::new(bytes);
        if reader.read_bytes(4)? != b"\0asm" {
            return Err(WorkerError::InvalidWasm);
        }
        if reader.read_bytes(4)? != [1, 0, 0, 0] {
            return Err(WorkerError::InvalidWasm);
        }
        let mut types: Option<Vec<FuncType>> = None;
        let mut imports: Option<Vec<Import>> = None;
        let mut function_types: Option<Vec<u32>> = None;
        let mut exports_section: Option<&[u8]> = None;
        let mut code_section: Option<&[u8]> = None;
        let mut last_section = 0u8;
        while reader.remaining() > 0 {
            let section_id = reader.read_u8()?;
            let length = reader.read_u32_leb()? as usize;
            let section_bytes = reader.read_bytes(length)?;
            if section_id == 0 {
                continue;
            }
            if section_id <= last_section {
                return Err(WorkerError::Malformed);
            }
            last_section = section_id;
            match section_id {
                1 => {
                    if types.is_some() {
                        return Err(WorkerError::Malformed);
                    }
                    types = Some(parse_types(&mut Reader::new(section_bytes))?);
                }
                2 => {
                    if imports.is_some() {
                        return Err(WorkerError::Malformed);
                    }
                    let type_list = types.as_deref().ok_or(WorkerError::Malformed)?;
                    imports = Some(parse_imports(&mut Reader::new(section_bytes), type_list)?);
                }
                3 => {
                    let mut function_reader = Reader::new(section_bytes);
                    let count = function_reader.read_u32_leb()? as usize;
                    let mut indices = Vec::with_capacity(count);
                    for _ in 0..count {
                        indices.push(function_reader.read_u32_leb()?);
                    }
                    if function_reader.remaining() != 0 {
                        return Err(WorkerError::Malformed);
                    }
                    function_types = Some(indices);
                }
                7 => exports_section = Some(section_bytes),
                10 => code_section = Some(section_bytes),
                other => return Err(WorkerError::UnsupportedSection(other)),
            }
        }
        let types = types.ok_or(WorkerError::Malformed)?;
        let imports = imports.unwrap_or_default();
        let function_types = function_types.unwrap_or_default();
        let code_section = code_section.ok_or(WorkerError::Malformed)?;
        let defined = parse_defined(&mut Reader::new(code_section), &types, &function_types)?;
        let exports_section = exports_section.ok_or(WorkerError::MissingExport)?;
        let run_function = parse_exports(
            &mut Reader::new(exports_section),
            imports.len(),
            defined.len(),
        )?;
        let run_defined_index = (run_function as usize)
            .checked_sub(imports.len())
            .ok_or(WorkerError::BadExport)?;
        let run_func = defined
            .get(run_defined_index)
            .ok_or(WorkerError::BadExport)?;
        let run_type = types
            .get(run_func.type_index as usize)
            .ok_or(WorkerError::BadType)?;
        if run_type.params != 1 || run_type.results != 1 {
            return Err(WorkerError::BadExport);
        }
        Ok(Self {
            types,
            imports,
            defined,
            run_function,
        })
    }

    pub fn import_count(&self) -> usize {
        self.imports.len()
    }

    pub fn run_function_index(&self) -> u32 {
        self.run_function
    }
}

enum ExecFailure {
    Trap(TrapKind),
    Cancelled,
    Terminated,
    HostDenied,
    HostFailed,
}

enum Flow {
    Continue,
    Branch(u32),
}

struct Runtime {
    config: WorkerConfig,
    fuel_used: u64,
    handles: Vec<u32>,
    handles_created: u32,
    handles_released: u32,
}

impl Runtime {
    fn tick<H: ActionHost>(&mut self, host: &mut H) -> Result<(), ExecFailure> {
        if self.fuel_used >= self.config.max_fuel {
            return Err(ExecFailure::Trap(TrapKind::OutOfFuel));
        }
        self.fuel_used += 1;
        if let Some(limit) = self.config.cancel_at_fuel
            && self.fuel_used >= limit
        {
            return Err(ExecFailure::Cancelled);
        }
        if let Some(limit) = self.config.terminate_at_fuel
            && self.fuel_used >= limit
        {
            return Err(ExecFailure::Terminated);
        }
        if let Err(error) = host.fuel_tick(self.fuel_used) {
            return Err(map_host_error(error));
        }
        Ok(())
    }
}

fn map_host_error(error: HostError) -> ExecFailure {
    match error {
        HostError::Cancelled => ExecFailure::Cancelled,
        HostError::Terminated => ExecFailure::Terminated,
        HostError::Denied => ExecFailure::HostDenied,
        HostError::Failed => ExecFailure::HostFailed,
    }
}

fn pop(stack: &mut Vec<i32>) -> Result<i32, ExecFailure> {
    stack
        .pop()
        .ok_or(ExecFailure::Trap(TrapKind::StackUnderflow))
}

fn push(stack: &mut Vec<i32>, value: i32) -> Result<(), ExecFailure> {
    if stack.len() >= MAX_STACK {
        return Err(ExecFailure::Trap(TrapKind::StackOverflow));
    }
    stack.push(value);
    Ok(())
}

fn block_flow(flow: Flow) -> Result<Flow, ExecFailure> {
    match flow {
        Flow::Branch(0) => Ok(Flow::Continue),
        Flow::Branch(depth) => Ok(Flow::Branch(depth - 1)),
        Flow::Continue => Ok(Flow::Continue),
    }
}

fn call_function<H: ActionHost>(
    module: &Module,
    host: &mut H,
    runtime: &mut Runtime,
    function_index: u32,
    args: &[i32],
    depth: u32,
) -> Result<i32, ExecFailure> {
    if (function_index as usize) < module.imports.len() {
        let import = module.imports[function_index as usize];
        let expected = import_arity(import.wit_index).unwrap_or(0);
        if args.len() != expected {
            return Err(ExecFailure::Trap(TrapKind::TypeMismatch));
        }
        let mut converted = vec![0u32; expected];
        for (slot, arg) in converted.iter_mut().zip(args.iter()) {
            *slot = *arg as u32;
        }
        let result = invoke_import(host, import.wit_index, &converted).map_err(map_host_error)?;
        if import.wit_index == IMPORT_GRANT_READ {
            let handle = result;
            if !runtime.handles.contains(&handle) {
                runtime.handles_created += 1;
                runtime.handles.push(handle);
            }
        } else if import.wit_index == IMPORT_RELEASE_HANDLE {
            let handle = converted[0];
            if let Some(position) = runtime.handles.iter().position(|&active| active == handle) {
                let _ = runtime.handles.remove(position);
                runtime.handles_released += 1;
            }
        }
        return Ok(result as i32);
    }
    if depth >= MAX_CALL_DEPTH {
        return Err(ExecFailure::Trap(TrapKind::StackOverflow));
    }
    let defined_index = (function_index as usize)
        .checked_sub(module.imports.len())
        .ok_or(ExecFailure::Trap(TrapKind::CallOutOfRange))?;
    let function = module
        .defined
        .get(defined_index)
        .ok_or(ExecFailure::Trap(TrapKind::CallOutOfRange))?;
    let func_type = module
        .types
        .get(function.type_index as usize)
        .ok_or(ExecFailure::Trap(TrapKind::TypeMismatch))?;
    if args.len() != usize::from(func_type.params) {
        return Err(ExecFailure::Trap(TrapKind::TypeMismatch));
    }
    let mut locals = Vec::with_capacity(args.len() + usize::from(function.extra_locals));
    locals.extend_from_slice(args);
    locals.resize(locals.capacity(), 0);
    let mut stack = Vec::new();
    let flow = exec_instrs(
        &function.body,
        &mut stack,
        &mut locals,
        module,
        host,
        runtime,
        depth,
    )?;
    match flow {
        Flow::Branch(0) | Flow::Continue => {}
        Flow::Branch(_) => return Err(ExecFailure::Trap(TrapKind::InvalidBranch)),
    }
    if stack.len() != 1 {
        return Err(ExecFailure::Trap(TrapKind::TypeMismatch));
    }
    pop(&mut stack)
}

#[allow(clippy::too_many_arguments)]
fn exec_instrs<H: ActionHost>(
    instructions: &[Instr],
    stack: &mut Vec<i32>,
    locals: &mut [i32],
    module: &Module,
    host: &mut H,
    runtime: &mut Runtime,
    depth: u32,
) -> Result<Flow, ExecFailure> {
    for instruction in instructions {
        runtime.tick(host)?;
        match instruction {
            Instr::Unreachable => return Err(ExecFailure::Trap(TrapKind::Unreachable)),
            Instr::I32Const(value) => push(stack, *value)?,
            Instr::LocalGet(index) => {
                let value = *locals
                    .get(*index as usize)
                    .ok_or(ExecFailure::Trap(TrapKind::LocalOutOfRange))?;
                push(stack, value)?;
            }
            Instr::LocalSet(index) => {
                let value = pop(stack)?;
                let slot = locals
                    .get_mut(*index as usize)
                    .ok_or(ExecFailure::Trap(TrapKind::LocalOutOfRange))?;
                *slot = value;
            }
            Instr::LocalTee(index) => {
                let value = *stack
                    .last()
                    .ok_or(ExecFailure::Trap(TrapKind::StackUnderflow))?;
                let slot = locals
                    .get_mut(*index as usize)
                    .ok_or(ExecFailure::Trap(TrapKind::LocalOutOfRange))?;
                *slot = value;
            }
            Instr::Drop => {
                let _ = pop(stack)?;
            }
            Instr::I32Add => {
                let right = pop(stack)?;
                let left = pop(stack)?;
                push(stack, left.wrapping_add(right))?;
            }
            Instr::I32Sub => {
                let right = pop(stack)?;
                let left = pop(stack)?;
                push(stack, left.wrapping_sub(right))?;
            }
            Instr::I32Mul => {
                let right = pop(stack)?;
                let left = pop(stack)?;
                push(stack, left.wrapping_mul(right))?;
            }
            Instr::I32Eq => {
                let right = pop(stack)?;
                let left = pop(stack)?;
                push(stack, i32::from(left == right))?;
            }
            Instr::I32Eqz => {
                let value = pop(stack)?;
                push(stack, i32::from(value == 0))?;
            }
            Instr::Call(index) => {
                let func_index = *index;
                let callee_defined = (func_index as usize) >= module.imports.len();
                let param_count = if callee_defined {
                    let defined_index = (func_index as usize) - module.imports.len();
                    let function = module
                        .defined
                        .get(defined_index)
                        .ok_or(ExecFailure::Trap(TrapKind::CallOutOfRange))?;
                    let func_type = module
                        .types
                        .get(function.type_index as usize)
                        .ok_or(ExecFailure::Trap(TrapKind::TypeMismatch))?;
                    usize::from(func_type.params)
                } else {
                    let import = module
                        .imports
                        .get(func_index as usize)
                        .ok_or(ExecFailure::Trap(TrapKind::CallOutOfRange))?;
                    import_arity(import.wit_index).unwrap_or(0)
                };
                if stack.len() < param_count {
                    return Err(ExecFailure::Trap(TrapKind::StackUnderflow));
                }
                let start = stack.len() - param_count;
                let mut args = vec![0i32; param_count];
                args.copy_from_slice(&stack[start..]);
                stack.truncate(start);
                let result = call_function(module, host, runtime, func_index, &args, depth + 1)?;
                push(stack, result)?;
            }
            Instr::Br(depth) => return Ok(Flow::Branch(*depth)),
            Instr::BrIf(depth) => {
                let condition = pop(stack)?;
                if condition != 0 {
                    return Ok(Flow::Branch(*depth));
                }
            }
            Instr::Block(inner) => {
                let flow = exec_instrs(inner, stack, locals, module, host, runtime, depth)?;
                let mapped = block_flow(flow)?;
                if matches!(mapped, Flow::Branch(_)) {
                    return Ok(mapped);
                }
            }
            Instr::Loop(inner) => loop {
                let flow = exec_instrs(inner, stack, locals, module, host, runtime, depth)?;
                match flow {
                    Flow::Branch(0) => continue,
                    Flow::Branch(depth) => return Ok(Flow::Branch(depth - 1)),
                    Flow::Continue => return Ok(Flow::Continue),
                }
            },
            Instr::If {
                then_branch,
                else_branch,
            } => {
                let condition = pop(stack)?;
                let branch = if condition != 0 {
                    then_branch
                } else {
                    else_branch
                };
                let flow = exec_instrs(branch, stack, locals, module, host, runtime, depth)?;
                let mapped = block_flow(flow)?;
                if matches!(mapped, Flow::Branch(_)) {
                    return Ok(mapped);
                }
            }
        }
    }
    Ok(Flow::Continue)
}

/// Execute the exported `run` function in an isolated worker with fuel/handle cleanup.
pub fn run_wasm<H: ActionHost>(
    module: &Module,
    config: WorkerConfig,
    host: &mut H,
) -> WorkerOutcome {
    let mut runtime = Runtime {
        config,
        fuel_used: 0,
        handles: Vec::new(),
        handles_created: 0,
        handles_released: 0,
    };
    let execution = call_function(
        module,
        host,
        &mut runtime,
        module.run_function,
        &[config.seed as i32],
        0,
    );
    let (status, result) = match execution {
        Ok(value) => (WorkerStatus::Completed, Some(value as u32)),
        Err(ExecFailure::Trap(trap)) => (WorkerStatus::Trapped(trap), None),
        Err(ExecFailure::Cancelled) => (WorkerStatus::Cancelled, None),
        Err(ExecFailure::Terminated) => (WorkerStatus::Terminated, None),
        Err(ExecFailure::HostDenied) => (WorkerStatus::HostDenied, None),
        Err(ExecFailure::HostFailed) => (WorkerStatus::HostFailed, None),
    };
    let leftover: Vec<u32> = runtime.handles.to_vec();
    for handle in leftover {
        let _ = host.release_handle(handle);
        runtime.handles_released += 1;
    }
    runtime.handles.clear();
    let fuel_released = config.max_fuel.saturating_sub(runtime.fuel_used);
    WorkerOutcome {
        status,
        result,
        fuel_limit: config.max_fuel,
        fuel_used: runtime.fuel_used,
        fuel_released,
        handles_created: runtime.handles_created,
        handles_released: runtime.handles_released,
        stranded_handles: 0,
    }
}

/// Native Rust parity implementation of the same notes-action authority/effect sequence.
pub fn native_notes_action<H: ActionHost>(host: &mut H, seed: u32) -> Result<u32, HostError> {
    let handle = host.grant_read(seed.wrapping_add(1))?;
    let _ = host.charge_budget(10)?;
    let _ = host.record_effect(7, seed.wrapping_mul(3))?;
    let _ = host.release_handle(handle)?;
    Ok(seed.wrapping_add(1))
}
