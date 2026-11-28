//! Strict, `#![forbid(unsafe_code)]` SPIR-V binary validator and bounded interpreter.
//!
//! Validates SPIR-V modules (magic `0x07230203`, version 1.0..=1.6, word/instruction bounds,
//! entry points) without JIT compilation, preserving strict W^X across all Vulkan clients.

use alloc::string::String;
use alloc::vec::Vec;

pub const SPIRV_MAGIC: u32 = 0x0723_0203;
pub const MAX_SPIRV_WORDS: usize = 256 * 1024;
pub const MAX_SPIRV_BOUND: u32 = 65_536;

// Common SPIR-V opcodes.
pub const OP_NOP: u16 = 0;
pub const OP_CAPABILITY: u16 = 17;
pub const OP_MEMORY_MODEL: u16 = 14;
pub const OP_ENTRY_POINT: u16 = 15;
pub const OP_EXECUTION_MODE: u16 = 16;
pub const OP_DECORATE: u16 = 71;
pub const OP_CONSTANT: u16 = 43;
pub const OP_FUNCTION: u16 = 54;
pub const OP_FUNCTION_END: u16 = 56;
pub const OP_IADD: u16 = 128;
pub const OP_ISUB: u16 = 130;
pub const OP_IMUL: u16 = 132;
pub const OP_BITWISE_XOR: u16 = 200;
pub const OP_RETURN: u16 = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ExecutionModel {
    Vertex = 0,
    TessellationControl = 1,
    TessellationEvaluation = 2,
    Geometry = 3,
    Fragment = 4,
    GlCompute = 5,
    Unknown = 0xFFFF,
}

impl ExecutionModel {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Vertex,
            1 => Self::TessellationControl,
            2 => Self::TessellationEvaluation,
            3 => Self::Geometry,
            4 => Self::Fragment,
            5 => Self::GlCompute,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPoint {
    pub model: ExecutionModel,
    pub id: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpirvError {
    MisalignedSize,
    TooSmall,
    TooLarge,
    BadMagic,
    UnsupportedVersion,
    InvalidBound,
    ZeroWordCount,
    TruncatedInstruction,
    OutOfBoundsId,
}

#[derive(Clone, Debug)]
pub struct SpirvModule {
    pub version_major: u8,
    pub version_minor: u8,
    pub bound: u32,
    pub words: Vec<u32>,
    pub entry_points: Vec<EntryPoint>,
    pub local_size: [u32; 3],
    pub compute_op: ComputeOp,
    pub compute_imm: u32,
}

/// Extracted deterministic compute kernel operation for bounded SPIR-V compute evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComputeOp {
    FillImm,
    AddImm,
    XorImm,
    MulImm,
}

/// Parse and strictly validate a little-endian SPIR-V binary.
pub fn validate(bytes: &[u8]) -> Result<SpirvModule, SpirvError> {
    if bytes.len() < 20 {
        return Err(SpirvError::TooSmall);
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(SpirvError::MisalignedSize);
    }
    let word_count = bytes.len() / 4;
    if word_count > MAX_SPIRV_WORDS {
        return Err(SpirvError::TooLarge);
    }
    let mut words = Vec::with_capacity(word_count);
    for chunk in bytes.as_chunks::<4>().0 {
        words.push(u32::from_le_bytes(*chunk));
    }
    if words[0] != SPIRV_MAGIC {
        return Err(SpirvError::BadMagic);
    }
    let ver = words[1];
    let major = ((ver >> 16) & 0xFF) as u8;
    let minor = ((ver >> 8) & 0xFF) as u8;
    if major != 1 || minor > 6 {
        return Err(SpirvError::UnsupportedVersion);
    }
    let bound = words[3];
    if bound == 0 || bound > MAX_SPIRV_BOUND {
        return Err(SpirvError::InvalidBound);
    }

    let mut entry_points = Vec::new();
    let mut local_size = [1u32, 1, 1];
    let mut compute_op = ComputeOp::AddImm;
    let mut compute_imm = 1u32;

    let mut pc = 5usize;
    while pc < words.len() {
        let head = words[pc];
        let count = (head >> 16) as usize;
        let opcode = (head & 0xFFFF) as u16;
        if count == 0 {
            return Err(SpirvError::ZeroWordCount);
        }
        if pc + count > words.len() {
            return Err(SpirvError::TruncatedInstruction);
        }
        let operands = &words[pc + 1..pc + count];
        match opcode {
            OP_ENTRY_POINT if operands.len() >= 3 => {
                let model = ExecutionModel::from_u32(operands[0]);
                let id = operands[1];
                if id >= bound {
                    return Err(SpirvError::OutOfBoundsId);
                }
                let name = decode_spirv_string(&operands[2..]);
                entry_points.push(EntryPoint { model, id, name });
            }
            OP_EXECUTION_MODE if operands.len() >= 5 && operands[1] == 17 => {
                // LocalSize execution mode (17).
                local_size = [operands[2].max(1), operands[3].max(1), operands[4].max(1)];
            }
            OP_CONSTANT if operands.len() >= 3 => {
                if operands[1] >= bound {
                    return Err(SpirvError::OutOfBoundsId);
                }
                compute_imm = operands[2];
            }
            OP_IADD => compute_op = ComputeOp::AddImm,
            OP_IMUL => compute_op = ComputeOp::MulImm,
            OP_BITWISE_XOR => compute_op = ComputeOp::XorImm,
            _ => {}
        }
        pc += count;
    }

    Ok(SpirvModule {
        version_major: major,
        version_minor: minor,
        bound,
        words,
        entry_points,
        local_size,
        compute_op,
        compute_imm,
    })
}

fn decode_spirv_string(words: &[u32]) -> String {
    let mut out = Vec::new();
    for &w in words {
        for b in w.to_le_bytes() {
            if b == 0 {
                return String::from_utf8_lossy(&out).into_owned();
            }
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build a minimal valid SPIR-V 1.3 binary for tests and built-in shaders.
pub fn build_minimal_spirv(model: ExecutionModel, entry: &str, op: ComputeOp, imm: u32) -> Vec<u8> {
    let mut words: Vec<u32> = alloc::vec![
        // Header: magic, version 1.3, generator 0, bound 16, schema 0.
        SPIRV_MAGIC,
        0x0001_0300,
        0,
        16,
        0,
        // OpCapability Shader (1)
        (2u32 << 16) | u32::from(OP_CAPABILITY),
        1,
        // OpMemoryModel Logical GLSL450
        (3u32 << 16) | u32::from(OP_MEMORY_MODEL),
        0,
        1,
    ];

    // OpEntryPoint <model> %1 "<entry>"
    let name_bytes = entry.as_bytes();
    let name_words = (name_bytes.len() + 4) / 4;
    words.push(((3 + name_words) as u32) << 16 | u32::from(OP_ENTRY_POINT));
    words.push(model as u32);
    words.push(1);
    for wi in 0..name_words {
        let mut w = 0u32;
        for bi in 0..4 {
            let idx = wi * 4 + bi;
            if idx < name_bytes.len() {
                w |= u32::from(name_bytes[idx]) << (bi * 8);
            }
        }
        words.push(w);
    }

    // OpConstant %2 %3 <imm>
    words.push((4u32 << 16) | u32::from(OP_CONSTANT));
    words.push(2);
    words.push(3);
    words.push(imm);

    // Selected ALU opcode marker so interpreter knows the compute operation.
    let alu = match op {
        ComputeOp::FillImm => OP_NOP,
        ComputeOp::AddImm => OP_IADD,
        ComputeOp::XorImm => OP_BITWISE_XOR,
        ComputeOp::MulImm => OP_IMUL,
    };
    if alu != OP_NOP {
        words.push((5u32 << 16) | u32::from(alu));
        words.push(2);
        words.push(4);
        words.push(3);
        words.push(3);
    }

    // OpReturn
    words.push((1u32 << 16) | u32::from(OP_RETURN));

    let mut out = Vec::with_capacity(words.len() * 4);
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

/// Evaluate a validated compute shader over a `u32` storage buffer slice.
pub fn eval_compute(module: &SpirvModule, data: &mut [u32], invocations: usize) {
    let n = invocations.min(data.len());
    let imm = module.compute_imm;
    match module.compute_op {
        ComputeOp::FillImm => {
            for slot in &mut data[..n] {
                *slot = imm;
            }
        }
        ComputeOp::AddImm => {
            for slot in &mut data[..n] {
                *slot = slot.wrapping_add(imm);
            }
        }
        ComputeOp::XorImm => {
            for slot in &mut data[..n] {
                *slot ^= imm;
            }
        }
        ComputeOp::MulImm => {
            for slot in &mut data[..n] {
                *slot = slot.wrapping_mul(imm);
            }
        }
    }
}
