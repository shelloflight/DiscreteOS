//! `gpu.render` transport abstraction and hardware command encoders for AMD RDNA,
//! QEMU VirtIO-GPU (Venus/VirGL), and deterministic software fallback.

use alloc::string::String;
use alloc::vec::Vec;

pub const ADAPTER_KIND_SOFTWARE: u8 = 1;
pub const ADAPTER_KIND_VIRTIO_GPU: u8 = 2;
pub const ADAPTER_KIND_AMD_RDNA: u8 = 3;

pub const ENGINE_VIRGL_3D: u32 = 1;
pub const ENGINE_VENUS_VK: u32 = 2;
pub const ENGINE_GFX: u32 = 3;
pub const ENGINE_COMPUTE: u32 = 4;
pub const ENGINE_SDMA: u32 = 5;

pub const CAP_VIRGL_3D: u32 = 1 << 3;
pub const CAP_CMD_GFX: u32 = 1 << 5;
pub const CAP_CMD_DMA: u32 = 1 << 6;
pub const CAP_GEM_VM: u32 = 1 << 16;
pub const CAP_SYNCOBJ_TIMELINE: u32 = 1 << 17;
pub const CAP_VENUS_VK: u32 = 1 << 18;

#[derive(Clone, Debug)]
pub struct PhysicalAdapterDesc {
    pub adapter_id: u32,
    pub kind: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub caps: u32,
    pub vram_mib: u32,
    pub name: String,
}

impl PhysicalAdapterDesc {
    pub fn software_fallback() -> Self {
        Self {
            adapter_id: 0,
            kind: ADAPTER_KIND_SOFTWARE,
            vendor_id: 0x1D05,
            device_id: 0x0001,
            caps: CAP_SYNCOBJ_TIMELINE,
            vram_mib: 256,
            name: String::from("D-OS Lavapipe Software Vulkan 1.3"),
        }
    }

    pub fn driver_tag(&self) -> &'static str {
        match self.kind {
            ADAPTER_KIND_AMD_RDNA => "radv-dos (AMD RDNA)",
            ADAPTER_KIND_VIRTIO_GPU if (self.caps & CAP_VENUS_VK) != 0 => "venus-dos (VirtIO-GPU)",
            ADAPTER_KIND_VIRTIO_GPU => "virgl-dos (VirtIO-GPU)",
            _ => "lavapipe-dos (Software)",
        }
    }

    pub fn preferred_engine(&self) -> u32 {
        match self.kind {
            ADAPTER_KIND_AMD_RDNA => ENGINE_GFX,
            ADAPTER_KIND_VIRTIO_GPU if (self.caps & CAP_VENUS_VK) != 0 => ENGINE_VENUS_VK,
            ADAPTER_KIND_VIRTIO_GPU => ENGINE_VIRGL_3D,
            _ => 0,
        }
    }
}

/// Abstract `gpu.render` channel interface implemented by Ring-3 `libd::gpu` clients
/// and by [`SoftwareBackend`] for host tests and UEFI GOP fallback.
pub trait RenderBackend: Send {
    fn enumerate_adapters(&mut self) -> Vec<PhysicalAdapterDesc>;
    fn vm_create(&mut self, adapter_id: u32) -> Result<u32, i64>;
    fn vm_destroy(&mut self, adapter_id: u32, vm_id: u32) -> Result<(), i64>;
    fn gem_create(&mut self, adapter_id: u32, size: u64, flags: u32) -> Result<u32, i64>;
    fn gem_close(&mut self, adapter_id: u32, gem_handle: u32) -> Result<(), i64>;
    fn vm_bind(
        &mut self,
        adapter_id: u32,
        vm_id: u32,
        gem_handle: u32,
        gpu_va: u64,
        size: u64,
    ) -> Result<(), i64>;
    fn syncobj_create(&mut self, adapter_id: u32, initial: u64) -> Result<u32, i64>;
    fn syncobj_destroy(&mut self, adapter_id: u32, syncobj: u32) -> Result<(), i64>;
    fn syncobj_wait(&mut self, adapter_id: u32, syncobj: u32, point: u64) -> Result<u64, i64>;
    fn ctx_create(&mut self, adapter_id: u32, engine: u32, vm_id: u32) -> Result<u32, i64>;
    fn ctx_destroy(&mut self, adapter_id: u32, ctx_id: u32) -> Result<(), i64>;
    #[allow(clippy::too_many_arguments)]
    fn submit(
        &mut self,
        adapter_id: u32,
        ctx_id: u32,
        engine: u32,
        wait_syncobj: u32,
        wait_point: u64,
        signal_syncobj: u32,
        signal_point: u64,
        cmd: &[u8],
    ) -> Result<u64, i64>;
}

/// Encode an AMD RDNA PM4 Type-3 NOP/fence packet for `amdgpu.ddrv`'s GFX ring submission.
pub fn encode_amd_pm4_fence(seq_tag: u32) -> [u8; 16] {
    // PM4 Type-3 NOP packet (opcode 0x10, 2 payload dwords) + marker tag.
    let hdr: u32 = (3u32 << 30) | (1u32 << 16) | (0x10u32 << 8);
    let magic: u32 = 0x564B_3133; // "VK13"
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&hdr.to_le_bytes());
    out[4..8].copy_from_slice(&magic.to_le_bytes());
    out[8..12].copy_from_slice(&seq_tag.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out
}

/// Encode an AMD RDNA SDMA linear copy packet (`SDMA_OP_COPY`, opcode 1) for GPU-VM buffers.
pub fn encode_amd_sdma_copy(src_va: u64, dst_va: u64, byte_count: u32) -> [u8; 28] {
    let mut out = [0u8; 28];
    let op: u32 = 1; // SDMA_OP_COPY, linear sub-opcode 0
    let count = byte_count.saturating_sub(1);
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&count.to_le_bytes());
    out[8..12].copy_from_slice(&0u32.to_le_bytes());
    out[12..20].copy_from_slice(&src_va.to_le_bytes());
    out[20..28].copy_from_slice(&dst_va.to_le_bytes());
    out
}

/// Encode a compact VirtIO-GPU Venus/VirGL command header for `virtio-gpu.ddrv` `OP_SUBMIT`.
pub fn encode_virtio_submit(engine: u32, seq_tag: u32, draw_count: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    let magic: u32 = if engine == ENGINE_VENUS_VK {
        0x5645_4E55 // "VENU"
    } else {
        0x5647_4C33 // "VGL3"
    };
    out[0..4].copy_from_slice(&magic.to_le_bytes());
    out[4..8].copy_from_slice(&engine.to_le_bytes());
    out[8..12].copy_from_slice(&seq_tag.to_le_bytes());
    out[12..16].copy_from_slice(&draw_count.to_le_bytes());
    out
}

/// Pure software/in-memory backend for host unit tests and UEFI GOP fallback.
#[derive(Default)]
pub struct SoftwareBackend {
    next_id: u32,
    pub submits: u64,
    pub last_cmd: Vec<u8>,
    sync_points: Vec<(u32, u64)>,
}

impl SoftwareBackend {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            submits: 0,
            last_cmd: Vec::new(),
            sync_points: Vec::new(),
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }
}

impl RenderBackend for SoftwareBackend {
    fn enumerate_adapters(&mut self) -> Vec<PhysicalAdapterDesc> {
        alloc::vec![PhysicalAdapterDesc::software_fallback()]
    }

    fn vm_create(&mut self, _adapter_id: u32) -> Result<u32, i64> {
        Ok(self.alloc_id())
    }

    fn vm_destroy(&mut self, _adapter_id: u32, _vm_id: u32) -> Result<(), i64> {
        Ok(())
    }

    fn gem_create(&mut self, _adapter_id: u32, _size: u64, _flags: u32) -> Result<u32, i64> {
        Ok(self.alloc_id())
    }

    fn gem_close(&mut self, _adapter_id: u32, _gem_handle: u32) -> Result<(), i64> {
        Ok(())
    }

    fn vm_bind(
        &mut self,
        _adapter_id: u32,
        _vm_id: u32,
        _gem_handle: u32,
        _gpu_va: u64,
        _size: u64,
    ) -> Result<(), i64> {
        Ok(())
    }

    fn syncobj_create(&mut self, _adapter_id: u32, initial: u64) -> Result<u32, i64> {
        let id = self.alloc_id();
        self.sync_points.push((id, initial));
        Ok(id)
    }

    fn syncobj_destroy(&mut self, _adapter_id: u32, syncobj: u32) -> Result<(), i64> {
        self.sync_points.retain(|(id, _)| *id != syncobj);
        Ok(())
    }

    fn syncobj_wait(&mut self, _adapter_id: u32, syncobj: u32, _point: u64) -> Result<u64, i64> {
        Ok(self
            .sync_points
            .iter()
            .find(|(id, _)| *id == syncobj)
            .map_or(0, |(_, v)| *v))
    }

    fn ctx_create(&mut self, _adapter_id: u32, _engine: u32, _vm_id: u32) -> Result<u32, i64> {
        Ok(self.alloc_id())
    }

    fn ctx_destroy(&mut self, _adapter_id: u32, _ctx_id: u32) -> Result<(), i64> {
        Ok(())
    }

    fn submit(
        &mut self,
        _adapter_id: u32,
        _ctx_id: u32,
        _engine: u32,
        _wait_syncobj: u32,
        _wait_point: u64,
        signal_syncobj: u32,
        signal_point: u64,
        cmd: &[u8],
    ) -> Result<u64, i64> {
        self.submits += 1;
        self.last_cmd.clear();
        self.last_cmd.extend_from_slice(cmd);
        if signal_syncobj != 0
            && let Some((_, v)) = self.sync_points.iter_mut().find(|(id, _)| *id == signal_syncobj)
            && signal_point > *v
        {
            *v = signal_point;
        }
        Ok(self.submits)
    }
}
