//! Ring-3 `libd::gpu` (`gpu.render`) transport implementation of [`crate::backend::RenderBackend`].

use alloc::string::String;
use alloc::vec::Vec;

use libd::gpu;
use libd::sys::Handle;

use crate::backend::{PhysicalAdapterDesc, RenderBackend};

/// Connects directly to D-OS's `gpu.render` endpoint (`amdgpu.ddrv`, `virtio-gpu.ddrv`, or GOP).
pub struct LibdGpuBackend {
    ep: Handle,
}

impl LibdGpuBackend {
    pub fn from_endpoint(ep: Handle) -> Self {
        Self { ep }
    }

    pub fn connect() -> Option<Self> {
        let ep = gpu::render_endpoint();
        if ep == 0 {
            None
        } else {
            Some(Self { ep })
        }
    }
}

impl RenderBackend for LibdGpuBackend {
    fn enumerate_adapters(&mut self) -> Vec<PhysicalAdapterDesc> {
        let mut out = Vec::new();
        if self.ep == 0 {
            return out;
        }
        let mut ads = [gpu::AdapterInfo::empty(); 8];
        if let Ok(n) = gpu::list_adapters(self.ep, &mut ads) {
            for a in &ads[..n] {
                if !a.online {
                    continue;
                }
                // Ignore NVIDIA/Intel placeholders until those hardware stacks are implemented;
                // target AMD RDNA, QEMU VirtIO-GPU, and GOP/software fallback.
                if a.kind == gpu::KIND_NVIDIA_GSP || a.kind == gpu::KIND_INTEL_XE {
                    continue;
                }
                out.push(PhysicalAdapterDesc {
                    adapter_id: a.id,
                    kind: a.kind,
                    vendor_id: a.vendor,
                    device_id: a.device,
                    caps: a.caps,
                    vram_mib: a.vram_mib,
                    name: String::from(a.name_str()),
                });
            }
        }
        out
    }

    fn vm_create(&mut self, adapter_id: u32) -> Result<u32, i64> {
        gpu::vm_create(self.ep, adapter_id)
    }

    fn vm_destroy(&mut self, adapter_id: u32, vm_id: u32) -> Result<(), i64> {
        gpu::vm_destroy(self.ep, adapter_id, vm_id)
    }

    fn gem_create(&mut self, adapter_id: u32, size: u64, flags: u32) -> Result<u32, i64> {
        let (gem, vmo, _) = gpu::gem_create(self.ep, adapter_id, size, flags)?;
        if vmo != 0 {
            libd::sys::handle_close(vmo);
        }
        Ok(gem)
    }

    fn gem_close(&mut self, adapter_id: u32, gem_handle: u32) -> Result<(), i64> {
        gpu::gem_close(self.ep, adapter_id, gem_handle)
    }

    fn vm_bind(
        &mut self,
        adapter_id: u32,
        vm_id: u32,
        gem_handle: u32,
        gpu_va: u64,
        size: u64,
    ) -> Result<(), i64> {
        gpu::vm_bind(
            self.ep,
            adapter_id,
            vm_id,
            gem_handle,
            0,
            gpu_va,
            size,
            gpu::VM_READ | gpu::VM_WRITE,
        )
    }

    fn syncobj_create(&mut self, adapter_id: u32, initial: u64) -> Result<u32, i64> {
        gpu::syncobj_create(self.ep, adapter_id, initial)
    }

    fn syncobj_destroy(&mut self, adapter_id: u32, syncobj: u32) -> Result<(), i64> {
        gpu::syncobj_destroy(self.ep, adapter_id, syncobj)
    }

    fn syncobj_wait(&mut self, adapter_id: u32, syncobj: u32, point: u64) -> Result<u64, i64> {
        gpu::syncobj_wait(self.ep, adapter_id, syncobj, point)
    }

    fn ctx_create(&mut self, adapter_id: u32, engine: u32, vm_id: u32) -> Result<u32, i64> {
        gpu::ctx_create_ex(self.ep, adapter_id, engine, vm_id)
    }

    fn ctx_destroy(&mut self, adapter_id: u32, ctx_id: u32) -> Result<(), i64> {
        gpu::ctx_destroy(self.ep, adapter_id, ctx_id)
    }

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
    ) -> Result<u64, i64> {
        gpu::submit_ex(
            self.ep,
            adapter_id,
            ctx_id,
            engine,
            wait_syncobj,
            wait_point,
            signal_syncobj,
            signal_point,
            cmd,
        )
    }
}
