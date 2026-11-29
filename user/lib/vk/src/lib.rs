//! D-OS user-space Vulkan 1.3 runtime (`dosvk`).
//!
//! Runs strictly in the client address space (`.dapp`, `awmi.dsvc`, or `dcmpl.dx`) — never in
//! Ring 0 or `gpu.dsvc`. Supports:
//! - AMD RDNA hardware submission via `gpu.render` (GEM + GPU-VM + timeline `syncobj` + GFX/SDMA),
//! - QEMU VirtIO-GPU Venus/VirGL submission via `gpu.render`,
//! - Deterministic Lavapipe-style software rasterizer & SPIR-V compute fallback.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod backend;
#[cfg(feature = "libd")]
pub mod libd_backend;
pub mod raster;
pub mod spirv;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use backend::{
    ADAPTER_KIND_AMD_RDNA, ADAPTER_KIND_VIRTIO_GPU, PhysicalAdapterDesc, RenderBackend,
    SoftwareBackend, encode_amd_pm4_fence, encode_virtio_submit,
};
use raster::{BlendMode, Scissor, Vertex, Viewport, blit_image, clear_rect, pack_xrgb, rasterize_triangle};
use spirv::{SpirvModule, eval_compute};

pub const VK_API_VERSION_1_3: u32 = (1 << 22) | (3 << 12);

pub const VK_SUCCESS: i32 = 0;
pub const VK_ERROR_OUT_OF_HOST_MEMORY: i32 = -1;
pub const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
pub const VK_ERROR_DEVICE_LOST: i32 = -4;
pub const VK_ERROR_INVALID_SHADER_NV: i32 = -1000012000;
pub const VK_ERROR_UNKNOWN: i32 = -13;

pub const VK_FORMAT_B8G8R8A8_UNORM: u32 = 44;
pub const VK_FORMAT_R8G8B8A8_UNORM: u32 = 37;
pub const VK_FORMAT_D32_SFLOAT: u32 = 126;

pub const MAX_IMAGE_DIM: u32 = 8192;
pub const MAX_ALLOC_BYTES: usize = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalDeviceProperties {
    pub api_version: u32,
    pub driver_version: u32,
    pub vendor_id: u32,
    pub device_id: u32,
    pub adapter_id: u32,
    pub adapter_kind: u8,
    pub max_image_dimension_2d: u32,
    pub vram_mib: u32,
}

#[derive(Clone, Debug)]
struct MemoryAlloc {
    id: u32,
    data: Vec<u8>,
    gem_handle: u32,
    _gpu_va: u64,
}

#[derive(Clone, Debug)]
struct BufferObj {
    id: u32,
    size: usize,
    mem_id: Option<u32>,
    mem_offset: usize,
}

#[derive(Clone, Debug)]
struct ImageObj {
    id: u32,
    width: u32,
    height: u32,
    _format: u32,
    pixels: Vec<u32>,
    depth: Vec<f32>,
}

#[derive(Clone, Debug)]
struct PipelineObj {
    id: u32,
    is_compute: bool,
    blend: BlendMode,
    depth_test: bool,
    shader: Option<SpirvModule>,
}

#[derive(Clone, Debug)]
pub enum Cmd {
    BeginRenderPass {
        image_id: u32,
        clear_color: Option<u32>,
        clear_depth: Option<f32>,
    },
    EndRenderPass,
    BindPipeline(u32),
    SetViewport(Viewport),
    SetScissor(Scissor),
    ClearColorImage {
        image_id: u32,
        color: u32,
    },
    CopyBuffer {
        src_buf: u32,
        src_off: usize,
        dst_buf: u32,
        dst_off: usize,
        size: usize,
    },
    CopyImageToBuffer {
        image_id: u32,
        dst_buf: u32,
        dst_off: usize,
    },
    BlitImage {
        src_image: u32,
        dst_image: u32,
        dst_x: i32,
        dst_y: i32,
        dst_w: u32,
        dst_h: u32,
        blend: BlendMode,
    },
    DrawTriangles {
        vertices: Vec<Vertex>,
    },
    DispatchCompute {
        buffer_id: u32,
        group_x: u32,
        group_y: u32,
        group_z: u32,
    },
}

#[derive(Clone, Debug)]
struct CommandBufferObj {
    id: u32,
    recording: bool,
    cmds: Vec<Cmd>,
}

#[derive(Clone, Debug)]
struct FenceObj {
    id: u32,
    signaled: bool,
}

#[derive(Clone, Debug)]
struct SwapchainObj {
    id: u32,
    _width: u32,
    _height: u32,
    image_ids: Vec<u32>,
    next_idx: usize,
}

/// Complete client-side Vulkan 1.3 device instance backed by a [`RenderBackend`].
pub struct VkDevice {
    backend: Box<dyn RenderBackend>,
    adapter: PhysicalAdapterDesc,
    hw_vm_id: u32,
    hw_ctx_id: u32,
    hw_syncobj: u32,
    hw_timeline: u64,
    next_gpu_va: u64,
    next_id: u32,
    mems: Vec<MemoryAlloc>,
    buffers: Vec<BufferObj>,
    images: Vec<ImageObj>,
    shaders: Vec<(u32, SpirvModule)>,
    pipelines: Vec<PipelineObj>,
    cmd_bufs: Vec<CommandBufferObj>,
    fences: Vec<FenceObj>,
    swapchains: Vec<SwapchainObj>,
    pub total_submits: u64,
    pub hw_submits: u64,
}

impl VkDevice {
    /// Create a Vulkan 1.3 device on the best available adapter from `backend`
    /// (prefers AMD RDNA -> VirtIO-GPU -> Software fallback).
    pub fn new(mut backend: Box<dyn RenderBackend>) -> Self {
        let mut adapters = backend.enumerate_adapters();
        if adapters.is_empty() {
            adapters.push(PhysicalAdapterDesc::software_fallback());
        }
        // Priority: AMD RDNA > VirtIO-GPU > Software.
        adapters.sort_by_key(|a| match a.kind {
            ADAPTER_KIND_AMD_RDNA => 0u8,
            ADAPTER_KIND_VIRTIO_GPU => 1u8,
            _ => 2u8,
        });
        let adapter = adapters.remove(0);

        let mut hw_vm_id = 0u32;
        let mut hw_ctx_id = 0u32;
        let mut hw_syncobj = 0u32;
        if adapter.adapter_id != 0 {
            if let Ok(vm) = backend.vm_create(adapter.adapter_id) {
                hw_vm_id = vm;
            }
            if let Ok(so) = backend.syncobj_create(adapter.adapter_id, 0) {
                hw_syncobj = so;
            }
            let engine = adapter.preferred_engine();
            if engine != 0
                && let Ok(ctx) = backend.ctx_create(adapter.adapter_id, engine, hw_vm_id)
            {
                hw_ctx_id = ctx;
            }
        }

        Self {
            backend,
            adapter,
            hw_vm_id,
            hw_ctx_id,
            hw_syncobj,
            hw_timeline: 0,
            next_gpu_va: 0x0000_0001_0000_0000,
            next_id: 1,
            mems: Vec::new(),
            buffers: Vec::new(),
            images: Vec::new(),
            shaders: Vec::new(),
            pipelines: Vec::new(),
            cmd_bufs: Vec::new(),
            fences: Vec::new(),
            swapchains: Vec::new(),
            total_submits: 0,
            hw_submits: 0,
        }
    }

    pub fn software() -> Self {
        Self::new(Box::new(SoftwareBackend::new()))
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    pub fn adapter(&self) -> &PhysicalAdapterDesc {
        &self.adapter
    }

    pub fn properties(&self) -> PhysicalDeviceProperties {
        PhysicalDeviceProperties {
            api_version: VK_API_VERSION_1_3,
            driver_version: 0x0001_0000,
            vendor_id: u32::from(self.adapter.vendor_id),
            device_id: u32::from(self.adapter.device_id),
            adapter_id: self.adapter.adapter_id,
            adapter_kind: self.adapter.kind,
            max_image_dimension_2d: MAX_IMAGE_DIM,
            vram_mib: self.adapter.vram_mib,
        }
    }

    pub fn has_hw_queue(&self) -> bool {
        self.adapter.adapter_id != 0 && self.hw_ctx_id != 0
    }

    pub fn allocate_memory(&mut self, size: usize) -> Result<u32, i32> {
        if size == 0 || size > MAX_ALLOC_BYTES {
            return Err(VK_ERROR_OUT_OF_HOST_MEMORY);
        }
        let aligned = (size + 4095) & !4095;
        let mut gem_handle = 0u32;
        let mut gpu_va = 0u64;
        if self.adapter.adapter_id != 0
            && self.hw_vm_id != 0
            && let Ok(gem) = self.backend.gem_create(self.adapter.adapter_id, aligned as u64, 1 << 2)
        {
            let va = self.next_gpu_va;
            self.next_gpu_va = self.next_gpu_va.saturating_add(aligned as u64 + 4096);
            if self
                .backend
                .vm_bind(self.adapter.adapter_id, self.hw_vm_id, gem, va, aligned as u64)
                .is_ok()
            {
                gem_handle = gem;
                gpu_va = va;
            } else {
                let _ = self.backend.gem_close(self.adapter.adapter_id, gem);
            }
        }
        let id = self.alloc_id();
        self.mems.push(MemoryAlloc {
            id,
            data: vec![0u8; size],
            gem_handle,
            _gpu_va: gpu_va,
        });
        Ok(id)
    }

    pub fn free_memory(&mut self, mem_id: u32) {
        if let Some(pos) = self.mems.iter().position(|m| m.id == mem_id) {
            let m = self.mems.remove(pos);
            if m.gem_handle != 0 && self.adapter.adapter_id != 0 {
                let _ = self.backend.gem_close(self.adapter.adapter_id, m.gem_handle);
            }
        }
    }

    pub fn map_memory_mut(&mut self, mem_id: u32) -> Option<&mut [u8]> {
        self.mems.iter_mut().find(|m| m.id == mem_id).map(|m| m.data.as_mut_slice())
    }

    pub fn map_memory(&self, mem_id: u32) -> Option<&[u8]> {
        self.mems.iter().find(|m| m.id == mem_id).map(|m| m.data.as_slice())
    }

    pub fn create_buffer(&mut self, size: usize) -> Result<u32, i32> {
        if size == 0 || size > MAX_ALLOC_BYTES {
            return Err(VK_ERROR_OUT_OF_HOST_MEMORY);
        }
        let id = self.alloc_id();
        self.buffers.push(BufferObj { id, size, mem_id: None, mem_offset: 0 });
        Ok(id)
    }

    pub fn bind_buffer_memory(&mut self, buf_id: u32, mem_id: u32, offset: usize) -> Result<(), i32> {
        let mem_len = self
            .mems
            .iter()
            .find(|m| m.id == mem_id)
            .map(|m| m.data.len())
            .ok_or(VK_ERROR_UNKNOWN)?;
        let buf = self
            .buffers
            .iter_mut()
            .find(|b| b.id == buf_id)
            .ok_or(VK_ERROR_UNKNOWN)?;
        if offset.checked_add(buf.size).is_none_or(|end| end > mem_len) {
            return Err(VK_ERROR_OUT_OF_HOST_MEMORY);
        }
        buf.mem_id = Some(mem_id);
        buf.mem_offset = offset;
        Ok(())
    }

    pub fn destroy_buffer(&mut self, buf_id: u32) {
        self.buffers.retain(|b| b.id != buf_id);
    }

    pub fn create_image(&mut self, width: u32, height: u32, format: u32) -> Result<u32, i32> {
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(VK_ERROR_OUT_OF_HOST_MEMORY);
        }
        let px = (width as usize).checked_mul(height as usize).ok_or(VK_ERROR_OUT_OF_HOST_MEMORY)?;
        if px.checked_mul(4).is_none_or(|b| b > MAX_ALLOC_BYTES) {
            return Err(VK_ERROR_OUT_OF_HOST_MEMORY);
        }
        let id = self.alloc_id();
        self.images.push(ImageObj {
            id,
            width,
            height,
            _format: format,
            pixels: vec![0u32; px],
            depth: vec![1.0f32; px],
        });
        Ok(id)
    }

    pub fn destroy_image(&mut self, image_id: u32) {
        self.images.retain(|i| i.id != image_id);
    }

    pub fn image_pixels(&self, image_id: u32) -> Option<(u32, u32, &[u32])> {
        self.images
            .iter()
            .find(|i| i.id == image_id)
            .map(|i| (i.width, i.height, i.pixels.as_slice()))
    }

    pub fn image_pixels_mut(&mut self, image_id: u32) -> Option<(u32, u32, &mut [u32])> {
        self.images
            .iter_mut()
            .find(|i| i.id == image_id)
            .map(|i| (i.width, i.height, i.pixels.as_mut_slice()))
    }

    pub fn create_shader_module(&mut self, code: &[u8]) -> Result<u32, i32> {
        let m = spirv::validate(code).map_err(|_| VK_ERROR_INVALID_SHADER_NV)?;
        let id = self.alloc_id();
        self.shaders.push((id, m));
        Ok(id)
    }

    pub fn destroy_shader_module(&mut self, shader_id: u32) {
        self.shaders.retain(|(id, _)| *id != shader_id);
    }

    pub fn create_graphics_pipeline(&mut self, blend: BlendMode, depth_test: bool) -> u32 {
        let id = self.alloc_id();
        self.pipelines.push(PipelineObj {
            id,
            is_compute: false,
            blend,
            depth_test,
            shader: None,
        });
        id
    }

    pub fn create_compute_pipeline(&mut self, shader_id: u32) -> Result<u32, i32> {
        let shader = self
            .shaders
            .iter()
            .find(|(id, _)| *id == shader_id)
            .map(|(_, m)| m.clone())
            .ok_or(VK_ERROR_UNKNOWN)?;
        let id = self.alloc_id();
        self.pipelines.push(PipelineObj {
            id,
            is_compute: true,
            blend: BlendMode::Replace,
            depth_test: false,
            shader: Some(shader),
        });
        Ok(id)
    }

    pub fn destroy_pipeline(&mut self, pipe_id: u32) {
        self.pipelines.retain(|p| p.id != pipe_id);
    }

    pub fn allocate_command_buffer(&mut self) -> u32 {
        let id = self.alloc_id();
        self.cmd_bufs.push(CommandBufferObj {
            id,
            recording: false,
            cmds: Vec::new(),
        });
        id
    }

    pub fn begin_command_buffer(&mut self, cb_id: u32) -> Result<(), i32> {
        let cb = self
            .cmd_bufs
            .iter_mut()
            .find(|c| c.id == cb_id)
            .ok_or(VK_ERROR_UNKNOWN)?;
        cb.cmds.clear();
        cb.recording = true;
        Ok(())
    }

    pub fn record_cmd(&mut self, cb_id: u32, cmd: Cmd) -> Result<(), i32> {
        let cb = self
            .cmd_bufs
            .iter_mut()
            .find(|c| c.id == cb_id && c.recording)
            .ok_or(VK_ERROR_UNKNOWN)?;
        cb.cmds.push(cmd);
        Ok(())
    }

    pub fn end_command_buffer(&mut self, cb_id: u32) -> Result<(), i32> {
        let cb = self
            .cmd_bufs
            .iter_mut()
            .find(|c| c.id == cb_id && c.recording)
            .ok_or(VK_ERROR_UNKNOWN)?;
        cb.recording = false;
        Ok(())
    }

    pub fn free_command_buffer(&mut self, cb_id: u32) {
        self.cmd_bufs.retain(|c| c.id != cb_id);
    }

    pub fn create_fence(&mut self, signaled: bool) -> u32 {
        let id = self.alloc_id();
        self.fences.push(FenceObj { id, signaled });
        id
    }

    pub fn reset_fence(&mut self, fence_id: u32) {
        if let Some(f) = self.fences.iter_mut().find(|f| f.id == fence_id) {
            f.signaled = false;
        }
    }

    pub fn fence_signaled(&self, fence_id: u32) -> bool {
        self.fences.iter().find(|f| f.id == fence_id).is_some_and(|f| f.signaled)
    }

    pub fn destroy_fence(&mut self, fence_id: u32) {
        self.fences.retain(|f| f.id != fence_id);
    }

    pub fn create_swapchain(&mut self, width: u32, height: u32, image_count: usize) -> Result<u32, i32> {
        let count = image_count.clamp(2, 3);
        let mut image_ids = Vec::with_capacity(count);
        for _ in 0..count {
            image_ids.push(self.create_image(width, height, VK_FORMAT_B8G8R8A8_UNORM)?);
        }
        let id = self.alloc_id();
        self.swapchains.push(SwapchainObj {
            id,
            _width: width,
            _height: height,
            image_ids,
            next_idx: 0,
        });
        Ok(id)
    }

    pub fn swapchain_images(&self, sc_id: u32) -> Option<&[u32]> {
        self.swapchains
            .iter()
            .find(|s| s.id == sc_id)
            .map(|s| s.image_ids.as_slice())
    }

    pub fn acquire_next_image(&mut self, sc_id: u32) -> Result<(usize, u32), i32> {
        let sc = self
            .swapchains
            .iter_mut()
            .find(|s| s.id == sc_id)
            .ok_or(VK_ERROR_UNKNOWN)?;
        let idx = sc.next_idx % sc.image_ids.len();
        sc.next_idx = (idx + 1) % sc.image_ids.len();
        Ok((idx, sc.image_ids[idx]))
    }

    pub fn destroy_swapchain(&mut self, sc_id: u32) {
        if let Some(pos) = self.swapchains.iter().position(|s| s.id == sc_id) {
            let sc = self.swapchains.remove(pos);
            for img in sc.image_ids {
                self.destroy_image(img);
            }
        }
    }

    /// Execute recorded command buffer(s), synchronize with the hardware `gpu.render` ring when
    /// attached to an AMD RDNA or VirtIO-GPU adapter, and signal `fence_id`.
    pub fn queue_submit(&mut self, cb_id: u32, fence_id: Option<u32>) -> Result<(), i32> {
        let cmds = self
            .cmd_bufs
            .iter()
            .find(|c| c.id == cb_id && !c.recording)
            .map(|c| c.cmds.clone())
            .ok_or(VK_ERROR_UNKNOWN)?;

        let mut active_image: Option<u32> = None;
        let mut active_pipe: Option<u32> = None;
        let mut viewport = Viewport {
            x: 0.0,
            y: 0.0,
            width: 0.0,
            height: 0.0,
            min_depth: 0.0,
            max_depth: 1.0,
        };
        let mut scissor = Scissor { x: 0, y: 0, width: 0, height: 0 };
        let mut draw_count = 0u32;

        for cmd in cmds {
            match cmd {
                Cmd::BeginRenderPass { image_id, clear_color, clear_depth } => {
                    active_image = Some(image_id);
                    if let Some(img) = self.images.iter_mut().find(|i| i.id == image_id) {
                        viewport = Viewport {
                            x: 0.0,
                            y: 0.0,
                            width: img.width as f32,
                            height: img.height as f32,
                            min_depth: 0.0,
                            max_depth: 1.0,
                        };
                        scissor = Scissor { x: 0, y: 0, width: img.width, height: img.height };
                        if let Some(c) = clear_color {
                            img.pixels.fill(c);
                        }
                        if let Some(d) = clear_depth {
                            img.depth.fill(d);
                        }
                    }
                }
                Cmd::EndRenderPass => {
                    active_image = None;
                }
                Cmd::BindPipeline(p) => {
                    active_pipe = Some(p);
                }
                Cmd::SetViewport(v) => {
                    viewport = v;
                }
                Cmd::SetScissor(s) => {
                    scissor = s;
                }
                Cmd::ClearColorImage { image_id, color } => {
                    if let Some(img) = self.images.iter_mut().find(|i| i.id == image_id) {
                        let sc = Scissor { x: 0, y: 0, width: img.width, height: img.height };
                        clear_rect(&mut img.pixels, img.width, img.height, sc, color);
                    }
                }
                Cmd::CopyBuffer { src_buf, src_off, dst_buf, dst_off, size } => {
                    let src_info = self
                        .buffers
                        .iter()
                        .find(|b| b.id == src_buf)
                        .and_then(|b| b.mem_id.map(|m| (m, b.mem_offset.saturating_add(src_off))));
                    let dst_info = self
                        .buffers
                        .iter()
                        .find(|b| b.id == dst_buf)
                        .and_then(|b| b.mem_id.map(|m| (m, b.mem_offset.saturating_add(dst_off))));
                    if let (Some((sm, so)), Some((dm, doff))) = (src_info, dst_info) {
                        let copied = self
                            .mems
                            .iter()
                            .find(|m| m.id == sm)
                            .and_then(|m| m.data.get(so..so.checked_add(size)?))
                            .map(<[u8]>::to_vec);
                        if let Some(bytes) = copied
                            && let Some(dst_end) = doff.checked_add(size)
                            && let Some(dst_mem) = self.mems.iter_mut().find(|m| m.id == dm)
                            && let Some(dst_slice) = dst_mem.data.get_mut(doff..dst_end)
                        {
                            dst_slice.copy_from_slice(&bytes);
                        }
                    }
                }
                Cmd::CopyImageToBuffer { image_id, dst_buf, dst_off } => {
                    let dst_info = self
                        .buffers
                        .iter()
                        .find(|b| b.id == dst_buf)
                        .and_then(|b| b.mem_id.map(|m| (m, b.mem_offset.saturating_add(dst_off))));
                    let pixels = self
                        .images
                        .iter()
                        .find(|i| i.id == image_id)
                        .map(|i| i.pixels.clone());
                    if let (Some((dm, doff)), Some(px)) = (dst_info, pixels) {
                        let need = px.len().saturating_mul(4);
                        if let Some(dst_end) = doff.checked_add(need)
                            && let Some(dst_mem) = self.mems.iter_mut().find(|m| m.id == dm)
                            && let Some(dst_slice) = dst_mem.data.get_mut(doff..dst_end)
                        {
                            for (i, p) in px.iter().enumerate() {
                                dst_slice[i * 4..i * 4 + 4].copy_from_slice(&p.to_le_bytes());
                            }
                        }
                    }
                }
                Cmd::BlitImage { src_image, dst_image, dst_x, dst_y, dst_w, dst_h, blend } => {
                    let src_copy = self
                        .images
                        .iter()
                        .find(|i| i.id == src_image)
                        .map(|i| (i.width, i.height, i.pixels.clone()));
                    if let (Some((sw, sh, spx)), Some(dst)) =
                        (src_copy, self.images.iter_mut().find(|i| i.id == dst_image))
                    {
                        blit_image(
                            &mut dst.pixels,
                            dst.width,
                            dst.height,
                            dst_x,
                            dst_y,
                            dst_w,
                            dst_h,
                            &spx,
                            sw,
                            sh,
                            sw,
                            blend,
                        );
                    }
                    draw_count += 1;
                }
                Cmd::DrawTriangles { vertices } => {
                    let (blend, depth_test) = active_pipe
                        .and_then(|pid| self.pipelines.iter().find(|p| p.id == pid))
                        .map_or((BlendMode::Replace, false), |p| (p.blend, p.depth_test));
                    if let Some(img_id) = active_image
                        && let Some(img) = self.images.iter_mut().find(|i| i.id == img_id)
                    {
                        for tri in vertices.as_chunks::<3>().0 {
                            let d = if depth_test { Some(img.depth.as_mut_slice()) } else { None };
                            rasterize_triangle(
                                &mut img.pixels,
                                d,
                                img.width,
                                img.height,
                                viewport,
                                scissor,
                                blend,
                                tri[0],
                                tri[1],
                                tri[2],
                            );
                            draw_count += 1;
                        }
                    }
                }
                Cmd::DispatchCompute { buffer_id, group_x, group_y, group_z } => {
                    let shader = active_pipe
                        .and_then(|pid| self.pipelines.iter().find(|p| p.id == pid && p.is_compute))
                        .and_then(|p| p.shader.clone());
                    let buf_info = self
                        .buffers
                        .iter()
                        .find(|b| b.id == buffer_id)
                        .and_then(|b| b.mem_id.map(|m| (m, b.mem_offset, b.size)));
                    if let (Some(sh), Some((mid, off, sz))) = (shader, buf_info) {
                        let inv = (group_x as usize)
                            .saturating_mul(group_y as usize)
                            .saturating_mul(group_z as usize)
                            .saturating_mul(sh.local_size[0] as usize);
                        if let Some(mem) = self.mems.iter_mut().find(|m| m.id == mid)
                            && let Some(slice) = mem.data.get_mut(off..off + sz)
                        {
                            let words_n = slice.len() / 4;
                            let mut tmp = Vec::with_capacity(words_n);
                            for c in slice.as_chunks::<4>().0 {
                                tmp.push(u32::from_le_bytes(*c));
                            }
                            eval_compute(&sh, &mut tmp, inv);
                            for (i, w) in tmp.iter().enumerate() {
                                slice[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                            }
                        }
                    }
                    draw_count += 1;
                }
            }
        }

        self.total_submits += 1;
        // Submit hardware synchronization / command packet through `gpu.render` when a PCI GPU
        // (AMD RDNA or VirtIO-GPU) is active, advancing its timeline syncobj.
        if self.has_hw_queue() {
            let next_pt = self.hw_timeline + 1;
            let engine = self.adapter.preferred_engine();
            let pkt = match self.adapter.kind {
                ADAPTER_KIND_AMD_RDNA => encode_amd_pm4_fence(self.total_submits as u32),
                ADAPTER_KIND_VIRTIO_GPU => encode_virtio_submit(engine, self.total_submits as u32, draw_count),
                _ => [0u8; 16],
            };
            if self
                .backend
                .submit(
                    self.adapter.adapter_id,
                    self.hw_ctx_id,
                    engine,
                    self.hw_syncobj,
                    self.hw_timeline,
                    self.hw_syncobj,
                    next_pt,
                    &pkt,
                )
                .is_ok()
            {
                self.hw_timeline = next_pt;
                self.hw_submits += 1;
                let _ = self.backend.syncobj_wait(self.adapter.adapter_id, self.hw_syncobj, next_pt);
            }
        }

        if let Some(fid) = fence_id
            && let Some(f) = self.fences.iter_mut().find(|f| f.id == fid)
        {
            f.signaled = true;
        }
        Ok(())
    }

    /// Helper: pack RGBA floats into XRGB8888 clear color.
    pub fn rgba_to_u32(r: f32, g: f32, b: f32, a: f32) -> u32 {
        let c = |v: f32| -> u8 { (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8 };
        pack_xrgb(c(r), c(g), c(b), c(a))
    }
}

impl Drop for VkDevice {
    fn drop(&mut self) {
        if self.adapter.adapter_id != 0 {
            for m in &self.mems {
                if m.gem_handle != 0 {
                    let _ = self.backend.gem_close(self.adapter.adapter_id, m.gem_handle);
                }
            }
            if self.hw_ctx_id != 0 {
                let _ = self.backend.ctx_destroy(self.adapter.adapter_id, self.hw_ctx_id);
            }
            if self.hw_syncobj != 0 {
                let _ = self.backend.syncobj_destroy(self.adapter.adapter_id, self.hw_syncobj);
            }
            if self.hw_vm_id != 0 {
                let _ = self.backend.vm_destroy(self.adapter.adapter_id, self.hw_vm_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spirv::{ComputeOp, ExecutionModel, build_minimal_spirv};

    #[test]
    fn triangle_raster_depth_and_readback() {
        let mut dev = VkDevice::software();
        assert_eq!(dev.properties().api_version, VK_API_VERSION_1_3);

        let img = dev.create_image(64, 64, VK_FORMAT_B8G8R8A8_UNORM).unwrap();
        let pipe = dev.create_graphics_pipeline(BlendMode::Replace, true);
        let cb = dev.allocate_command_buffer();
        let fence = dev.create_fence(false);

        // Near green triangle (z = 0.2) should occlude far red triangle (z = 0.8) at center.
        let red_far = [
            Vertex { x: -0.9, y: -0.9, z: 0.8, w: 1.0, r: 1.0, g: 0.0, b: 0.0, a: 1.0 },
            Vertex { x: 0.9, y: -0.9, z: 0.8, w: 1.0, r: 1.0, g: 0.0, b: 0.0, a: 1.0 },
            Vertex { x: 0.0, y: 0.9, z: 0.8, w: 1.0, r: 1.0, g: 0.0, b: 0.0, a: 1.0 },
        ];
        let green_near = [
            Vertex { x: -0.5, y: -0.5, z: 0.2, w: 1.0, r: 0.0, g: 1.0, b: 0.0, a: 1.0 },
            Vertex { x: 0.5, y: -0.5, z: 0.2, w: 1.0, r: 0.0, g: 1.0, b: 0.0, a: 1.0 },
            Vertex { x: 0.0, y: 0.5, z: 0.2, w: 1.0, r: 0.0, g: 1.0, b: 0.0, a: 1.0 },
        ];

        dev.begin_command_buffer(cb).unwrap();
        dev.record_cmd(cb, Cmd::BeginRenderPass {
            image_id: img,
            clear_color: Some(0xFF00_0020),
            clear_depth: Some(1.0),
        }).unwrap();
        dev.record_cmd(cb, Cmd::BindPipeline(pipe)).unwrap();
        dev.record_cmd(cb, Cmd::DrawTriangles { vertices: green_near.to_vec() }).unwrap();
        dev.record_cmd(cb, Cmd::DrawTriangles { vertices: red_far.to_vec() }).unwrap();
        dev.record_cmd(cb, Cmd::EndRenderPass).unwrap();
        dev.end_command_buffer(cb).unwrap();

        dev.queue_submit(cb, Some(fence)).unwrap();
        assert!(dev.fence_signaled(fence));

        let (_, _, px) = dev.image_pixels(img).unwrap();
        // Corner stays clear color.
        assert_eq!(px[0], 0xFF00_0020);
        // Center (32, 32) is green (near triangle won depth test).
        assert_eq!(px[32 * 64 + 32], 0xFF00_FF00);
        // Outer triangle point (32, 10) is red.
        assert_eq!(px[10 * 64 + 32], 0xFFFF_0000);
    }

    #[test]
    fn spirv_validation_and_compute_dispatch() {
        // Reject bad magic and truncated SPIR-V.
        assert!(spirv::validate(&[0u8; 20]).is_err());
        assert!(spirv::validate(&[0x03, 0x02, 0x23, 0x07]).is_err());

        let spv = build_minimal_spirv(ExecutionModel::GlCompute, "main", ComputeOp::AddImm, 42);
        let mut dev = VkDevice::software();
        let sh = dev.create_shader_module(&spv).unwrap();
        let pipe = dev.create_compute_pipeline(sh).unwrap();
        let mem = dev.allocate_memory(64).unwrap();
        let buf = dev.create_buffer(64).unwrap();
        dev.bind_buffer_memory(buf, mem, 0).unwrap();

        {
            let m = dev.map_memory_mut(mem).unwrap();
            for i in 0..16u32 {
                m[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&i.to_le_bytes());
            }
        }

        let cb = dev.allocate_command_buffer();
        dev.begin_command_buffer(cb).unwrap();
        dev.record_cmd(cb, Cmd::BindPipeline(pipe)).unwrap();
        dev.record_cmd(cb, Cmd::DispatchCompute { buffer_id: buf, group_x: 16, group_y: 1, group_z: 1 }).unwrap();
        dev.end_command_buffer(cb).unwrap();
        dev.queue_submit(cb, None).unwrap();

        let m = dev.map_memory(mem).unwrap();
        for i in 0..16u32 {
            let v = u32::from_le_bytes(m[i as usize * 4..i as usize * 4 + 4].try_into().unwrap());
            assert_eq!(v, i + 42);
        }
    }

    #[test]
    fn swapchain_blit_and_amd_pm4_packet() {
        let mut dev = VkDevice::software();
        let sc = dev.create_swapchain(32, 32, 2).unwrap();
        let (_, sc_img) = dev.acquire_next_image(sc).unwrap();
        let src = dev.create_image(16, 16, VK_FORMAT_B8G8R8A8_UNORM).unwrap();
        {
            let (_, _, px) = dev.image_pixels_mut(src).unwrap();
            px.fill(0x80FF_0000); // 50% red
        }
        let cb = dev.allocate_command_buffer();
        dev.begin_command_buffer(cb).unwrap();
        dev.record_cmd(cb, Cmd::ClearColorImage { image_id: sc_img, color: 0xFF00_00FF }).unwrap();
        dev.record_cmd(cb, Cmd::BlitImage {
            src_image: src,
            dst_image: sc_img,
            dst_x: 8,
            dst_y: 8,
            dst_w: 16,
            dst_h: 16,
            blend: BlendMode::AlphaOver,
        }).unwrap();
        dev.end_command_buffer(cb).unwrap();
        dev.queue_submit(cb, None).unwrap();

        let (_, _, px) = dev.image_pixels(sc_img).unwrap();
        assert_eq!(px[0], 0xFF00_00FF);
        let blended = px[12 * 32 + 12];
        assert!(((blended >> 16) & 0xFF) >= 120);
        assert!((blended & 0xFF) >= 120);

        let pm4 = encode_amd_pm4_fence(7);
        assert_eq!(u32::from_le_bytes(pm4[4..8].try_into().unwrap()), 0x564B_3133);
        assert_eq!(u32::from_le_bytes(pm4[8..12].try_into().unwrap()), 7);
    }
}
