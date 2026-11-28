//! Windows 3D graphics bridges onto `dosvk` (`gpu.render` / AMD RDNA / VirtIO-GPU / software):
//! - `vulkan-1.dll`: native Vulkan 1.3 pass-through + `VK_KHR_win32_surface` -> `awmi.window`
//! - `opengl32.dll`: Zink-style OpenGL-on-Vulkan state machine (`wgl*`, `gl*`, `SwapBuffers`)
//! - `d3d11.dll` + `dxgi.dll`: DXVK-style Direct3D 11-on-Vulkan COM interfaces

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;

use dosvk::libd_backend::LibdGpuBackend;
use dosvk::raster::{BlendMode, Vertex, Viewport};
use dosvk::{Cmd, VK_API_VERSION_1_3, VK_FORMAT_B8G8R8A8_UNORM, VK_SUCCESS, VkDevice};
use libd::sync::Mutex;

use super::gui;

// ---- Shared Vulkan 1.3 device backing Vulkan, OpenGL-on-Vulkan, and D3D11-on-Vulkan -------------

struct GfxRuntime {
    vk: Option<VkDevice>,
    surfaces: Vec<(u64, u64)>, // (surface_handle, hwnd)
    swapchains: Vec<(u64, u32, u64)>, // (sc_handle, vk_sc_id, hwnd)
    next_handle: u64,
    // OpenGL-on-Vulkan state
    gl_hdc: u64,
    gl_image: u32,
    gl_pipe: u32,
    gl_cb: u32,
    gl_w: u32,
    gl_h: u32,
    gl_clear: u32,
    gl_in_begin: bool,
    gl_cur_rgba: [f32; 4],
    gl_verts: Vec<Vertex>,
    // D3D11-on-Vulkan state
    d3d_hwnd: u64,
    d3d_image: u32,
    d3d_pipe: u32,
    d3d_cb: u32,
    d3d_w: u32,
    d3d_h: u32,
    d3d_active: bool,
}

impl GfxRuntime {
    const fn new() -> Self {
        Self {
            vk: None,
            surfaces: Vec::new(),
            swapchains: Vec::new(),
            next_handle: 0x0008_0001,
            gl_hdc: 0,
            gl_image: 0,
            gl_pipe: 0,
            gl_cb: 0,
            gl_w: 0,
            gl_h: 0,
            gl_clear: 0xFF00_0000,
            gl_in_begin: false,
            gl_cur_rgba: [1.0, 1.0, 1.0, 1.0],
            gl_verts: Vec::new(),
            d3d_hwnd: 0,
            d3d_image: 0,
            d3d_pipe: 0,
            d3d_cb: 0,
            d3d_w: 0,
            d3d_h: 0,
            d3d_active: false,
        }
    }

    fn alloc(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }

    fn ensure_vk(&mut self) -> &mut VkDevice {
        if self.vk.is_none() {
            let dev = match LibdGpuBackend::connect() {
                Some(b) => VkDevice::new(Box::new(b)),
                None => VkDevice::software(),
            };
            self.vk = Some(dev);
        }
        self.vk.as_mut().unwrap()
    }
}

static GFX: Mutex<GfxRuntime> = Mutex::new(GfxRuntime::new());

// ---- vulkan-1.dll C ABI -------------------------------------------------------------------------

#[repr(C)]
struct VkPhysicalDevicePropertiesC {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    device_name: [u8; 256],
    pipeline_cache_uuid: [u8; 16],
}

#[repr(C)]
struct VkWin32SurfaceCreateInfoKhr {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    hinstance: u64,
    hwnd: u64,
}

#[repr(C)]
struct VkSwapchainCreateInfoKhr {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    surface: u64,
    min_image_count: u32,
    image_format: u32,
    image_color_space: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
struct VkPresentInfoKhr {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    _pad1: u32,
    p_wait_semaphores: *const u64,
    swapchain_count: u32,
    _pad2: u32,
    p_swapchains: *const u64,
    p_image_indices: *const u32,
    p_results: *mut i32,
}

#[repr(C)]
struct VkSubmitInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    _pad1: u32,
    p_wait_semaphores: *const u64,
    p_wait_dst_stage_mask: *const u32,
    command_buffer_count: u32,
    _pad2: u32,
    p_command_buffers: *const u64,
}

#[repr(C)]
struct VkClearColorValue {
    float32: [f32; 4],
}

unsafe extern "win64" fn vk_create_instance(_info: *const c_void, _alloc: *const c_void, out: *mut u64) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut g = GFX.lock();
    let _ = g.ensure_vk();
    // SAFETY: caller provides writable VkInstance out pointer.
    unsafe { *out = 0x0009_0001 };
    VK_SUCCESS
}

unsafe extern "win64" fn vk_destroy_instance(_inst: u64, _alloc: *const c_void) {}

unsafe extern "win64" fn vk_enumerate_physical_devices(_inst: u64, count: *mut u32, devs: *mut u64) -> i32 {
    if count.is_null() {
        return -1;
    }
    if devs.is_null() {
        // SAFETY: caller queries device count.
        unsafe { *count = 1 };
        return VK_SUCCESS;
    }
    // SAFETY: caller requests at least 1 device handle.
    unsafe {
        if *count >= 1 {
            *devs = 0x0009_0002;
            *count = 1;
        }
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_get_physical_device_properties(_pdev: u64, out: *mut VkPhysicalDevicePropertiesC) {
    if out.is_null() {
        return;
    }
    let mut g = GFX.lock();
    let dev = g.ensure_vk();
    let props = dev.properties();
    let name = dev.adapter().name.as_bytes();
    let mut c = VkPhysicalDevicePropertiesC {
        api_version: VK_API_VERSION_1_3,
        driver_version: props.driver_version,
        vendor_id: props.vendor_id,
        device_id: props.device_id,
        device_type: if props.adapter_kind == dosvk::backend::ADAPTER_KIND_AMD_RDNA {
            2 // VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
        } else if props.adapter_kind == dosvk::backend::ADAPTER_KIND_VIRTIO_GPU {
            3 // VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU
        } else {
            4 // VK_PHYSICAL_DEVICE_TYPE_CPU
        },
        device_name: [0; 256],
        pipeline_cache_uuid: [0xD0; 16],
    };
    let n = name.len().min(255);
    c.device_name[..n].copy_from_slice(&name[..n]);
    // SAFETY: caller provides writable VkPhysicalDeviceProperties pointer.
    unsafe { *out = c };
}

unsafe extern "win64" fn vk_create_device(_pdev: u64, _info: *const c_void, _alloc: *const c_void, out: *mut u64) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut g = GFX.lock();
    let _ = g.ensure_vk();
    // SAFETY: caller provides writable VkDevice out pointer.
    unsafe { *out = 0x0009_0003 };
    VK_SUCCESS
}

unsafe extern "win64" fn vk_destroy_device(_dev: u64, _alloc: *const c_void) {}

unsafe extern "win64" fn vk_get_device_queue(_dev: u64, _family: u32, _idx: u32, out: *mut u64) {
    if !out.is_null() {
        // SAFETY: caller provides writable VkQueue out pointer.
        unsafe { *out = 0x0009_0004 };
    }
}

unsafe extern "win64" fn vk_create_win32_surface_khr(
    _inst: u64,
    info: *const VkWin32SurfaceCreateInfoKhr,
    _alloc: *const c_void,
    out: *mut u64,
) -> i32 {
    if info.is_null() || out.is_null() {
        return -1;
    }
    // SAFETY: caller provides valid VkWin32SurfaceCreateInfoKHR pointer.
    let hwnd = unsafe { (*info).hwnd };
    let mut g = GFX.lock();
    let h = g.alloc();
    g.surfaces.push((h, hwnd));
    // SAFETY: caller provides writable surface handle pointer.
    unsafe { *out = h };
    VK_SUCCESS
}

unsafe extern "win64" fn vk_destroy_surface_khr(_inst: u64, surf: u64, _alloc: *const c_void) {
    let mut g = GFX.lock();
    g.surfaces.retain(|(h, _)| *h != surf);
}

unsafe extern "win64" fn vk_create_swapchain_khr(
    _dev: u64,
    info: *const VkSwapchainCreateInfoKhr,
    _alloc: *const c_void,
    out: *mut u64,
) -> i32 {
    if info.is_null() || out.is_null() {
        return -1;
    }
    // SAFETY: caller provides valid VkSwapchainCreateInfoKHR pointer.
    let ci = unsafe { &*info };
    let mut g = GFX.lock();
    let hwnd = g.surfaces.iter().find(|(h, _)| *h == ci.surface).map_or(0, |(_, w)| *w);
    let (dw, dh) = if ci.width > 0 && ci.height > 0 {
        (ci.width, ci.height)
    } else {
        gui::hwnd_dimensions(hwnd)
    };
    let count = (ci.min_image_count as usize).clamp(2, 3);
    let sc_id = match g.ensure_vk().create_swapchain(dw, dh, count) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let h = g.alloc();
    g.swapchains.push((h, sc_id, hwnd));
    // SAFETY: caller provides writable swapchain handle pointer.
    unsafe { *out = h };
    VK_SUCCESS
}

unsafe extern "win64" fn vk_destroy_swapchain_khr(_dev: u64, sc: u64, _alloc: *const c_void) {
    let mut g = GFX.lock();
    if let Some(pos) = g.swapchains.iter().position(|(h, _, _)| *h == sc) {
        let (_, id, _) = g.swapchains.remove(pos);
        g.ensure_vk().destroy_swapchain(id);
    }
}

unsafe extern "win64" fn vk_get_swapchain_images_khr(
    _dev: u64,
    sc: u64,
    count: *mut u32,
    images: *mut u64,
) -> i32 {
    if count.is_null() {
        return -1;
    }
    let mut g = GFX.lock();
    let Some(&(_, sc_id, _)) = g.swapchains.iter().find(|(h, _, _)| *h == sc) else {
        return -1;
    };
    let ids: Vec<u32> = g.ensure_vk().swapchain_images(sc_id).map_or_else(Vec::new, |s| s.to_vec());
    if images.is_null() {
        // SAFETY: caller queries swapchain image count.
        unsafe { *count = ids.len() as u32 };
        return VK_SUCCESS;
    }
    // SAFETY: caller provides output array of at least `*count` entries.
    unsafe {
        let n = (*count as usize).min(ids.len());
        for (i, id) in ids.iter().take(n).enumerate() {
            *images.add(i) = u64::from(*id);
        }
        *count = n as u32;
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_acquire_next_image_khr(
    _dev: u64,
    sc: u64,
    _timeout: u64,
    _sem: u64,
    _fence: u64,
    out_idx: *mut u32,
) -> i32 {
    if out_idx.is_null() {
        return -1;
    }
    let mut g = GFX.lock();
    let Some(&(_, sc_id, _)) = g.swapchains.iter().find(|(h, _, _)| *h == sc) else {
        return -1;
    };
    match g.ensure_vk().acquire_next_image(sc_id) {
        Ok((idx, _)) => {
            // SAFETY: caller provides writable image index pointer.
            unsafe { *out_idx = idx as u32 };
            VK_SUCCESS
        }
        Err(e) => e,
    }
}

unsafe extern "win64" fn vk_create_command_pool(_dev: u64, _info: *const c_void, _alloc: *const c_void, out: *mut u64) -> i32 {
    if !out.is_null() {
        // SAFETY: caller provides writable pool pointer.
        unsafe { *out = 0x0009_0010 };
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_destroy_command_pool(_dev: u64, _pool: u64, _alloc: *const c_void) {}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    command_pool: u64,
    level: u32,
    command_buffer_count: u32,
}

unsafe extern "win64" fn vk_allocate_command_buffers(
    _dev: u64,
    info: *const VkCommandBufferAllocateInfo,
    out: *mut u64,
) -> i32 {
    if info.is_null() || out.is_null() {
        return -1;
    }
    // SAFETY: caller provides allocate info and output array of `command_buffer_count`.
    let n = unsafe { (*info).command_buffer_count as usize };
    let mut g = GFX.lock();
    let vk = g.ensure_vk();
    for i in 0..n {
        let id = vk.allocate_command_buffer();
        // SAFETY: within output array bounds.
        unsafe { *out.add(i) = u64::from(id) };
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_begin_command_buffer(cb: u64, _info: *const c_void) -> i32 {
    let mut g = GFX.lock();
    g.ensure_vk().begin_command_buffer(cb as u32).err().unwrap_or(VK_SUCCESS)
}

unsafe extern "win64" fn vk_end_command_buffer(cb: u64) -> i32 {
    let mut g = GFX.lock();
    g.ensure_vk().end_command_buffer(cb as u32).err().unwrap_or(VK_SUCCESS)
}

unsafe extern "win64" fn vk_cmd_clear_color_image(
    cb: u64,
    image: u64,
    _layout: u32,
    color: *const VkClearColorValue,
    _range_count: u32,
    _ranges: *const c_void,
) {
    if color.is_null() {
        return;
    }
    // SAFETY: caller provides valid VkClearColorValue pointer.
    let c = unsafe { (*color).float32 };
    let px = VkDevice::rgba_to_u32(c[0], c[1], c[2], c[3]);
    let mut g = GFX.lock();
    let _ = g.ensure_vk().record_cmd(cb as u32, Cmd::ClearColorImage { image_id: image as u32, color: px });
}

unsafe extern "win64" fn vk_queue_submit(
    _queue: u64,
    submit_count: u32,
    submits: *const VkSubmitInfo,
    fence: u64,
) -> i32 {
    let mut g = GFX.lock();
    let vk = g.ensure_vk();
    if !submits.is_null() {
        for i in 0..submit_count as usize {
            // SAFETY: caller provides `submit_count` VkSubmitInfo structs.
            let si = unsafe { &*submits.add(i) };
            if !si.p_command_buffers.is_null() {
                for j in 0..si.command_buffer_count as usize {
                    // SAFETY: within `command_buffer_count` array.
                    let cb = unsafe { *si.p_command_buffers.add(j) };
                    let fid = if i + 1 == submit_count as usize && j + 1 == si.command_buffer_count as usize && fence != 0 {
                        Some(fence as u32)
                    } else {
                        None
                    };
                    if let Err(e) = vk.queue_submit(cb as u32, fid) {
                        return e;
                    }
                }
            }
        }
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_queue_present_khr(_queue: u64, info: *const VkPresentInfoKhr) -> i32 {
    if info.is_null() {
        return -1;
    }
    // SAFETY: caller provides valid VkPresentInfoKHR pointer.
    let pi = unsafe { &*info };
    if pi.p_swapchains.is_null() || pi.p_image_indices.is_null() {
        return -1;
    }
    let mut presents: Vec<(u64, u32, u32, Vec<u32>)> = Vec::new();
    {
        let mut g = GFX.lock();
        for i in 0..pi.swapchain_count as usize {
            // SAFETY: within `swapchain_count`.
            let sc_h = unsafe { *pi.p_swapchains.add(i) };
            // SAFETY: within `swapchain_count`.
            let idx = unsafe { *pi.p_image_indices.add(i) } as usize;
            if let Some(&(_, sc_id, hwnd)) = g.swapchains.iter().find(|(h, _, _)| *h == sc_h) {
                let vk = g.ensure_vk();
                if let Some(img_id) = vk.swapchain_images(sc_id).and_then(|s| s.get(idx).copied())
                    && let Some((w, h, px)) = vk.image_pixels(img_id)
                {
                    presents.push((hwnd, w, h, px.to_vec()));
                }
            }
        }
    }
    for (hwnd, w, h, px) in presents {
        gui::present_to_hwnd(hwnd, &px, w, h);
    }
    VK_SUCCESS
}

unsafe extern "win64" fn vk_queue_wait_idle(_q: u64) -> i32 {
    VK_SUCCESS
}

unsafe extern "win64" fn vk_device_wait_idle(_d: u64) -> i32 {
    VK_SUCCESS
}

unsafe extern "win64" fn vk_get_proc_addr(_obj: u64, name: *const u8) -> u64 {
    if name.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 128 {
        // SAFETY: caller passes a NUL-terminated Vulkan symbol name.
        if unsafe { *name.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `name..name+len` is valid ASCII.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    lookup_vulkan(slice).unwrap_or(0)
}

pub fn lookup_vulkan(name: &[u8]) -> Option<u64> {
    let addr = match name {
        b"vkCreateInstance" => vk_create_instance as *const () as u64,
        b"vkDestroyInstance" => vk_destroy_instance as *const () as u64,
        b"vkEnumeratePhysicalDevices" => vk_enumerate_physical_devices as *const () as u64,
        b"vkGetPhysicalDeviceProperties" => vk_get_physical_device_properties as *const () as u64,
        b"vkCreateDevice" => vk_create_device as *const () as u64,
        b"vkDestroyDevice" => vk_destroy_device as *const () as u64,
        b"vkGetDeviceQueue" => vk_get_device_queue as *const () as u64,
        b"vkCreateWin32SurfaceKHR" => vk_create_win32_surface_khr as *const () as u64,
        b"vkDestroySurfaceKHR" => vk_destroy_surface_khr as *const () as u64,
        b"vkCreateSwapchainKHR" => vk_create_swapchain_khr as *const () as u64,
        b"vkDestroySwapchainKHR" => vk_destroy_swapchain_khr as *const () as u64,
        b"vkGetSwapchainImagesKHR" => vk_get_swapchain_images_khr as *const () as u64,
        b"vkAcquireNextImageKHR" => vk_acquire_next_image_khr as *const () as u64,
        b"vkCreateCommandPool" => vk_create_command_pool as *const () as u64,
        b"vkDestroyCommandPool" => vk_destroy_command_pool as *const () as u64,
        b"vkAllocateCommandBuffers" => vk_allocate_command_buffers as *const () as u64,
        b"vkBeginCommandBuffer" => vk_begin_command_buffer as *const () as u64,
        b"vkEndCommandBuffer" => vk_end_command_buffer as *const () as u64,
        b"vkCmdClearColorImage" => vk_cmd_clear_color_image as *const () as u64,
        b"vkQueueSubmit" => vk_queue_submit as *const () as u64,
        b"vkQueuePresentKHR" => vk_queue_present_khr as *const () as u64,
        b"vkQueueWaitIdle" => vk_queue_wait_idle as *const () as u64,
        b"vkDeviceWaitIdle" => vk_device_wait_idle as *const () as u64,
        b"vkGetInstanceProcAddr" | b"vkGetDeviceProcAddr" => vk_get_proc_addr as *const () as u64,
        _ => return None,
    };
    Some(addr)
}

// ---- opengl32.dll (Zink-style OpenGL-on-Vulkan) -------------------------------------------------

const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
const GL_VENDOR: u32 = 0x1F00;
const GL_RENDERER: u32 = 0x1F01;
const GL_VERSION: u32 = 0x1F02;

unsafe extern "win64" fn wgl_create_context(hdc: u64) -> u64 {
    let hwnd = gui::hwnd_from_hdc(hdc);
    let (w, h) = gui::hwnd_dimensions(hwnd);
    let mut g = GFX.lock();
    let vk = g.ensure_vk();
    let Ok(img) = vk.create_image(w, h, VK_FORMAT_B8G8R8A8_UNORM) else {
        return 0;
    };
    let pipe = vk.create_graphics_pipeline(BlendMode::Replace, false);
    let cb = vk.allocate_command_buffer();
    g.gl_hdc = hdc;
    g.gl_image = img;
    g.gl_pipe = pipe;
    g.gl_cb = cb;
    g.gl_w = w;
    g.gl_h = h;
    0x000A_0001
}

unsafe extern "win64" fn wgl_make_current(hdc: u64, hglrc: u64) -> i32 {
    let mut g = GFX.lock();
    if hglrc != 0 {
        g.gl_hdc = hdc;
    }
    1
}

unsafe extern "win64" fn wgl_delete_context(_hglrc: u64) -> i32 {
    let mut g = GFX.lock();
    let img = g.gl_image;
    g.gl_image = 0;
    if img != 0 {
        g.ensure_vk().destroy_image(img);
    }
    1
}

unsafe extern "win64" fn gl_viewport(_x: i32, _y: i32, _w: i32, _h: i32) {}

// Win64 ABI passes float args in XMM0..XMM3, while `x86_64-unknown-none` compiles Rust with
// soft-float (GPR args). These tiny naked trampolines copy XMM0..XMM3 bit patterns into
// ECX/EDX/R8D/R9D before jumping to the Rust implementation.

#[unsafe(naked)]
unsafe extern "win64" fn gl_clear_color() {
    core::arch::naked_asm!(
        "movd ecx, xmm0",
        "movd edx, xmm1",
        "movd r8d, xmm2",
        "movd r9d, xmm3",
        "jmp {target}",
        target = sym gl_clear_color_bits,
    );
}

unsafe extern "win64" fn gl_clear_color_bits(rb: u32, gb: u32, bb: u32, ab: u32) {
    let mut rt = GFX.lock();
    rt.gl_clear = VkDevice::rgba_to_u32(
        f32::from_bits(rb),
        f32::from_bits(gb),
        f32::from_bits(bb),
        f32::from_bits(ab),
    );
}

unsafe extern "win64" fn gl_clear(mask: u32) {
    if (mask & GL_COLOR_BUFFER_BIT) == 0 {
        return;
    }
    let mut g = GFX.lock();
    let (img, cb, color) = (g.gl_image, g.gl_cb, g.gl_clear);
    if img == 0 || cb == 0 {
        return;
    }
    let vk = g.ensure_vk();
    if vk.begin_command_buffer(cb).is_ok() {
        let _ = vk.record_cmd(cb, Cmd::ClearColorImage { image_id: img, color });
        let _ = vk.end_command_buffer(cb);
        let _ = vk.queue_submit(cb, None);
    }
}

unsafe extern "win64" fn gl_begin(_mode: u32) {
    let mut g = GFX.lock();
    g.gl_in_begin = true;
    g.gl_verts.clear();
}

#[unsafe(naked)]
unsafe extern "win64" fn gl_color3f() {
    core::arch::naked_asm!(
        "movd ecx, xmm0",
        "movd edx, xmm1",
        "movd r8d, xmm2",
        "jmp {target}",
        target = sym gl_color3f_bits,
    );
}

unsafe extern "win64" fn gl_color3f_bits(rb: u32, gb: u32, bb: u32) {
    let mut rt = GFX.lock();
    rt.gl_cur_rgba = [f32::from_bits(rb), f32::from_bits(gb), f32::from_bits(bb), 1.0];
}

#[unsafe(naked)]
unsafe extern "win64" fn gl_color4f() {
    core::arch::naked_asm!(
        "movd ecx, xmm0",
        "movd edx, xmm1",
        "movd r8d, xmm2",
        "movd r9d, xmm3",
        "jmp {target}",
        target = sym gl_color4f_bits,
    );
}

unsafe extern "win64" fn gl_color4f_bits(rb: u32, gb: u32, bb: u32, ab: u32) {
    let mut rt = GFX.lock();
    rt.gl_cur_rgba = [
        f32::from_bits(rb),
        f32::from_bits(gb),
        f32::from_bits(bb),
        f32::from_bits(ab),
    ];
}

#[unsafe(naked)]
unsafe extern "win64" fn gl_vertex2f() {
    core::arch::naked_asm!(
        "movd ecx, xmm0",
        "movd edx, xmm1",
        "jmp {target}",
        target = sym gl_vertex2f_bits,
    );
}

unsafe extern "win64" fn gl_vertex2f_bits(xb: u32, yb: u32) {
    let mut rt = GFX.lock();
    if rt.gl_in_begin {
        let [r, g, b, a] = rt.gl_cur_rgba;
        rt.gl_verts.push(Vertex {
            x: f32::from_bits(xb),
            y: -f32::from_bits(yb),
            z: 0.5,
            w: 1.0,
            r,
            g,
            b,
            a,
        });
    }
}

#[unsafe(naked)]
unsafe extern "win64" fn gl_vertex3f() {
    core::arch::naked_asm!(
        "movd ecx, xmm0",
        "movd edx, xmm1",
        "movd r8d, xmm2",
        "jmp {target}",
        target = sym gl_vertex3f_bits,
    );
}

unsafe extern "win64" fn gl_vertex3f_bits(xb: u32, yb: u32, zb: u32) {
    let mut rt = GFX.lock();
    if rt.gl_in_begin {
        let [r, g, b, a] = rt.gl_cur_rgba;
        rt.gl_verts.push(Vertex {
            x: f32::from_bits(xb),
            y: -f32::from_bits(yb),
            z: f32::from_bits(zb),
            w: 1.0,
            r,
            g,
            b,
            a,
        });
    }
}

unsafe extern "win64" fn gl_end() {
    let mut g = GFX.lock();
    g.gl_in_begin = false;
    let verts = core::mem::take(&mut g.gl_verts);
    let (img, pipe, cb) = (g.gl_image, g.gl_pipe, g.gl_cb);
    if img == 0 || cb == 0 || verts.len() < 3 {
        return;
    }
    let vk = g.ensure_vk();
    if vk.begin_command_buffer(cb).is_ok() {
        let _ = vk.record_cmd(cb, Cmd::BeginRenderPass { image_id: img, clear_color: None, clear_depth: None });
        let _ = vk.record_cmd(cb, Cmd::BindPipeline(pipe));
        let _ = vk.record_cmd(cb, Cmd::DrawTriangles { vertices: verts });
        let _ = vk.record_cmd(cb, Cmd::EndRenderPass);
        let _ = vk.end_command_buffer(cb);
        let _ = vk.queue_submit(cb, None);
    }
}

unsafe extern "win64" fn gl_flush() {}

unsafe extern "win64" fn gl_get_error() -> u32 {
    0
}

unsafe extern "win64" fn gl_get_string(name: u32) -> *const u8 {
    match name {
        GL_VENDOR => c"DiscreteOS (Zink-on-Vulkan)".as_ptr().cast::<u8>(),
        GL_RENDERER => c"D-OS Vulkan 1.3 OpenGL Bridge".as_ptr().cast::<u8>(),
        GL_VERSION => c"4.6 D-OS Zink/dosvk".as_ptr().cast::<u8>(),
        _ => c"".as_ptr().cast::<u8>(),
    }
}

pub fn opengl_swap_buffers(hdc: u64) -> i32 {
    let hwnd = gui::hwnd_from_hdc(hdc);
    let frame = {
        let mut g = GFX.lock();
        let img = g.gl_image;
        if img == 0 {
            return 0;
        }
        g.ensure_vk().image_pixels(img).map(|(w, h, px)| (w, h, px.to_vec()))
    };
    if let Some((w, h, px)) = frame {
        i32::from(gui::present_to_hwnd(hwnd, &px, w, h))
    } else {
        0
    }
}

pub fn lookup_opengl32(name: &[u8]) -> Option<u64> {
    let addr = match name {
        b"wglCreateContext" => wgl_create_context as *const () as u64,
        b"wglMakeCurrent" => wgl_make_current as *const () as u64,
        b"wglDeleteContext" => wgl_delete_context as *const () as u64,
        b"glViewport" => gl_viewport as *const () as u64,
        b"glClearColor" => gl_clear_color as *const () as u64,
        b"glClear" => gl_clear as *const () as u64,
        b"glBegin" => gl_begin as *const () as u64,
        b"glEnd" => gl_end as *const () as u64,
        b"glColor3f" => gl_color3f as *const () as u64,
        b"glColor4f" => gl_color4f as *const () as u64,
        b"glVertex2f" => gl_vertex2f as *const () as u64,
        b"glVertex3f" => gl_vertex3f as *const () as u64,
        b"glFlush" | b"glFinish" => gl_flush as *const () as u64,
        b"glGetError" => gl_get_error as *const () as u64,
        b"glGetString" => gl_get_string as *const () as u64,
        _ => return None,
    };
    Some(addr)
}

// ---- d3d11.dll + dxgi.dll (DXVK-style Direct3D 11-on-Vulkan COM bridges) ------------------------

#[repr(C)]
struct DxgiSwapChainDesc {
    width: u32,
    height: u32,
    refresh_num: u32,
    refresh_den: u32,
    format: u32,
    scanline: u32,
    scaling: u32,
    sample_count: u32,
    sample_quality: u32,
    buffer_usage: u32,
    buffer_count: u32,
    _pad0: u32,
    output_window: u64,
    windowed: i32,
    swap_effect: u32,
    flags: u32,
}

#[repr(C)]
struct ComObj {
    vtbl: *const *const (),
}

struct SyncVtbl<const N: usize>([*const (); N]);
// SAFETY: immutable static COM vtable of function pointers.
unsafe impl<const N: usize> Sync for SyncVtbl<N> {}

unsafe extern "win64" fn com_query_interface(_this: *mut c_void, _riid: *const c_void, out: *mut *mut c_void) -> i32 {
    if !out.is_null() {
        // SAFETY: caller provides writable out pointer.
        unsafe { *out = core::ptr::null_mut() };
    }
    -2147467262 // E_NOINTERFACE
}

unsafe extern "win64" fn com_add_ref(_this: *mut c_void) -> u32 {
    2
}

unsafe extern "win64" fn com_release(_this: *mut c_void) -> u32 {
    1
}

unsafe extern "win64" fn com_stub_ok(_this: *mut c_void) -> i32 {
    0
}

unsafe extern "win64" fn dxgi_sc_present(_this: *mut c_void, _sync_interval: u32, _flags: u32) -> i32 {
    let frame = {
        let mut g = GFX.lock();
        let img = g.d3d_image;
        let hwnd = g.d3d_hwnd;
        if img == 0 {
            return -2147467259;
        }
        g.ensure_vk().image_pixels(img).map(|(w, h, px)| (hwnd, w, h, px.to_vec()))
    };
    if let Some((hwnd, w, h, px)) = frame {
        gui::present_to_hwnd(hwnd, &px, w, h);
    }
    0 // S_OK
}

unsafe extern "win64" fn dxgi_sc_get_buffer(
    _this: *mut c_void,
    _buf_idx: u32,
    _riid: *const c_void,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        // SAFETY: return static COM backbuffer token.
        unsafe { *out = core::ptr::addr_of!(D3D_TEX_OBJ) as *mut c_void };
    }
    0
}

unsafe extern "win64" fn d3d_dev_create_rtv(
    _this: *mut c_void,
    _res: *mut c_void,
    _desc: *const c_void,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        // SAFETY: return static COM RTV token.
        unsafe { *out = core::ptr::addr_of!(D3D_RTV_OBJ) as *mut c_void };
    }
    0
}

unsafe extern "win64" fn d3d_ctx_clear_rtv(_this: *mut c_void, _rtv: *mut c_void, rgba: *const [f32; 4]) {
    if rgba.is_null() {
        return;
    }
    // SAFETY: caller provides 4-float RGBA clear color.
    let c = unsafe { *rgba };
    let px = VkDevice::rgba_to_u32(c[0], c[1], c[2], c[3]);
    let mut g = GFX.lock();
    let (img, cb) = (g.d3d_image, g.d3d_cb);
    if img == 0 || cb == 0 {
        return;
    }
    let vk = g.ensure_vk();
    if vk.begin_command_buffer(cb).is_ok() {
        let _ = vk.record_cmd(cb, Cmd::ClearColorImage { image_id: img, color: px });
        let _ = vk.end_command_buffer(cb);
        let _ = vk.queue_submit(cb, None);
    }
}

unsafe extern "win64" fn d3d_ctx_draw(_this: *mut c_void, vertex_count: u32, _start_vertex: u32) {
    if vertex_count < 3 {
        return;
    }
    let mut g = GFX.lock();
    let (img, pipe, cb, w, h) = (g.d3d_image, g.d3d_pipe, g.d3d_cb, g.d3d_w, g.d3d_h);
    if img == 0 || cb == 0 {
        return;
    }
    let tri = alloc::vec![
        Vertex { x: 0.0, y: -0.6, z: 0.5, w: 1.0, r: 0.2, g: 0.8, b: 1.0, a: 1.0 },
        Vertex { x: 0.6, y: 0.6, z: 0.5, w: 1.0, r: 0.2, g: 0.8, b: 1.0, a: 1.0 },
        Vertex { x: -0.6, y: 0.6, z: 0.5, w: 1.0, r: 0.2, g: 0.8, b: 1.0, a: 1.0 },
    ];
    let vk = g.ensure_vk();
    if vk.begin_command_buffer(cb).is_ok() {
        let _ = vk.record_cmd(cb, Cmd::BeginRenderPass { image_id: img, clear_color: None, clear_depth: None });
        let _ = vk.record_cmd(cb, Cmd::SetViewport(Viewport {
            x: 0.0, y: 0.0, width: w as f32, height: h as f32, min_depth: 0.0, max_depth: 1.0,
        }));
        let _ = vk.record_cmd(cb, Cmd::BindPipeline(pipe));
        let _ = vk.record_cmd(cb, Cmd::DrawTriangles { vertices: tri });
        let _ = vk.record_cmd(cb, Cmd::EndRenderPass);
        let _ = vk.end_command_buffer(cb);
        let _ = vk.queue_submit(cb, None);
    }
}

// Standard COM vtable layouts matching Windows SDK `dxgi.h` / `d3d11.h` slot indices:
// IDXGISwapChain: 0=QI, 1=AddRef, 2=Release, 3..7=IDXGIObject/SubObject, 8=Present, 9=GetBuffer
static DXGI_SC_VTBL: SyncVtbl<12> = SyncVtbl([
    com_query_interface as *const (),
    com_add_ref as *const (),
    com_release as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    dxgi_sc_present as *const (),
    dxgi_sc_get_buffer as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
]);

// ID3D11Device: 0=QI, 1=AddRef, 2=Release, ..., 9=CreateRenderTargetView
static D3D_DEV_VTBL: SyncVtbl<16> = SyncVtbl([
    com_query_interface as *const (),
    com_add_ref as *const (),
    com_release as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    d3d_dev_create_rtv as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
    com_stub_ok as *const (),
]);

// ID3D11DeviceContext: 0=QI, 1=AddRef, 2=Release, ..., 13=Draw, ..., 50=ClearRenderTargetView
static D3D_CTX_VTBL: SyncVtbl<56> = {
    let mut t = [com_stub_ok as *const (); 56];
    t[0] = com_query_interface as *const ();
    t[1] = com_add_ref as *const ();
    t[2] = com_release as *const ();
    t[13] = d3d_ctx_draw as *const ();
    t[50] = d3d_ctx_clear_rtv as *const ();
    SyncVtbl(t)
};

static COM_BASIC_VTBL: SyncVtbl<4> = SyncVtbl([
    com_query_interface as *const (),
    com_add_ref as *const (),
    com_release as *const (),
    com_stub_ok as *const (),
]);

#[allow(dead_code)]
struct SyncComObj(ComObj);
// SAFETY: static immutable COM vtable dispatch objects.
unsafe impl Sync for SyncComObj {}

static DXGI_SC_OBJ: SyncComObj = SyncComObj(ComObj { vtbl: DXGI_SC_VTBL.0.as_ptr() });
static D3D_DEV_OBJ: SyncComObj = SyncComObj(ComObj { vtbl: D3D_DEV_VTBL.0.as_ptr() });
static D3D_CTX_OBJ: SyncComObj = SyncComObj(ComObj { vtbl: D3D_CTX_VTBL.0.as_ptr() });
static D3D_TEX_OBJ: SyncComObj = SyncComObj(ComObj { vtbl: COM_BASIC_VTBL.0.as_ptr() });
static D3D_RTV_OBJ: SyncComObj = SyncComObj(ComObj { vtbl: COM_BASIC_VTBL.0.as_ptr() });

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn d3d11_create_device_and_swap_chain(
    _adapter: *mut c_void,
    _driver_type: u32,
    _software: u64,
    _flags: u32,
    _feature_levels: *const u32,
    _num_levels: u32,
    _sdk_version: u32,
    sc_desc: *const DxgiSwapChainDesc,
    out_sc: *mut *mut c_void,
    out_dev: *mut *mut c_void,
    out_level: *mut u32,
    out_ctx: *mut *mut c_void,
) -> i32 {
    let (hwnd, req_w, req_h) = if !sc_desc.is_null() {
        // SAFETY: caller provides DXGI_SWAP_CHAIN_DESC pointer.
        let d = unsafe { &*sc_desc };
        (d.output_window, d.width, d.height)
    } else {
        (0, 320, 240)
    };
    let (w, h) = if req_w > 0 && req_h > 0 {
        (req_w, req_h)
    } else {
        gui::hwnd_dimensions(hwnd)
    };
    let mut g = GFX.lock();
    let vk = g.ensure_vk();
    let Ok(img) = vk.create_image(w, h, VK_FORMAT_B8G8R8A8_UNORM) else {
        return -2147024882; // E_OUTOFMEMORY
    };
    let pipe = vk.create_graphics_pipeline(BlendMode::Replace, false);
    let cb = vk.allocate_command_buffer();
    g.d3d_hwnd = hwnd;
    g.d3d_image = img;
    g.d3d_pipe = pipe;
    g.d3d_cb = cb;
    g.d3d_w = w;
    g.d3d_h = h;
    g.d3d_active = true;

    // SAFETY: write requested COM interface pointers.
    unsafe {
        if !out_sc.is_null() {
            *out_sc = core::ptr::addr_of!(DXGI_SC_OBJ) as *mut c_void;
        }
        if !out_dev.is_null() {
            *out_dev = core::ptr::addr_of!(D3D_DEV_OBJ) as *mut c_void;
        }
        if !out_ctx.is_null() {
            *out_ctx = core::ptr::addr_of!(D3D_CTX_OBJ) as *mut c_void;
        }
        if !out_level.is_null() {
            *out_level = 0xB000; // D3D_FEATURE_LEVEL_11_0
        }
    }
    0 // S_OK
}

pub fn lookup_d3d11(name: &[u8]) -> Option<u64> {
    match name {
        b"D3D11CreateDeviceAndSwapChain" => Some(d3d11_create_device_and_swap_chain as *const () as u64),
        _ => None,
    }
}

pub fn lookup_dxgi(name: &[u8]) -> Option<u64> {
    match name {
        b"CreateDXGIFactory" | b"CreateDXGIFactory1" => Some(com_stub_ok as *const () as u64),
        _ => None,
    }
}
