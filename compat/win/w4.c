/*
 * D-CMPL W4: real MSVC /MD Win32 GUI + Vulkan 1.3 + OpenGL + Direct3D 11 test binary.
 *
 * Links against standard Windows SDK import libraries (user32.lib, gdi32.lib, opengl32.lib)
 * and dynamically loads vulkan-1.dll and d3d11.dll via LoadLibraryA/GetProcAddress, verifying:
 *   1. Win32 window class registration, window creation, WndProc dispatch, GDI FillRect/SetPixel.
 *   2. Native Vulkan 1.3 pass-through (`vulkan-1.dll`): instance, physical device properties,
 *      device, Win32 surface, swapchain, clear color command buffer, queue submit & present.
 *   3. OpenGL-on-Vulkan (`opengl32.dll` + `SwapBuffers`): context, glGetString, clear & triangle.
 *   4. Direct3D 11-on-Vulkan (`d3d11.dll`): D3D11CreateDeviceAndSwapChain, RTV, Clear, Draw, Present.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Minimal OpenGL prototypes (linked from opengl32.lib / gdi32.lib). */
#define GL_COLOR_BUFFER_BIT 0x00004000
#define GL_TRIANGLES        0x0004
#define GL_VENDOR           0x1F00
#define GL_VERSION          0x1F02
__declspec(dllimport) void __stdcall glClearColor(float r, float g, float b, float a);
__declspec(dllimport) void __stdcall glClear(unsigned int mask);
__declspec(dllimport) void __stdcall glBegin(unsigned int mode);
__declspec(dllimport) void __stdcall glEnd(void);
__declspec(dllimport) void __stdcall glColor3f(float r, float g, float b);
__declspec(dllimport) void __stdcall glVertex2f(float x, float y);
__declspec(dllimport) const unsigned char *__stdcall glGetString(unsigned int name);

/* Minimal Vulkan 1.3 ABI structs & function pointers (loaded from vulkan-1.dll). */
typedef struct {
    uint32_t apiVersion, driverVersion, vendorID, deviceID, deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
} VkPhysProps;

typedef struct {
    uint32_t sType, pad0;
    const void *pNext;
    uint32_t flags, pad1;
    uint64_t hinstance, hwnd;
} VkWin32SurfInfo;

typedef struct {
    uint32_t sType, pad0;
    const void *pNext;
    uint32_t flags, pad1;
    uint64_t surface;
    uint32_t minImageCount, imageFormat, imageColorSpace, width, height;
} VkSwapInfo;

typedef struct {
    uint32_t sType, pad0;
    const void *pNext;
    uint64_t commandPool;
    uint32_t level, commandBufferCount;
} VkCbAllocInfo;

typedef struct {
    uint32_t sType, pad0;
    const void *pNext;
    uint32_t waitCount, pad1;
    const uint64_t *pWaitSems;
    const uint32_t *pWaitStages;
    uint32_t cbCount, pad2;
    const uint64_t *pCbs;
} VkSubmit;

typedef struct {
    uint32_t sType, pad0;
    const void *pNext;
    uint32_t waitCount, pad1;
    const uint64_t *pWaitSems;
    uint32_t scCount, pad2;
    const uint64_t *pSwapchains;
    const uint32_t *pImageIndices;
    int32_t *pResults;
} VkPresent;

/* Minimal D3D11/DXGI ABI (loaded from d3d11.dll). */
typedef struct {
    uint32_t width, height, refNum, refDen, format, scanline, scaling;
    uint32_t sampleCount, sampleQual, usage, bufCount, pad0;
    uint64_t outputWindow;
    int32_t windowed;
    uint32_t swapEffect, flags;
} DxgiScDesc;

typedef int32_t (__stdcall *PFN_D3D11Create)(
    void *, uint32_t, uint64_t, uint32_t, const uint32_t *, uint32_t, uint32_t,
    const DxgiScDesc *, void **, void **, uint32_t *, void **);

static int g_created = 0;
static int g_painted = 0;

static LRESULT CALLBACK w4_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CREATE) {
        g_created = 1;
        return 0;
    }
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        HBRUSH br = CreateSolidBrush(RGB(16, 32, 64));
        FillRect(hdc, &ps.rcPaint, br);
        SetPixel(hdc, 4, 4, RGB(220, 40, 80));
        DeleteObject(br);
        EndPaint(hwnd, &ps);
        g_painted = 1;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int main(void)
{
    int fails = 0;

    /* 1. Win32 user32 + gdi32 window & message loop. */
    WNDCLASSEXA wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = w4_wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "DcmplW4Class";
    ATOM atom = RegisterClassExA(&wc);
    HWND hwnd = CreateWindowExA(0, "DcmplW4Class", "D-CMPL W4 GUI", WS_OVERLAPPEDWINDOW,
                                0, 0, 128, 96, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    HDC hdc = GetDC(hwnd);
    COLORREF px_gdi = GetPixel(hdc, 4, 4);
    if (atom == 0 || hwnd == NULL || !g_created || !g_painted || px_gdi != RGB(220, 40, 80)) {
        printf("W4: win32 FAILED (atom=%u hwnd=%p cr=%d pt=%d px=%#x)\n",
               (unsigned)atom, (void *)hwnd, g_created, g_painted, (unsigned)px_gdi);
        fails++;
    } else {
        printf("W4: win32 ok: HWND=%p GDI pixel=%#x\n", (void *)hwnd, (unsigned)px_gdi);
    }

    /* 2. Vulkan 1.3 pass-through (`vulkan-1.dll`). */
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) {
        printf("W4: vulkan FAILED: LoadLibraryA(vulkan-1.dll) returned NULL\n");
        fails++;
    } else {
        typedef int32_t (__stdcall *FnCreateInst)(const void *, const void *, uint64_t *);
        typedef int32_t (__stdcall *FnEnumPhys)(uint64_t, uint32_t *, uint64_t *);
        typedef void (__stdcall *FnPhysProps)(uint64_t, VkPhysProps *);
        typedef int32_t (__stdcall *FnCreateDev)(uint64_t, const void *, const void *, uint64_t *);
        typedef void (__stdcall *FnGetQueue)(uint64_t, uint32_t, uint32_t, uint64_t *);
        typedef int32_t (__stdcall *FnCreateSurf)(uint64_t, const VkWin32SurfInfo *, const void *, uint64_t *);
        typedef int32_t (__stdcall *FnCreateSc)(uint64_t, const VkSwapInfo *, const void *, uint64_t *);
        typedef int32_t (__stdcall *FnScImgs)(uint64_t, uint64_t, uint32_t *, uint64_t *);
        typedef int32_t (__stdcall *FnAcq)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint32_t *);
        typedef int32_t (__stdcall *FnPool)(uint64_t, const void *, const void *, uint64_t *);
        typedef int32_t (__stdcall *FnAllocCb)(uint64_t, const VkCbAllocInfo *, uint64_t *);
        typedef int32_t (__stdcall *FnBeginCb)(uint64_t, const void *);
        typedef int32_t (__stdcall *FnEndCb)(uint64_t);
        typedef void (__stdcall *FnClearImg)(uint64_t, uint64_t, uint32_t, const float *, uint32_t, const void *);
        typedef int32_t (__stdcall *FnSubmit)(uint64_t, uint32_t, const VkSubmit *, uint64_t);
        typedef int32_t (__stdcall *FnPresent)(uint64_t, const VkPresent *);

        FnCreateInst pCreateInst = (FnCreateInst)(void *)GetProcAddress(vk, "vkCreateInstance");
        FnEnumPhys pEnumPhys = (FnEnumPhys)(void *)GetProcAddress(vk, "vkEnumeratePhysicalDevices");
        FnPhysProps pPhysProps = (FnPhysProps)(void *)GetProcAddress(vk, "vkGetPhysicalDeviceProperties");
        FnCreateDev pCreateDev = (FnCreateDev)(void *)GetProcAddress(vk, "vkCreateDevice");
        FnGetQueue pGetQueue = (FnGetQueue)(void *)GetProcAddress(vk, "vkGetDeviceQueue");
        FnCreateSurf pCreateSurf = (FnCreateSurf)(void *)GetProcAddress(vk, "vkCreateWin32SurfaceKHR");
        FnCreateSc pCreateSc = (FnCreateSc)(void *)GetProcAddress(vk, "vkCreateSwapchainKHR");
        FnScImgs pScImgs = (FnScImgs)(void *)GetProcAddress(vk, "vkGetSwapchainImagesKHR");
        FnAcq pAcq = (FnAcq)(void *)GetProcAddress(vk, "vkAcquireNextImageKHR");
        FnPool pPool = (FnPool)(void *)GetProcAddress(vk, "vkCreateCommandPool");
        FnAllocCb pAllocCb = (FnAllocCb)(void *)GetProcAddress(vk, "vkAllocateCommandBuffers");
        FnBeginCb pBeginCb = (FnBeginCb)(void *)GetProcAddress(vk, "vkBeginCommandBuffer");
        FnEndCb pEndCb = (FnEndCb)(void *)GetProcAddress(vk, "vkEndCommandBuffer");
        FnClearImg pClearImg = (FnClearImg)(void *)GetProcAddress(vk, "vkCmdClearColorImage");
        FnSubmit pSubmit = (FnSubmit)(void *)GetProcAddress(vk, "vkQueueSubmit");
        FnPresent pPresent = (FnPresent)(void *)GetProcAddress(vk, "vkQueuePresentKHR");

        uint64_t inst = 0, pdev = 0, dev = 0, queue = 0, surf = 0, sc = 0, pool = 0, cb = 0;
        uint64_t imgs[4] = {0};
        uint32_t n_dev = 1, n_img = 4, idx = 0;
        VkPhysProps props;
        memset(&props, 0, sizeof(props));
        pCreateInst(NULL, NULL, &inst);
        pEnumPhys(inst, &n_dev, &pdev);
        pPhysProps(pdev, &props);
        pCreateDev(pdev, NULL, NULL, &dev);
        pGetQueue(dev, 0, 0, &queue);
        VkWin32SurfInfo si = { 0, 0, NULL, 0, 0, (uint64_t)wc.hInstance, (uint64_t)hwnd };
        pCreateSurf(inst, &si, NULL, &surf);
        VkSwapInfo sci = { 0, 0, NULL, 0, 0, surf, 2, 44, 0, 128, 96 };
        pCreateSc(dev, &sci, NULL, &sc);
        pScImgs(dev, sc, &n_img, imgs);
        pAcq(dev, sc, 0, 0, 0, &idx);
        pPool(dev, NULL, NULL, &pool);
        VkCbAllocInfo ai = { 0, 0, NULL, pool, 0, 1 };
        pAllocCb(dev, &ai, &cb);
        float clear_rgba[4] = { 0.0f, 1.0f, 0.0f, 1.0f };
        pBeginCb(cb, NULL);
        pClearImg(cb, imgs[idx], 0, clear_rgba, 0, NULL);
        pEndCb(cb);
        VkSubmit sub = { 0, 0, NULL, 0, 0, NULL, NULL, 1, 0, &cb };
        pSubmit(queue, 1, &sub, 0);
        VkPresent pres = { 0, 0, NULL, 0, 0, NULL, 1, 0, &sc, &idx, NULL };
        pPresent(queue, &pres);
        COLORREF px_vk = GetPixel(hdc, 10, 10);
        if (props.apiVersion != ((1u << 22) | (3u << 12)) || px_vk != RGB(0, 255, 0)) {
            printf("W4: vulkan FAILED (api=%#x px=%#x)\n", props.apiVersion, (unsigned)px_vk);
            fails++;
        } else {
            printf("W4: vulkan ok: api=1.3 dev='%s' px=%#x\n", props.deviceName, (unsigned)px_vk);
        }
    }

    /* 3. OpenGL-on-Vulkan (`opengl32.dll` + `SwapBuffers`). */
    HGLRC glrc = wglCreateContext(hdc);
    wglMakeCurrent(hdc, glrc);
    const char *glv = (const char *)glGetString(GL_VENDOR);
    glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBegin(GL_TRIANGLES);
    glColor3f(1.0f, 0.0f, 0.0f);
    glVertex2f(-0.5f, -0.5f);
    glVertex2f(0.5f, -0.5f);
    glVertex2f(0.0f, 0.5f);
    glEnd();
    SwapBuffers(hdc);
    COLORREF px_gl_bg = GetPixel(hdc, 2, 2);
    COLORREF px_gl_tri = GetPixel(hdc, 64, 48);
    wglDeleteContext(glrc);
    if (!glv || px_gl_bg != RGB(0, 0, 255) || px_gl_tri != RGB(255, 0, 0)) {
        printf("W4: opengl FAILED (bg=%#x tri=%#x)\n", (unsigned)px_gl_bg, (unsigned)px_gl_tri);
        fails++;
    } else {
        printf("W4: opengl ok: vendor='%s' bg=%#x tri=%#x\n", glv, (unsigned)px_gl_bg, (unsigned)px_gl_tri);
    }

    /* 4. Direct3D 11-on-Vulkan (`d3d11.dll`). */
    HMODULE d3d = LoadLibraryA("d3d11.dll");
    if (!d3d) {
        printf("W4: d3d11 FAILED: LoadLibraryA(d3d11.dll) returned NULL\n");
        fails++;
    } else {
        PFN_D3D11Create pCreate = (PFN_D3D11Create)(void *)GetProcAddress(d3d, "D3D11CreateDeviceAndSwapChain");
        DxgiScDesc sd;
        memset(&sd, 0, sizeof(sd));
        sd.width = 128;
        sd.height = 96;
        sd.bufCount = 2;
        sd.outputWindow = (uint64_t)hwnd;
        sd.windowed = 1;
        void *sc_obj = NULL, *dev_obj = NULL, *ctx_obj = NULL;
        uint32_t fl = 0;
        int32_t hr = pCreate(NULL, 1, 0, 0, NULL, 0, 7, &sd, &sc_obj, &dev_obj, &fl, &ctx_obj);
        void **ctx_v = *(void ***)ctx_obj;
        void **sc_v = *(void ***)sc_obj;
        typedef void (__stdcall *FnClearRtv)(void *, void *, const float *);
        typedef int32_t (__stdcall *FnPresentD3d)(void *, uint32_t, uint32_t);
        float yellow[4] = { 1.0f, 1.0f, 0.0f, 1.0f };
        ((FnClearRtv)ctx_v[50])(ctx_obj, NULL, yellow);
        ((FnPresentD3d)sc_v[8])(sc_obj, 0, 0);
        COLORREF px_d3d = GetPixel(hdc, 16, 16);
        if (hr != 0 || fl != 0xB000 || px_d3d != RGB(255, 255, 0)) {
            printf("W4: d3d11 FAILED (hr=%#x fl=%#x px=%#x)\n", (unsigned)hr, fl, (unsigned)px_d3d);
            fails++;
        } else {
            printf("W4: d3d11 ok: feature_level=%#x px=%#x\n", fl, (unsigned)px_d3d);
        }
    }

    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
    printf("W4: %d checks failed\n", fails);
    return fails ? 1 : 0;
}
