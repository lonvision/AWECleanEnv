// AWECleanEnv_lite.m — 精简版（纯 objc runtime，无 Foundation 依赖）
// 用途: 体积最小、依赖最少，仅拦截布尔位，不做镜像名过滤
// 编译: clang -arch arm64 -miphoneos-version-min=15.0 -isysroot $SDK -dynamiclib

#include <objc/runtime.h>
#include <objc/message.h>
#include <mach-o/dyld.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_verbose = 0;

static void logmsg(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static BOOL getter_NO(id self, SEL _cmd) {
    logmsg("[AWECleanEnv] getter %s -> NO", sel_getName(_cmd));
    return NO;
}

static void setter_noop(id self, SEL _cmd, BOOL v) {
    if (v) logmsg("[AWECleanEnv] setter %s swallowed YES", sel_getName(_cmd));
}

static int hook(Class cls, const char *selname, IMP imp) {
    if (!cls) return 0;
    SEL sel = sel_registerName(selname);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return 0;
    if (method_getImplementation(m) == imp) return 0;   // 已装过，幂等
    method_setImplementation(m, imp);
    logmsg("[AWECleanEnv] hooked -[%s %s]", class_getName(cls), selname);
    return 1;
}

static void install(void) {
    Class dyld = objc_getClass("HMDDyldBinaryImage");
    Class oom  = objc_getClass("HMDOOMAppState");
    Class mdl  = objc_getClass("HMDDyldImageModel");

    if (dyld) {
        hook(dyld, "isEnvAbnormal",     (IMP)getter_NO);
        hook(dyld, "setIsEnvAbnormal:", (IMP)setter_noop);
    }
    if (mdl) {
        hook(mdl, "isEnvAbnormal",      (IMP)getter_NO);
        hook(mdl, "setIsEnvAbnormal:",  (IMP)setter_noop);
    }
    if (oom) {
        hook(oom, "isXCTest",     (IMP)getter_NO);
        hook(oom, "setIsXCTest:", (IMP)setter_noop);
    }
}

/// HMD 可能懒加载：注册 dyld 镜像加载回调兜底
static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    install();
}

__attribute__((constructor))
static void init_plugin(void) {
    const char *v = getenv("AWE_CLEAN_ENV_VERBOSE");
    g_verbose = (v && strcmp(v, "1") == 0);
    logmsg("[AWECleanEnv] loaded pid=%d", getpid());
    install();
    _dyld_register_func_for_add_image(on_image_added);
}
