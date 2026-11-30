// AWECleanEnv.m
// 抖音 iOS 环境检测清理插件 — TrollStore / 越狱注入
//
// 目标 App: com.ss.iphone.ugc.Aweme (抖音 41.3.0 验证)
//
// 逆向依据 (AWEExtensionsFramework / AwemeCore 内 Heimdallr SDK):
//   -[HMDDyldBinaryImage isEnvAbnormal]            属性 getter
//   -[HMDDyldBinaryImage setIsEnvAbnormal:]        属性 setter
//   -[HMDDyldBinaryImage binaryImagesLogStrWithMustIncludeImagesNames:includePossibleJailbreakImage:]
//                                                  遍历 dyld 镜像, 比对黑名单
//   -[HMDOOMAppState isXCTest]                     属性 getter
//   -[HMDOOMAppState setIsXCTest:]                 属性 setter
//   黑名单: XCTAutomationSupport / libXCTTargetBootstrapInject / libgmalloc
//           AutomationTestInfo / BDiOSpy
//   上报枚举: app_being_xctested / app_being_debugged
//
// 设计要点:
//   1. 只替换 ObjC 方法表 (method_setImplementation), 不写 Mach-O 代码段,
//      因此不会触发 HMDFishhook 的 inline hook 签名检测。
//   2. 不依赖 Frida, 无 frida-server 进程/端口特征。
//   3. 幂等: 同一方法重复安装直接跳过。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>

#pragma mark - 日志

static BOOL gVerbose = NO;

static void AWElog(NSString *fmt, ...) {
    if (!gVerbose) return;
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[AWECleanEnv] %@", msg);
}

#pragma mark - 方法替换

/// 恒返回 NO 的 BOOL getter
static BOOL AWE_getter_NO(id self, SEL _cmd) {
    if (gVerbose) {
        AWElog(@"-[%@ %@] -> NO (已拦截)",
               NSStringFromClass([self class]), NSStringFromSelector(_cmd));
    }
    return NO;
}

/// 吞掉所有 YES 写入，保持 NO
static void AWE_setter_noop(id self, SEL _cmd, BOOL value) {
    if (gVerbose && value) {
        AWElog(@"-[%@ %@] 收到 YES, 已吞掉",
               NSStringFromClass([self class]), NSStringFromSelector(_cmd));
    }
}

/// 替换实例方法实现。幂等：已是目标实现则跳过。返回是否发生了替换。
static BOOL AWE_hook(Class cls, NSString *selName, IMP newIMP) {
    if (!cls) return NO;
    SEL sel = NSSelectorFromString(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        if (gVerbose) AWElog(@"跳过: %@ 无方法 %@", NSStringFromClass(cls), selName);
        return NO;
    }
    if (method_getImplementation(m) == newIMP) return NO;   // 已装过
    method_setImplementation(m, newIMP);
    if (gVerbose) AWElog(@"已 hook -[%@ %@]", NSStringFromClass(cls), selName);
    return YES;
}

/// 对某个 BOOL 属性同时 hook getter 与 setter
static void AWE_patchBoolProp(const char *clsName, NSString *prop) {
    Class cls = objc_getClass(clsName);
    if (!cls) return;

    AWE_hook(cls, prop, (IMP)AWE_getter_NO);

    NSString *setter = [NSString stringWithFormat:@"set%@%@:",
                        [[prop substringToIndex:1] uppercaseString],
                        [prop substringFromIndex:1]];
    AWE_hook(cls, setter, (IMP)AWE_setter_noop);
}

#pragma mark - 黑名单镜像名过滤（双保险层）

static const char *kSuspiciousFragments[] = {
    "XCTAutomationSupport",
    "libXCTTargetBootstrapInject",
    "libXCTestBundleInject",
    "libgmalloc",
    "AutomationTestInfo",
    "BDiOSpy",
    NULL
};

static BOOL AWE_isSuspicious(NSString *name) {
    if (![name isKindOfClass:[NSString class]] || name.length == 0) return NO;
    const char *u = name.UTF8String;
    if (!u) return NO;
    for (int i = 0; kSuspiciousFragments[i]; i++) {
        if (strcasestr(u, kSuspiciousFragments[i]) != NULL) return YES;
    }
    return NO;
}

static void (*g_origSetName)(id, SEL, id) = NULL;
static BOOL g_setNameHooked = NO;

static void AWE_setName_filtered(id self, SEL _cmd, id value) {
    if (!g_origSetName) return;
    NSString *s = [value isKindOfClass:[NSString class]]
                  ? (NSString *)value
                  : [value description];
    if (AWE_isSuspicious(s)) {
        if (gVerbose) AWElog(@"过滤可疑镜像: %@", s);
        // 前缀不会命中任何黑名单子串
        NSString *safe = [@"__filtered/" stringByAppendingString:s ?: @"unknown"];
        g_origSetName(self, _cmd, safe);
        return;
    }
    g_origSetName(self, _cmd, value);
}

#pragma mark - 安装

static void AWE_installAll(void) {
    // 主判定：XCTest / 异常环境
    AWE_patchBoolProp("HMDDyldBinaryImage", @"isEnvAbnormal");
    AWE_patchBoolProp("HMDDyldImageModel",  @"isEnvAbnormal");
    AWE_patchBoolProp("HMDOOMAppState",     @"isXCTest");

    // 镜像名过滤（对模型层 setName: 生效）
    if (!g_setNameHooked) {
        Class dyldImg = objc_getClass("HMDDyldBinaryImage");
        if (dyldImg) {
            Method m = class_getInstanceMethod(dyldImg,
                                               NSSelectorFromString(@"setName:"));
            if (m) {
                g_origSetName = (void (*)(id, SEL, id))method_getImplementation(m);
                method_setImplementation(m, (IMP)AWE_setName_filtered);
                g_setNameHooked = YES;
                if (gVerbose) AWElog(@"已 hook -[HMDDyldBinaryImage setName:]");
            }
        }
    }
}

#pragma mark - 懒加载兜底

/// 有镜像加载就重试一次（内部幂等，开销可忽略）
static void AWE_onImageAdded(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    AWE_installAll();
}

/// HMD 可能在 AwemeCore 内懒加载：先首轮安装，再用 dyld 回调 + 定时重试兜底
static void AWE_schedule(int attempt) {
    if (attempt > 60) return;   // 约 15 秒

    if (objc_getClass("HMDOOMAppState") || objc_getClass("HMDDyldBinaryImage")) {
        AWE_installAll();
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        AWE_schedule(attempt + 1);
    });
}

#pragma mark - 入口

__attribute__((constructor))
static void AWECleanEnvInit(void) {
    @autoreleasepool {
        const char *v = getenv("AWE_CLEAN_ENV_VERBOSE");
        gVerbose = (v != NULL && strcmp(v, "1") == 0);

        AWElog(@"插件已加载 pid=%d, bundle=%@",
               getpid(), [[NSBundle mainBundle] bundleIdentifier]);

        _dyld_register_func_for_add_image(AWE_onImageAdded);
        AWE_installAll();
        AWE_schedule(0);
    }
}
