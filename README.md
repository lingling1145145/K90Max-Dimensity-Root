# K90 Max 天玑 Root（CVE-2026-143204 纯 App 域提权）

把 ChaYeWuu/XRING-CVE-2026-143204（玄戒 O1 / 6.18.21）的 CVE-2026-143204 利用链移植到
**红米 K90 Max（天玑 / 联发科 D9500，内核 6.12.69-android16）** 的安卓 App；
同内核 release 的 **红米 K Pad 2** 也已实测可用。

装上点「一键提权」即可：纯 App 域（uid 2000）直接跑，不需要 Shizuku、不需要 adb、
不投递 `/data/local/tmp`；拿到 root 后自动加载 KernelSU 模块（`ksu.ko`）并把权限移交给 KSU。
本机实测（最终版 1.00）：漏洞链到提权完成约 **1 秒以内**，随后 KernelSU 加载完成。

> 仅适用于内核 release 为 `6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k` 的设备
> （profile 里对该串做严格匹配）。已实测可用：红米 K90 Max、红米 K Pad 2。其它机型 / 内核请勿使用。

## 下载与使用

- 成品在 [Releases](../../releases) 页：`K90MaxRoot-1.00.apk`（版本 1.00 / versionCode 100；本机构建出的原文件名是 `K90Max天玑Root-1.00.apk`，GitHub 的 Release 资产名会过滤非 ASCII 字符，故资产名用 ASCII）
- SHA-256：`7c8e8f80cebd84fd5ceac8683113a955222a77d49a473ece0cd9a97d6d1ce7ae`
- 安装后打开，点「一键提权」，等日志出现「提权成功」并从状态胶囊看到结果即可。
- 注意事项：
  - 运行期间**不要划掉后台卡片、不要清后台、不要杀进程**，否则引擎持有的 socket 被关会引起内核 oops / panic 重启。
    App 已用前台服务 + WakeLock + 屏幕常亮 + 禁返回键做保活。
  - 若日志出现 `FAILSTOP` / `PAUSE_RETAIN`，说明内核状态已经脏了，**重启手机后再试**，不要原地重来。
  - 内核 UAF 利用本身有概率引发 panic 重启，属于正常风险。
  - 跑之前 / 跑之后发生过硬重启的话，跑完先正常重启一次再使用。

## 目录

```
README.md
LICENSE                      GPL-3.0
app/                         安卓 App 源码（Java，无 Gradle）
  AndroidManifest.xml
  res/  src/                 界面与流程
  assets/                    ksuload.exe / ksu.ko / libk90helper.so
  build.sh                   aapt2 + d8 + zipalign + apksigner 打包
  src/runas2000.c            uid 2000 启动器
src/                         原生工具与 helper 源码
  k90_helper.c               root 守护进程 / socket 通道（编出 libk90helper.so）
  ksuload.c  ksu_syms.h      KernelSU 模块加载器（编出 ksuload.exe）
engine/
  appdomain_umh/             漏洞链引擎源码（GPL-2.0-only，含上游 LICENSE / NOTICE）
  libexploit_umh.so          按 6.12.69 本机参数编好的引擎二进制
params/
  uar_profile-k90max.json    本机 6.12.69 的 profile（符号地址、偏移、release 串）
  kernel-params-k90max.md    6.18.21 → 6.12.69 的结构偏移与符号对照
  symbols-k90max.txt         本机 link-time 符号表
  btf-sk_buff.txt  btfdump.py  device_check.sh
docs/
  提速方法.md                从 13.6s 压到 1s 的逐项记录（已落地 / 试过无效 / 实测账）
build_native.sh              用本机 clang + NDK sysroot 编 libk90helper.so 与 ksuload.exe
```

## 已做的移植改动

1. 9 组写死的符号常量换成 6.12.69 的：`anon_pipe_buf_ops` / `commit_creds` / `root_user` /
   `init_user_ns` / `init_ucounts` / `init_groups` / `sock_rfree` / `__sock_wfree` / `selinux_state`。
2. profile 按本机 BTF 重算（`sk_buff` / `sock` / `proto` / `cred` / `pipe_buffer` /
   `selinux_state.enforcing` 与 6.18 一致，个别偏移按 6.12.69 改过）。
3. 原版 6.18 门禁改成警告，profile 里的 release 串仍严格匹配。
4. 引擎以 `libexploit_umh.so` 形式随 App 分发（装即落在 nativeLibraryDir），App 直接 exec。
5. KernelSU 模块加载：`ksu.ko` 按本机 vermagic 重打，加载器把未导出符号补成 SHN_ABS + KASLR slide。
6. 提速：STORM / QSLOT 时序参数、decoy 池规模、QUICKACK、并行化等一批改动，
   全过程与回退记录见 `docs/提速方法.md`。

## 用电脑侧工具复现（早期版本）

源码里仍保留原 XRING 的 PC / adb 工具链（`src/p0_trigger.c`、`src/p1_leak.c`、`src/p2_*.c`），
可用 `build_native.sh` 里的 glibc 静态编译方式重编，作为排障用。日常使用直接装 App 即可。

## 构建

环境：aarch64 Linux、JDK `javac`、Android SDK build-tools 36（`d8` / `apksigner`）、
`aapt2`、`zipalign`，以及 NDK r27c sysroot（只借 sysroot 与 compiler-rt，编译用系统 clang-18）。

```sh
# 原生 helper / 加载器
NDK=/path/to/android-ndk-r27c ./build_native.sh

# 引擎（GPL-2.0-only，输出到 engine/libexploit_umh.so）
#   见 engine/appdomain_umh/build.sh 顶部注释（本仓库已按此布局调整）

# 打包 APK（输出到 dist/K90Max天玑Root-<版本>.apk）
ANDROID_JAR=/path/to/android.jar BUILD_TOOLS=/path/to/build-tools/36.0.0 \
AAPT2=/usr/bin/aapt2 KS=/path/to/your-release.jks KS_PASS=... KEY_PASS=... \
app/build.sh 1.00
```

版本号规则：`app/build.sh <VER>` 会同步把 `versionName` 写成 `<VER>`、`versionCode` 推成 `VER*100`。

## 来源与致谢

本机移植所参考的开源项目（相关组件按 GPL-2.0-only 授权）：

- 应用与界面制作者：零零大人QwQ
- 漏洞链引擎来源：[ChaYeWuu/XRING-CVE-2026-143204](https://github.com/ChaYeWuu/XRING-CVE-2026-143204)（作者 ChaYeWuu）
- app 域 UMH 链来源：[AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204)（作者 Yunnijian，GPL-2.0-only）
- KernelSU 模块来源：[tiann/KernelSU](https://github.com/tiann/KernelSU) 3.3.2 + [Ylarod/ddk](https://github.com/Ylarod/ddk)
- 写原语参考：[xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot)、[ylh440104/UAR-Android-CVE-2026-143204](https://github.com/ylh440104/UAR-Android-CVE-2026-143204)

## 许可

- 仓库整体按 **GPL-3.0** 发布（见 `LICENSE`），任何人拿到本仓库都可以直接按 GPL-3.0 的条款使用、修改与再分发。
- `engine/appdomain_umh/` 目录及其编出的二进制为 GPL-2.0-only，上游版权、版本与修改说明见该目录的 `LICENSE` 与 `NOTICE`。
- 遵守开源精神：修改或分发请保持开源，并保留上述致谢。

## 免责声明

本项目仅供本人在自己设备上做安全研究与学习使用，请勿用于非法用途或他人设备。
内核 UAF 利用有概率导致 kernel panic 重启、数据丢失或设备不可用，使用风险自负。

## 许可协议

- 本仓库以 **GPL-3.0** 开源，完整条款见 [LICENSE](LICENSE)，拿到仓库即可直接使用。
- 除上述协议授予的权利外，作者明确允许**上游与下游项目**（包括本仓库所参考、移植或衍生的原始项目，以及基于本仓库代码继续开发、修改、再分发的项目）无条件采用、合并、再分发本仓库的代码与文档，无需另行取得作者同意。
