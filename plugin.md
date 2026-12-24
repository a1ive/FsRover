# FsRover 插件机制设计与实施计划

**状态**　Windows P1～P3 已接入 Inspector，随包提供 [Entropy](plugins/entropy/entropy.c)、[PE](plugins/pe/) 和 [EXIF](plugins/exif/)。[SDK 头文件](sdk/rover_plugin.h) 是当前编译依据，Windows 和 Linux x64 产品宿主均支持 ABI 1.2。[SDK 1.2](sdk/README.md) 的原生 ABI 与[清单 schema 1](sdk/MANIFEST.md) 已分别冻结。[P4.0 独立原型](tests/plugin/p4/README.md)已在 Windows x64 验证 WebView2 和 Shell Preview Handler。P4.1 已实现 Windows 宿主的[会话与只读流](FsRover/viewerstream.h)。P4.2 已接入 Windows [WebView2 宿主](FsRover/webview.cpp)与“打开方式”菜单。P4.3 已随 Windows x64 版提供 [PDF Viewer](plugins/pdf/pdf.c)，需兼容的 WebView2 Runtime，单文件上限 16 MiB。P4.5 已接入 [Shell 流式预览](FsRover/shellview.cpp)，普通权限下按会话单独启用。P4.4 已为三个 Windows 架构提供 [EPUB Viewer](plugins/epub/)，面向可信、非敏感的静态书籍。P4.6 已支持用户单独授权复用本实例的 [WinFsp 或 Dokan 只读挂载](FsRover/dokanfs.cpp)。[P5.0](tests/plugin/smart/README.md) 已验证独立 SMART 模块的注册和内置数据库。[P5.1](tests/plugin/smart/README.md) 已接入 Windows DeviceTool 宿主，并验证 Linux 设备定位。[P5.2](tests/plugin/smart/README.md) 已实现直连 ATA、NVMe、SCSI 查询，在 Windows x64 验证了 SATA 和 NVMe 实盘。[P5.3](plugins/smart/bridges.md) 已完成桥接离线审核和异常验证，尚未准入 USB 实盘。[P5.4](scripts/package_windows.py) 已接入 Windows 默认随包构建与发布检查，实盘和字段覆盖仍有缺口，保留 libcdi。[P5.5](plugins/flashid/README.rover.md) 已完成 SSD Flash ID 离线解码与差分验证。[P5.6](tests/plugin/flashid/README.md) 已接入独立诊断包、同盘互斥和标准 Identify，尚无确认内嵌布局的实盘型号。[P6](common/plugin/inspect.cpp) 已接入两个 CLI 和 GTK 结构化报告，设备跨系统实盘对照待补。[P7](common/plugin/isolation.cpp) 已为文件 Inspector 和 Web Viewer 引入受限子进程。[P8.0～P8.5](plugins/font/README.md) 已接入 Windows 和 Linux x64 GtkRover 分页位图窗口和字体预览。[P9.0～P9.3](plugins/cert/) 已提供离线证书、签名容器和 PE 内嵌签名检查。[P9.4](tests/plugin/README.md#p94-certificate-release-checks) 已接入发布包回归和 GTK 后端对照。冻结范围见第 8 节。

**试用**　构建 Windows Release 解决方案或解压完整发布包，启动 FsRover。在“设置 → 插件”中核对并启用 `org.fsrover.entropy`，右键选择“检查 → Entropy Inspector”。[测试说明](tests/plugin/README.md)包含独立验证步骤。用 `--no-plugins` 启动会跳过发现和加载。

**信任边界**　仅运行受信任的本机 DLL / SO。文件解析每个会话使用独立受限进程。设备诊断仍与宿主共享权限、地址空间和崩溃风险。只读 API 和当前进程限制均不构成任意原生代码安全保证。管理员会话尤其需要限制加载来源。

**阅读指引**　接入新插件可从[清单示例](#31-安装包与清单)、[接口定义](#4-sdk-的-c-abi-定义)和[开发示例](#6-插件开发与验证示例)开始。实现宿主时重点核对[调度与退出](#5-调度取消与退出)和[分阶段验收](#7-分阶段实施与验收)。

## 1. 用户操作与职责

用户选中镜像中的 PDF，在“打开方式”中选择 PDF Viewer。插件声明文档入口，宿主将只读逻辑流作为响应交给 WebView2，由内置 PDF 阅读器处理翻页、缩放和搜索。EPUB 插件使用同一窗口提供章节及关联资源。两者均无须挂载，FsRover 也不提取临时文件。

“系统预览”调用 Windows Shell Preview Handler。优先交付只读流。遇到仅支持路径的处理器时，允许用户另选“通过已有挂载预览”，前提是当前文件已有可核实的只读挂载路径。不可用时说明原因，保留 HEX、文本及原有提取入口。

| 能力 | 入口与输入 | 返回给宿主的结果 | 首批用途 |
|---|---|---|---|
| Web Viewer（ABI 1.1） | 文件菜单，单个逻辑 Stream | 入口、资源元数据及按范围读取的内容 | PDF、EPUB |
| 系统预览（Windows 宿主） | 文件菜单，优先只读流，路径需单独确认 | Shell 处理器管理的预览子窗口 | RTF、具备相应处理器的 Office 文档等 |
| 分页位图 Viewer（ABI 1.0） | 文件菜单，单个逻辑 Stream | 页面尺寸、像素区域 | [字体预览](plugins/font/)，其他固定页面文档可复用 |
| Inspector | 文件属性页或“检查”，单个逻辑 Stream | 分组、字段、表格和可定位的文件范围 | 熵分析、EXIF、PE、证书 |
| DeviceTool | 设备树“诊断”，选中的 Device | 同一套结构化报告，支持重新查询 | SMART、SSD Flash ID、NVMe 健康日志及经审核的厂商诊断 |

一个模块可以注册多个处理器，每个处理器恰有一种能力。用户偏好以 `插件 ID/处理器 ID` 保存。宿主按处理器类型、输入、平台和可用服务决定是否显示入口。插件不直接修改菜单、资源或主窗口。

- HEX、文本保留为内置入口。Markdown 还承担帮助显示，图片、文件属性、哈希和文件映射继续内置。可在宿主内部统一菜单注册，无需拆 DLL。
- GRUB 负责文件系统、分区、卷管理、解密和过滤器。文件插件通过 SDK 只能取得所选对象，不接收密钥、任意路径打开接口或 GRUB 对象。
- 宿主负责报告、位图绘制及预览容器。WebView2 和 Shell 的窗口、COM 对象均留在 Windows 宿主。交互式播放器、数据库编辑式界面等需要的原生子窗口扩展另行版本化。文件写回、挂载回调、设备配置、固件更新均不在范围内。
- 缺少插件、依赖或配置时，现有浏览、提取、挂载、内置查看器仍可使用。提供禁用全部外部插件的启动选项，进入此模式时跳过发现和加载。

## 2. 宿主接入点

| 当前实现 | 对插件机制的约束 | 拟议改动 |
|---|---|---|
| [文件菜单](FsRover/mainlist.cpp)、[设备菜单](FsRover/maintree.cpp) | 菜单按对象和忙碌状态启用，SMART 可独立于提取运行 | 菜单只读注册表快照，命令绑定选择快照，执行前复核对象 |
| [查看结果分发](FsRover/main.cpp)、[HEX 缓存](FsRover/hexview.cpp) | 内置查看器分别核对请求序号 | 新任务按请求 ID 和窗口代次单独路由，避免逐个通知插件 |
| [后端协议](FsRover/backend.h)、[分块读取](FsRover/backend.cpp) | `run_read_chunk` 每次打开、定位、读取、关闭，`backend_call` 为挂载等同步请求提供优先服务 | 新增普通优先级的流请求，复用后端文件对象，保留挂载服务机会 |
| [Rover API](grub/rover/rover.h)、[线程守卫](grub/rover/guard.c) | 单一属主、禁止回调内重入，违规会终止进程 | SDK 不包含上述头文件，不导出 Rover API 函数表 |
| [插件执行](FsRover/pluginhost.cpp)、[流状态](FsRover/pluginstream.h) | Inspector 使用调用栈上的流，后端按打开任务校验读权限 | Viewer 单独维护会话和逐次任务，供 Web 与 Shell 共用 |
| [Dokan](FsRover/dokanfs.cpp)、[WinFsp](FsRover/winfspfs.cpp) | 处理器可能只接受路径 | 仅复用已存在且匹配的只读挂载，在预览期间持有挂载引用 |
| [SMART](FsRover/smartdlg.cpp)、[构建开关](FsRover/build_config.h) | libcdi 直接访问设备，首次扫描可能耗时，现有实现缓存会话 | P5 由静态集成 libsmartmon 的可信插件异步查询选中设备，旧入口保留至同盘对照通过 |
| [GTK 后端](GtkRover/backend.h)、[Windows CLI](CliRover/main.cpp)、[Linux CLI](LinuxRover/main.cpp) | GTK 使用工作队列，CLI 顺序调用，FUSE 单线程 | 共享注册、匹配、报告模型，分别适配线程调度 |

建议目录及依赖方向如下。第三方编译插件只需 SDK 和自己的依赖。

```text
sdk/rover_plugin.h              公共 C 声明，按功能拆分的头文件由它汇总
common/plugin/                  清单、注册表、匹配、流调度契约、报告模型
FsRover/                        Win32 加载器、后端适配、菜单与绘制
GtkRover/                       GTK 适配、主循环与绘制
CliRover/  LinuxRover/          显式执行 Inspector，文本和 JSON 输出
plugins/{entropy,pe,exif,pdf,epub,font,smart,flashid}/  独立构建、依赖与清单
tests/plugin/                   ABI 兼容模块、错误注入、真实文件和前端回归
```

## 3. 发现、选择与加载

### 3.1 安装包与清单

每个插件占用独立目录。以下是随 Windows x64 版发布的 [PDF 清单](plugins/pdf/plugin.json)，同目录包含 `pdf.dll`。处理器采用第 4.4 节的 Web 扩展。WebView2 Loader 由宿主提供。

```json
{
  "schema": 1,
  "id": "org.fsrover.pdf",
  "name": "PDF",
  "version": "0.1.0",
  "abi": { "major": 1, "min_minor": 1 },
  "target": "windows-x64",
  "module": "pdf.dll",
  "handlers": [
    {
      "id": "document",
      "name": "PDF Viewer",
      "kind": "web_viewer",
      "extensions": [".pdf"],
      "signatures": [{ "offset": 0, "hex": "255044462D" }],
      "priority": 50
    }
  ]
}
```

- 清单采用 UTF-8。顶层示例字段及每项的 `id/name/kind` 必填。ID 只允许小写 ASCII 字母、数字、点、下划线和连字符，长度 1～128 字节。插件 ID 全局唯一，处理器 ID 在模块内唯一。重复键、冲突 ID、错误类型和未知 schema 拒绝注册并记录原因。
- `target` 首批取 `windows-x86`、`windows-x64`、`windows-arm64`、`linux-x64`，按宿主进程架构筛选。`version` 是发行版本字符串，`abi` 决定二进制兼容性。1.0 的 `kind` 取 `viewer`、`inspector`、`device_tool`。1.1 追加 `web_viewer`。系统预览由宿主发现，不注册为 Rover 模块，不接受清单指定的 CLSID。
- 文件处理器可声明扩展名和固定偏移签名，各自为候选提示，缺省均为空。扩展名含前导点，按 ASCII 忽略大小写匹配文件名后缀。任一签名逐字节相等即命中，前缀不足时该签名不命中。两者全空表示仅手动选择的通用处理器，如熵分析。设备处理器用 `device_kinds` 和 `buses` 限定范围，首版只接受 `["physical"]`，`buses` 省略或为空数组时不限总线。非空时在设备身份核对后按小写总线名精确匹配，无法确认或不匹配时返回 `RP_E_UNSUPPORTED`，不调用处理器。`priority` 为 −100～100 的整数，默认 0。
- schema 1 上限为每份清单 64 KiB、每模块 64 个处理器、每处理器 16 个签名。签名为非空偶数位十六进制，偏移为非负整数，整个范围须落在前 64 KiB。超限拒绝清单。未知的可选描述字段可忽略。

### 3.2 选择流程

1. 启动时只扫描配置的安装根下一层目录。拒绝绝对模块名、分隔符、父目录、路径重定向越界及非普通文件。检查清单和启用策略，缓存不可变描述。禁用、冲突或不兼容的条目在管理页显示原因。
2. 右键按元数据列候选，不同步读盘，不调用插件。用户发起预览或检查后，宿主按需异步读一次共享前缀。已知大小时不越过逻辑 EOF。读取失败与格式不匹配分别报告。
3. 自动选择先考虑有扩展名或签名命中的处理器。已启用且可信的候选可按需加载并执行 `probe`。只有返回 `RP_OK` 时才读取输出参数 `score`，0 表示淘汰，1～100 表示置信度。探测失败或分值越界时排除该项并记录原因。未实现探测时按签名命中 80、仅扩展名命中 30 计。探测仅能读取借用的前缀和元数据，禁止另开流、扫描设备或弹窗。
4. 用户明确指定的处理器优先，仍须通过权限、输入和平台检查。自动候选依次按有效用户偏好、置信度、优先级降序及完整 ID 字典序升序排列。仅在自动打开返回 `RP_E_UNSUPPORTED` 时尝试下一项。损坏、I/O 错误或取消直接报告，提供 HEX/文本入口。Inspector 由用户选择具体项目，避免打开属性时自动扫描整文件。
5. P4 中 PDF、EPUB 优先列出已启用的对应 Web 插件。菜单单列“系统预览”。用户选择后显示候选处理器，确认具体处理器后才激活 COM 并检查可用的输入方式。RTF 可另列 Windows 自带处理器。禁止因插件失败自动把文件交给其他程序或从流切换为路径。只保存候选偏好，每次重新核对资格。

### 3.3 信任与加载策略

Windows 所有插件默认关闭，用户显式启用后仅在本次会话有效。普通权限允许用户自行信任第三方包。当前提权时仅允许同一构建随附的 Entropy、PE、EXIF、EPUB、Font、SMART、可选的 SSD Flash ID 以及 x64 的 PDF 包。Windows 管理功能开启时默认构建并校验 SMART 包。设备直访还须按第 4.5 节逐包批准。SSD Flash ID 仅在显式构建且管理功能开启时随附，不进入默认发布包。程序目录须位于本地固定磁盘的非临时位置。便携版依赖可信的主程序和构建环境，SHA-256 用于确认插件与构建时的文件一致，不能验证主程序本身的发布者。

- Release 构建在三个平台生成 Entropy、PE、EXIF、EPUB 和 Font，x64 另生成 PDF。GUI 项目的 `HashBundledPlugins` 只取当前架构显式标记的随包项目输出，对每个包的 `plugin.json` 和同名 DLL 原始字节分别求 SHA-256，生成中间文件 `bundled_plugins.inc` 并编入宿主。发布时须使用同一批产物，不能再单独重签、重排 JSON 或替换 DLL。
- 提权时在解析清单前按包目录、文件名和摘要验证清单，随后检查 DLL。启用和首次加载前复核，令牌查询失败即拒绝。启用期间持有文件和路径各级目录句柄，拒绝重解析点。当前随包 DLL 无私有依赖，单个 DLL 上限 16 MiB，包内出现其他 DLL 即拒绝，依赖搜索仅指定 [`LOAD_LIBRARY_SEARCH_SYSTEM32`](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)。引入私有依赖前须扩展构建摘要和加载策略。

Web Viewer 和分页位图 Viewer 沿用逐包启用和逐次打开确认。管理员模式下与 Inspector 共用随包校验，创建预览会话时复查当前令牌策略与启用时一致。摘要仅覆盖插件清单和 DLL，不覆盖 WebView2 Runtime 或文档内容。[WebView2 初始化配置](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/webview2-idl)还可能受到环境变量和注册表设置影响，优先使用普通权限阅读文档。系统预览使用外部 Shell 处理器，只在普通权限下按会话单独启用。无法确定权限或 `--no-plugins` 时两条预览路径均不可用。

加载前再次核对包、目标和路径。Windows 按绝对路径加载，限制依赖搜索范围。Linux 使用绝对路径和局部符号作用域，打包时核对依赖解析。模块初始化器在入口协商前就可能执行，因此信任检查必须先于加载。禁止在 DLL 入口、静态构造和析构中启动工作、调用宿主或访问设备。

成功初始化后校验实际 ID、发行版本、处理器集合、类型、函数表和能力位。与清单冲突则整包拒绝，不保留部分注册。管理页记录模块、阶段、错误码和可读原因。日志默认不记录完整源路径、原始内容、密钥或设备序列号。首版禁用立即阻止新任务，更新和卸载需重启。

## 4. SDK 的 C ABI 定义

本节各 `c` 代码块按出现顺序拼接，构成一份可独立检查语法的接口说明。编译及二进制兼容性以 [SDK 头文件](sdk/rover_plugin.h)和[冻结契约](sdk/ABI.md)为准。所有 `rp_` 和 `RP_` 名称属于 SDK。只查找名为 `rover_plugin_init` 的 C 符号，其余调用走函数表。插件构建定义 `RP_BUILD_PLUGIN`，宿主动态解析 `rp_init_fn`，无需导入库。

### 4.1 基础类型与状态

```c
#ifndef FSROVER_PLUGIN_H
#define FSROVER_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define RP_CALL __cdecl
#if defined(RP_BUILD_PLUGIN)
#define RP_EXPORT __declspec(dllexport)
#else
#define RP_EXPORT
#endif
#else
#define RP_CALL
#define RP_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define RP_ABI(major, minor) (((uint32_t)(major) << 16) | (uint32_t)(minor))
#define RP_ABI_1_0 RP_ABI(1, 0)
#define RP_ABI_1_1 RP_ABI(1, 1)
#define RP_ABI_1_2 RP_ABI(1, 2)
#define RP_ABI_CURRENT RP_ABI_1_2

/* The host offers its maximum. The plugin selects a common version.
   Input tables may have newer 1.x tails. Only use fields supported by
   BOTH the selected version and the table. Use side-effect-free arguments. */
#define RP_SUPPORTS(abi, minimum) \
	(((uint32_t)(abi) >> 16) == ((uint32_t)(minimum) >> 16) && (uint32_t)(abi) >= (minimum))
#define RP_HAS(p, type, field, minimum) \
	((p) && (p)->struct_size >= RP_END(type, field) && RP_SUPPORTS((p)->abi_version, minimum))

/* Inputs give available bytes. For output tables the caller initializes
   capacity + maximum ABI. Return the selected ABI and actual bytes written.
   Check RP_END before accessing a member, even on a matching major. */
#define RP_HEADER uint32_t struct_size; uint32_t abi_version
#define RP_END(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))

/* Validate an output after offering sizeof(object) bytes and maximum.
   The returned prefix may omit tail padding. */
#define RP_VALID_OUTPUT(object, prefix, minimum, maximum) \
	(RP_SUPPORTS((object).abi_version, minimum) && (object).abi_version <= (maximum) \
		&& (object).struct_size >= (prefix) && (object).struct_size <= sizeof(object))

typedef int32_t rp_status;
#define RP_OK              0
#define RP_E_ABI          (-1)
#define RP_E_INVALID      (-2)
#define RP_E_UNSUPPORTED  (-3)
#define RP_E_IO           (-4)
#define RP_E_CANCELLED    (-5)
#define RP_E_GONE         (-6)
#define RP_E_DENIED       (-7)
#define RP_E_LIMIT        (-8)
#define RP_E_NOMEM        (-9)
#define RP_E_CORRUPT      (-10)
#define RP_E_BUSY         (-11)
#define RP_E_INTERNAL     (-12)

typedef struct rp_module_impl *rp_module;
typedef struct rp_stream_impl *rp_stream;
typedef struct rp_device_impl *rp_device;
typedef struct rp_job_impl *rp_job;
typedef struct rp_report_impl *rp_report;
typedef struct rp_view_impl *rp_view;

#define RP_VIEWER      1u
#define RP_INSPECTOR   2u
#define RP_DEVICE_TOOL 3u
#define RP_WEB_VIEWER  4u
#define RP_CAP_VIEWER      0x01u
#define RP_CAP_INSPECTOR   0x02u
#define RP_CAP_DEVICE_TOOL 0x04u
#define RP_CAP_WEB_VIEWER  0x08u
```

| 状态 | 调用者处理 |
|---|---|
| `RP_OK` | 输出有效，读取字节数可以为零 |
| `ABI / INVALID` | 版本或布局不兼容、参数或调用顺序错误，拒绝本次操作 |
| `UNSUPPORTED / CORRUPT` | 分别表示不适用、已识别但损坏。只有前者允许自动换处理器 |
| `IO / GONE` | 读取失败或对象已失效。后者终止该对象所有后续访问 |
| `CANCELLED / BUSY` | 合作取消或资源正忙，禁止自动无限重试 |
| `DENIED / LIMIT / NOMEM` | 宿主策略拒绝、配额超限或分配失败 |
| `INTERNAL` 或未知非零值 | 本次调用失败，保留原始数值，丢弃未提交的输出 |

状态简写均带 `RP_E_` 前缀。失败时输出默认无效，特殊情况由接口单独说明。异常在各自模块边界内转换为状态码。禁止跨 ABI 抛出异常、传递 STL、CRT 文件对象、编译器枚举、位域或依赖平台宽度的 `long`。使用目标平台 ABI 和本机字节序。SDK 在公共结构定义期间用 `#pragma pack(push, 8)` 将成员对齐上限设为 8 字节，结束后恢复调用方设置。不要把 SDK 结构嵌入未对齐的存储区。Windows x86 必须核对最终无修饰导出名，必要时用 `.def` 文件指定。

### 4.2 任务与只读 Stream

```c
#pragma pack(push, 8)
typedef struct rp_job_api {
	RP_HEADER;
	uint32_t (RP_CALL *cancelled)(rp_job job);
	void (RP_CALL *progress)(rp_job job, uint64_t done, uint64_t total);
	void (RP_CALL *error)(rp_job job, const char *detail);
} rp_job_api;

#define RP_UNKNOWN UINT64_MAX
#define RP_STREAM_RANDOM    0x01u
#define RP_STREAM_SLOW_SEEK 0x02u

typedef struct rp_stream_info {
	RP_HEADER;
	const char *name;
	uint64_t size;
	uint32_t flags;
	uint32_t max_read;
} rp_stream_info;

typedef struct rp_stream_api {
	RP_HEADER;
	rp_status (RP_CALL *get_info)(rp_stream stream, rp_stream_info *out);
	rp_status (RP_CALL *read_at)(rp_stream stream, rp_job job,
		uint64_t offset, void *buffer, uint32_t length, uint32_t *got);
	rp_status (RP_CALL *retain)(rp_stream stream);
	void (RP_CALL *release)(rp_stream stream);
} rp_stream_api;

typedef struct rp_probe_input {
	RP_HEADER;
	const char *name;
	uint64_t size;
	const uint8_t *prefix;
	uint32_t prefix_size;
} rp_probe_input;
```

- `job` 由宿主为每次执行、打开或渲染等操作创建，只在本次回调中借用。`cancelled` 返回 0 或 1。进度的 `total` 未知填 `RP_UNKNOWN`，宿主节流并异步显示。`error` 复制最后一条 UTF-8 诊断，最终状态以函数返回值为准。
- `name` 为显示名，不保证存在宿主路径。大小以逻辑字节计，未知为 `RP_UNKNOWN`，不得据此直接分配内存。`prefix_size` 为有效字节数，零长度允许空指针。探测结束即收回输入。
- `read_at` 从逻辑文件开头按字节偏移读取，`got` 必填。零长度成功且返回 0，可传空缓冲。非零请求成功且 `got == 0` 才表示 EOF。短读有进展时按实际字节数推进，不能据此断言 EOF。偏移加长度溢出返回 `INVALID`，超过非零的 `max_read` 返回 `LIMIT`，均不读盘。失败时若 `got` 有效则置 `*got = 0`，丢弃该次缓冲内容。取消与读取错误不得伪装成 EOF。
- 有 `RANDOM` 时允许乱序读取，`SLOW_SEEK` 提示重新解压等额外代价。无 `RANDOM` 时只保证从 0 开始按上次成功读取的末尾继续，其他位置返回 `UNSUPPORTED`。共享探测不能消耗处理器的起始位置，宿主须重放前缀或独立打开。
- 宿主保证 `max_read` 大于零。宿主借出流至 `inspect` 或 `open` 返回。Viewer 若后续还要读取，须在 `open` 中成功 `retain`，失败回滚或 `close` 时配对 `release`。保留引用不延长 `job` 寿命，不允许后台私自启动 I/O。`get_info` 的名称在流引用有效期内有效。
- 只为当前选择建立受限流，HEX 范围与报告偏移使用同一逻辑视图。文件来源、逻辑长度限制和设备代次由宿主保存。首版不提供任意路径重开、写入、映射裸指针或自动提取临时文件。

### 4.3 Report 与 Inspector

```c
#define RP_TEXT   1u
#define RP_U64    2u
#define RP_I64    3u
#define RP_F64    4u
#define RP_BYTES  5u
#define RP_SIZE   6u
#define RP_TIME   7u
#define RP_RANGE  8u
#define RP_NORMAL 0u
#define RP_WARN   1u
#define RP_ERROR  2u

typedef struct rp_value {
	RP_HEADER;
	uint32_t type;
	uint32_t severity;
	union {
		const char *text;
		uint64_t u64;
		int64_t i64;
		double f64;
		struct { const uint8_t *data; uint32_t length; } bytes;
		struct { uint64_t offset; uint64_t length; } range;
	} as;
} rp_value;

typedef struct rp_report_api {
	RP_HEADER;
	rp_status (RP_CALL *begin_group)(rp_report report, const char *label);
	rp_status (RP_CALL *field)(rp_report report, const char *label,
		const rp_value *value);
	rp_status (RP_CALL *end_group)(rp_report report);
	rp_status (RP_CALL *begin_table)(rp_report report, const char *label,
		uint32_t columns, const char *const *names);
	rp_status (RP_CALL *row)(rp_report report, uint32_t count,
		const rp_value *const *cells);
	rp_status (RP_CALL *end_table)(rp_report report);
} rp_report_api;

typedef struct rp_inspector_api {
	RP_HEADER;
	rp_status (RP_CALL *inspect)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_report report);
} rp_inspector_api;
```

`RP_TEXT/U64/I64/F64/BYTES/RANGE` 读取同名成员，`RP_SIZE` 使用 `u64` 字节数，`RP_TIME` 使用 `i64` 表示自 Unix 纪元起的 UTC 秒。浮点数须有限。`severity` 独立于数值类型，由宿主用文本和图标表达。`RP_RANGE` 为文件逻辑半开区间 `[offset, offset + length)`，校验溢出、已知边界和对象代次后允许跳转 HEX。设备报告禁用该类型。

报告从隐式根组开始。组允许嵌套，表只接受等列数的行和结束操作。列名和行单元使用指针数组，避免依赖可扩展结构体数组的元素步长。每次调用返回前宿主深拷贝数据。首版建议限制嵌套 16 层、每表 128 列、每报告 10 万个值和 16 MiB 复制数据。超限返回 `LIMIT`，首个报告错误使整个任务不可提交。仅在回调成功、未取消且组、表配对时发布快照，取消或失败丢弃半成品，刷新失败保留上次成功结果并标注时间。

例如 PE 处理器可以提交“节表”及“名称、原始大小、文件范围”三列，范围使用文件偏移而非虚拟地址。CLI JSON 保留类型、严重级别、组和行顺序，64 位整数用十进制字符串，字节用十六进制。GUI 和 CLI 分别负责本地化显示与转义。

### 4.4 Viewer 与页面渲染

#### 4.4.1 分页位图接口（ABI 1.0）

`RP_VIEWER` 只描述由宿主绘制的页面。P4 暂缓 PDFium 和位图查看器的实现，WebView2 与 Shell 均不要求提供页数、页面尺寸或 `render`。

```c
typedef struct rp_page {
	RP_HEADER;
	double width_pt;
	double height_pt;
} rp_page;

typedef struct rp_tile {
	RP_HEADER;
	uint32_t page;
	uint32_t dpi;
	uint32_t x;
	uint32_t y;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint64_t capacity;
	uint8_t *pixels;
} rp_tile;

typedef struct rp_viewer_api {
	RP_HEADER;
	rp_status (RP_CALL *open)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_view *out);
	rp_status (RP_CALL *page_count)(rp_view view, rp_job job, uint32_t *count);
	rp_status (RP_CALL *page_info)(rp_view view, rp_job job,
		uint32_t page, rp_page *out);
	rp_status (RP_CALL *render)(rp_view view, rp_job job, const rp_tile *tile);
	void (RP_CALL *close)(rp_view view);
} rp_viewer_api;
```

1. `open` 成功返回非空会话。失败由插件释放部分资源并将输出置空。文档页数须大于零，在会话内固定，页码从 0 开始。`page_info` 给出应用文档固有旋转后的有限正尺寸，单位为 1/72 英寸。
2. 宿主将缩放和显示 DPI 合成正整数 `dpi`，页像素边长按 `ceil(pt × dpi / 72)` 计算。请求页内以左上为原点、向右向下的矩形，`x/y` 是页内像素位置。插件只填本块。首版输出为自顶向下、预乘 alpha 的 sRGB BGRA8，`pixels` 指向宿主分配的块首行。
3. 双方校验页码、正宽高、页边界、`width × 4 ≤ stride`、`stride × height ≤ capacity` 及地址可表示性，乘加先检查溢出。行尾填充不得写入。建议每块最多 2048 × 2048 像素，按可见区域请求，缓存受总字节预算约束。
4. 切页或缩放取消旧请求，按会话、页、DPI、区域及代次判定结果是否仍有效。缓冲仅在 `render` 调用内借用，失败或过期不显示。宿主负责翻页、滚动、缩放、复制和窗口消息。
5. 关闭时先停止派发，等待在途调用返回，再对每个成功打开的会话调用一次 `close`。该函数释放会话及流引用，不能继续读取。插件不得持有 HWND、GTK 对象或已归还的像素指针。

#### 4.4.2 Web Viewer 资源接口（ABI 1.1）

ABI 1.1 增加 `RP_WEB_VIEWER`（4）、`RP_CAP_WEB_VIEWER`（0x08），在 `rp_handler` 的 `device_tool` 之后追加可选的 `const rp_web_viewer_api *web_viewer`。保留 1.0 前缀及 `viewer` 的原义。含 Web 处理器的包声明 `min_minor = 1`，旧宿主跳过整包。新宿主按第 4.7 节检查版本、长度、能力位与函数表，不读取旧描述符尾部。

```c
/* ABI 1.1. Paths are relative UTF-8, not URLs. Output strings live
   until close. Resources must have known sizes and RP_STREAM_RANDOM.
   Retain the borrowed source in open if needed, release it in close. */
typedef struct rp_web_entry {
	RP_HEADER;
	const char *path;
} rp_web_entry;

typedef struct rp_web_resource {
	RP_HEADER;
	uint64_t id;
	const char *mime;
	uint64_t size;
	uint32_t flags;
} rp_web_resource;

typedef struct rp_web_viewer_api {
	RP_HEADER;
	rp_status (RP_CALL *open)(rp_module module, const char *id,
		rp_job job, rp_stream stream, rp_view *out);
	rp_status (RP_CALL *get_entry)(rp_view view, rp_job job, rp_web_entry *out);
	rp_status (RP_CALL *get_resource)(rp_view view, rp_job job,
		const char *path, rp_web_resource *out);
	rp_status (RP_CALL *read_resource)(rp_view view, rp_job job, uint64_t id,
		uint64_t offset, void *buffer, uint32_t length, uint32_t *got);
	void (RP_CALL *close)(rp_view view);
} rp_web_viewer_api;
```

| 操作 | 输入与输出 | 责任 |
|---|---|---|
| `open(module, id, job, stream, &view)` | 单一源文件，返回 `rp_view` | 校验格式并建立资源索引，需要后续读取时按第 4.2 节保留流 |
| `get_entry(view, job, &entry)` | 返回入口的相对路径 | PDF 为 `document.pdf`，EPUB 为首章或目录 |
| `get_resource(view, job, path, &info)` | 规范路径 → 会话内资源 ID、MIME、逻辑长度 | 仅允许本会话声明的资源，长度以解码后交付的字节计 |
| `read_resource(view, job, id, offset, buffer, length, &got)` | 64 位 ID 与偏移，32 位长度和实际读取量 | 填充宿主缓冲，遵循 `read_at` 的上限、短读、EOF、溢出和取消规则 |
| `close(view)` | 每次成功打开对应一次关闭 | 释放索引、解压缓存及流引用，禁止继续读取 |

除 `close` 返回 `void` 外均返回 `rp_status`。`entry/info` 使用 `RP_HEADER`。输出字符串由插件保有至 `close`，宿主在工作线程上校验并复制后再投递。`path` 和读缓冲仅在本次调用中借用。资源 ID、长度和内容绑定会话及来源代次。首版只接收长度已知、可按偏移读取的资源，无法在预算内提供时返回 `UNSUPPORTED` 或 `LIMIT`。插件不构造 HTTP 头、不接收 URL、磁盘路径、`HWND` 或 COM 指针。

- **PDF** 只暴露 `document.pdf`，MIME 为 `application/pdf`，读取直接转发至原始逻辑流。插件不解析页树。是否使用尾部索引、是否整份读取由实际阅读器决定。
- **EPUB** 按 [EPUB 3.3](https://www.w3.org/TR/epub-33/) 从 ZIP 的 `META-INF/container.xml` 定位 OPF，按 manifest 建立资源表，按 spine 确定阅读顺序。插件生成受限的书内目录和前后章链接，由容器滚动显示，允许书内 XHTML、CSS、图片和字体的相对引用。禁用外部实体、脚本和远程资源。拒绝越界或重名条目，限制条目数、单项及累计解压量、压缩比和缓存。压缩条目可在预算内解压到内存，禁止整书落盘。首版不支持 DRM 和依赖脚本的内容。

### 4.5 DeviceTool 与设备服务

```c
#define RP_DEVICE_PHYSICAL 1u
#define RP_QUERY_NVME_HEALTH 1u
#define RP_DEV_NVME_HEALTH 0x01u
#define RP_LOC_BLOCK 0x01u

typedef struct rp_device_info {
	RP_HEADER;
	uint32_t kind;
	uint32_t services;
	const char *bus;
	const char *model;
	const char *identity;
	uint64_t size;
	uint32_t physical_number;
	/* ABI 1.2 */
	uint32_t locator_flags;
	uint32_t block_major;
	uint32_t block_minor;
	uint64_t disk_sequence;
} rp_device_info;

typedef struct rp_device_api {
	RP_HEADER;
	rp_status (RP_CALL *get_info)(rp_device device, rp_device_info *out);
	rp_status (RP_CALL *query)(rp_device device, rp_job job, uint32_t query_id,
		void *buffer, uint32_t capacity, uint32_t *got);
} rp_device_api;

#define RP_DIAG_OPEN    1u
#define RP_DIAG_REFRESH 2u

typedef struct rp_device_tool_api {
	RP_HEADER;
	rp_status (RP_CALL *run)(rp_module module, const char *id, rp_job job,
		rp_device device, uint32_t action, rp_report report);
} rp_device_tool_api;
```

- `device` 是本次 `run` 专用借用对象。`bus` 使用小写 ASCII 名称，如 `nvme`、`sata`、`usb`、`unknown`。`identity` 是宿主分配的会话内标识，设备替换或重新识别后失效。`size` 未知填 `RP_UNKNOWN`。Windows 的 `physical_number` 为物理盘号，未提供填 `UINT32_MAX`，不可用其替代稳定身份。
- 设备服务只对明确识别的整块物理盘开放。`RP_DIAG_OPEN` 请求首份报告，`RP_DIAG_REFRESH` 请求更新快照。分区、卷、镜像、RAID 逻辑设备、解密设备和伪设备不推断物理归属。无宿主盘模式、管理功能关闭或权限不足时不加载该类处理器，不自动提权。仅使用宿主服务的混合插件仍可开放允许的文件能力，禁止其初始化时探测设备。
- `services` 声明宿主实际支持的只读查询。`RP_DEV_NVME_HEALTH` 对应 `RP_QUERY_NVME_HEALTH`，成功返回选中设备的 512 字节原始健康日志，保留协议字节序，不返回本机结构体。缓冲不足返回 `LIMIT`，响应不完整返回 `IO`，未实现返回 `UNSUPPORTED`，失败时 `*got = 0`。宿主在执行前后复核设备身份，不支持任意命令、任意日志号、裸句柄或任意 IOCTL。
- P5 的 SMART 处理器由单独批准的可信设备包提供，在模块工作线程通过 libsmartmon 直接查询选中的整盘。`get_info` 提供身份与定位信息，直接查询不依赖 `RP_DEV_NVME_HEALTH`。仅在模块获准直访且宿主提供设备与报告服务时运行。定位、只读范围和刷新规则见第 7 节 P5。
- 第三方库可能扫描所有盘，宿主选择的对象无法限制这种行为。仅对单独批准的设备包允许直接访问。设备服务不开放时不加载这类包。SSD Flash ID 按 P5.5～P5.7 独立授权，逐项确认只读性、适用型号和失败行为。宿主在模块队列之外对同一物理设备或控制器的诊断任务实施互斥，见 P5.6。

### 4.6 模块描述、枚举与统一入口

```c
typedef struct rp_handler {
	RP_HEADER;
	const char *id;
	const char *name;
	uint32_t kind;
	rp_status (RP_CALL *probe)(rp_module module, const char *id,
		const rp_probe_input *input, uint32_t *score);
	const rp_viewer_api *viewer;
	const rp_inspector_api *inspector;
	const rp_device_tool_api *device_tool;
	const rp_web_viewer_api *web_viewer; /* optional since 1.1 */
} rp_handler;

typedef struct rp_host_api {
	RP_HEADER;
	const char *locale;
	const rp_job_api *jobs;
	const rp_stream_api *streams;
	const rp_report_api *reports;
	const rp_device_api *devices;
} rp_host_api;

typedef struct rp_plugin_api {
	RP_HEADER;
	const char *id;
	const char *name;
	const char *version;
	const char *author;
	const char *description;
	uint64_t capabilities;
	rp_module module;
	uint32_t handler_count;
	rp_status (RP_CALL *get_handler)(rp_module module, uint32_t index,
		const rp_handler **out);
	void (RP_CALL *shutdown)(rp_module module);
} rp_plugin_api;
#pragma pack(pop)

/* Versioned prefixes end at the last field, not at sizeof(type). */
#define RP_HOST_API_V1_0_SIZE RP_END(rp_host_api, devices)
#define RP_PLUGIN_API_V1_0_SIZE RP_END(rp_plugin_api, shutdown)
#define RP_HANDLER_V1_0_SIZE RP_END(rp_handler, device_tool)
#define RP_HANDLER_V1_1_SIZE RP_END(rp_handler, web_viewer)
#define RP_STREAM_INFO_V1_0_SIZE RP_END(rp_stream_info, max_read)
#define RP_PAGE_V1_0_SIZE RP_END(rp_page, height_pt)
#define RP_WEB_ENTRY_V1_1_SIZE RP_END(rp_web_entry, path)
#define RP_WEB_RESOURCE_V1_1_SIZE RP_END(rp_web_resource, flags)
#define RP_DEVICE_INFO_V1_0_SIZE RP_END(rp_device_info, physical_number)
#define RP_DEVICE_INFO_V1_2_SIZE RP_END(rp_device_info, disk_sequence)

typedef rp_status (RP_CALL *rp_init_fn)(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

RP_EXPORT rp_status RP_CALL rover_plugin_init(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

#ifdef __cplusplus
}
#endif
#endif /* FSROVER_PLUGIN_H */
```

- `locale` 为宿主界面语言标签，例如 `zh-CN`。默认按启动时语言选择文本。`jobs` 必备，`streams/reports/devices` 可为空。分页位图 Viewer 需要流，Web Viewer 另需宿主的浏览器容器，Inspector 需要流与报告，DeviceTool 需要设备与报告。缺服务时过滤对应处理器，插件须能在缺少可选服务时完成纯描述注册。
- `handler_count` 为 1～64。`get_handler` 按从 0 开始的索引枚举不可变描述符，越界返回 `INVALID`。每项仅与 `kind` 对应的函数表非空，该表中列出的函数全为必需。`probe` 对文件可选，对设备必须为空。`capabilities` 是全部处理器对应 `RP_CAP_*` 位的并集。回调中的 `id` 为模块内 ID。
- 宿主在模块专属的串行工作队列中调用初始化、枚举、探测、执行、关闭和销毁，同一模块不并发。`module` 由插件管理，无状态实现可为空。各模块可以并行解析，GRUB 访问始终串行。SMART 与 SSD Flash ID 分别打包，直访设备须单独授权并遵守第 4.5 节的互斥规则。
- 宿主函数表及语言字符串有效至 `shutdown` 返回。插件元数据、描述符和函数表同样有效至该时刻。其余字符串默认 UTF-8、NUL 结尾、无内嵌 NUL，`author/description` 可为空指针。输入指针只在约定期间借用。跨模块输出使用调用者缓冲、同步复制或创建方提供的释放函数。宿主不会 `free` 插件对象。

### 4.7 版本与结构体大小协商

1. 版本高 16 位为主版本，低 16 位为次版本。入口参数、`host->abi_version` 和初始化输出表的初始版本均为宿主上限。Windows 与 Linux x64 当前都提供 `RP_ABI_CURRENT`（1.2）。清单主版本不符或最低次版本高于宿主时跳过加载。功能还需要对应服务和权限，例如 Windows 不提供 Linux 块设备定位。
2. 宿主清零 `rp_plugin_api`，填入容量和版本。插件检查双方必要前缀，选择双方支持的最高共同次版本，写入 `plugin->abi_version`。该版本须满足清单最低要求且不超过本次宿主上限，无交集返回 `RP_E_ABI`。1.0 的 `rp_handler` 必要前缀到 `device_tool`，可空字段也要占位。
3. 输入表和数据各自标明可读长度及版本，允许低于协商版本或带有更新的同主版本尾部。使用字段前先确认协商结果支持该字段，再用 `RP_HAS(p, type, field, minimum)` 检查指针、长度与字段最低版本，并检查函数指针。只读共同前缀。例如 1.2 插件可返回 1.0 Inspector 表，1.x 的 `rp_value` 均可传递已知类型。宏参数应无副作用。
4. 输出由调用者清零并给出容量与本次可接收的最高版本。被调用者按两者限制写入完整字段，返回有效字节数和实际采用的版本。用 `RP_END` 或版本前缀常量计算长度，尾部填充不算有效字段。只提供部分容量时不能用本地 `sizeof` 整体覆盖。提供了整个对象时可用 `RP_VALID_OUTPUT(object, prefix, minimum, maximum)` 核验结果。Web 和位图输出版本上限取协商版本与对应函数表版本的较小值。普通标量和对象句柄无需头部。
5. 次版本仅可尾部追加可选字段，不得移动、复用旧字段、扩大内嵌联合体或改变旧语义。新增必需行为升主版本。1.0 插件在 1.2 宿主上仍可选择 1.0，宿主只检查 `rp_handler` 到 `device_tool`。使用 Web 表须协商至少 1.1，描述符和函数表也须支持 1.1。1.2 的 `locator_flags` 位于旧结构尾部填充处，定位必须检查完整的 `RP_DEVICE_INFO_V1_2_SIZE`、版本、标志和序列号。
6. 初始化失败由插件自行回滚，宿主不调用 `shutdown`。初始化成功须返回完整、可用的销毁入口。后续枚举或清单核对失败时，通过已验证的 `shutdown` 清理一次。若成功返回的表本身损坏，禁止调用未验证指针，将模块停用并保留至进程退出。

## 5. 调度、取消与退出

### 5.1 一次读取的执行顺序

以下以分页位图接口为例。箭头表示跨线程提交或完成通知。P4 的 Web 与 Shell 请求见第 5.4～5.6 节，基于流的读取均使用普通优先级的后端队列。已有挂载路径沿用挂载回调及其调度策略。

```text
GUI                         插件工作线程                 GRUB 属主线程
提交页面请求 ──────────────► render(view, job, tile)
继续处理消息                 read_at(stream, job, ...)
                             投递流请求 ───────────────► 检查来源和逻辑边界
                             等待完成                     seek / read
                             收到字节或错误 ◄─────────── 复制结果，唤醒等待者
                             解码、填充宿主缓冲
核对代次并绘制 ◄──────────── 异步投递完成通知
```

- GUI 将当前对象、窗口代次、处理器 ID 和任务 ID 一并捕获。用户切换文件或关闭窗口后，过期结果仅做资源回收。禁止向已销毁窗口直接回调，禁止持有注册表锁跨越插件调用或等待 I/O。
- 流句柄指向宿主状态，`rover_file *` 仅存在于后端。打开、定位、读取、关闭、错误信息提取都在属主线程完成。任何下一次 Rover 调用前先复制错误分类和消息。后端不调用插件，也不在进度 hook 或驱动回调内处理另一项 I/O。
- 流队列按任务轮转，单次建议最多 1 MiB，长请求分片并在 Rover 调用之间检查取消。保留提取、目录任务与 Dokan/WinFsp 的服务机会。不得让插件批量读取长期占用现有 `backend_call` 优先队列。首版延续提取时禁用依赖 GRUB 的新查看任务，独立 SMART 可继续工作。
- 同一流只允许一个在途读，冲突返回 `BUSY`。可按来源代次、逻辑范围和块号缓存只读数据，首版建议全局上限 32 MiB。顺序大扫描绕过或限量使用缓存。设备失效、会话关闭和解锁卷撤销时清理关联缓存，不把明文写入磁盘。打开句柄不保证外部介质内容不变。
- GTK 由后端执行相同的流请求，主循环只接收完成结果。停止时为尚未执行的请求显式完成取消，不能直接丢弃仍有等待者的闭包。
- CLI 在现有 Rover 属主线程上依次执行顶层插件任务。仅在没有未返回的 Rover 调用时，`read_at` 才在该线程直接执行。禁止投递到自己的队列再等待。CLI 模式串行调用替代 GUI 的模块工作队列，仍不允许插件直接使用 Rover。检查操作与 FUSE 挂载模式互斥，不在 FUSE 回调中加载或运行插件。

### 5.2 资源所有权

| 对象 | 创建与持有 | 失效及回收 |
|---|---|---|
| 注册描述和模块 | 管理器加载，模块保有只读描述 | 先停新任务，再关闭会话，最后销毁模块 |
| `rp_job` | 每次调用独立，宿主写取消标志 | 回调返回即失效，进度通知仅携带复制值 |
| `rp_stream` | 宿主持初始引用，Viewer 可增加引用 | 最后引用释放且在途请求归零后由后端关闭实际文件 |
| `rp_view` | 插件在成功打开时创建 | 调用串行，宿主负责发起唯一一次关闭 |
| 预览会话 | 宿主持有来源、窗口代次、活动任务及流；路径模式改持挂载引用 | 先撤销读权限，再排空请求，最后释放资源 |
| `IStream` 及其克隆 | COM 引用计数，各自保存游标，引用可撤销的宿主状态 | 关闭后残留引用只能返回失效，不能再调用插件或访问来源 |
| `rp_report`、`rp_device` | 单次运行由宿主借出 | 返回即失效，保留的快照由宿主拥有 |
| `buffer`、`pixels` | 发起方分配并保证容量 | 同步调用返回即停止访问，禁止把借用地址放入异步结果 |

取消以任务为单位，不能把插件的取消操作映射为全局 `backend_cancel()`。待执行请求从队列摘除并完成一次。已开始的读取待当前驱动调用返回，再丢弃数据并完成取消。等待者退出前须确认后端不会再写入调用者缓冲，或使用由请求独立持有的中转缓冲。单次阻塞 I/O 和不合作的进程内插件无法保证即时中止。

### 5.3 卸载、退出与失败恢复

1. 用户请求卸载来源时，将来源及依赖它的子镜像标记为关闭中，拒绝新引用。若仍有活动查看器，提示关闭相关会话或放弃卸载。物理移除直接使旧代次失效，后续读取返回 `GONE`。禁止用同名的 `loop0` 或 `hd0` 重新绑定旧流。
2. 退出时先停止新命令、取消任务、唤醒排队等待者。GUI 异步等待，不在后端停机后等待仍依赖它的插件。执行完 `close`、释放所有流、等待后端关闭文件并回收来源引用，之后再卸载相应设备。
3. 仍有流引用或插件调用未返回时不得强制释放代码或共享内存。正常路径按初始化逆序调用 `shutdown`，回收工作线程，再停止 Rover 后端并结束进程。首版不提供热重载。
4. 普通错误仅影响当前处理器。进程内崩溃可能终止整个宿主。启动禁用选项用于恢复。P7 在文件解析会话引入超时终止和单插件崩溃恢复。

### 5.4 P4 会话与只读 IStream

[Inspector 执行路径](FsRover/pluginhost.cpp)仍使用栈上的流和打开任务。[Viewer 会话](FsRover/viewerstream.cpp)由宿主持有，每次调用发放独立的不透明任务标识。[后端](FsRover/backend.cpp)在工作线程上核对当前流和标识，再使用真实任务投递请求。任务标识只在本次回调中有效，不能用 `retain` 延长。

1. 宿主为每次打开建立独立会话，绑定选中对象、来源代次和处理器。流状态由宿主持有，跨调用存活。每个操作创建独立 `job`，校验该任务仍有效且归属同一会话和流。跨会话、已返回的任务和失效代次均拒绝。Web 的每次资源调用与 Shell 的每次读各自使用新任务，均不缓存 `open` 的任务指针。取消一次请求不影响后续读取。
2. Windows 宿主提供统一只读 `IStream` 适配器。Shell 读取选中文件，Web 读取指定资源或其子区间。`Read` 合并有进展的短读，按 `max_read` 拆分；`Seek` 校验 64 位有符号位移和基准，`Stat` 报告当前视图长度，`Clone` 复制游标后独立推进。写入和改长返回 `STG_E_ACCESSDENIED`。读满足请求时返回 `S_OK`，因 EOF 短读返回 `S_FALSE`，取消、来源失效和 I/O 故障返回失败 HRESULT，保留原始诊断。未知长度或缺少随机读时首版拒绝该流。
3. 经 COM 正确封送或提供可跨线程访问的流。同步 `Read` 只在非 GUI 线程等待，工作队列按流串行化并发请求，避免多个游标同时进入后端。Web 资源读取由模块队列调用插件，Shell 流直接走宿主流队列。两者都不得在 GUI、COM 回调或插件中直接调用 GRUB，也不得把读取投回正在等待它的线程。
4. 关闭、切换、卸载或进程异常时先撤销会话、取消排队和在途任务，完成挂起的回调并停止容器。排空实际读取后再调用插件 `close`、释放流或挂载引用。迟到的 COM 调用只接触已失效的宿主状态。GUI 继续处理消息，遵守第 5.3 节的后端停机顺序。

**P4.1 宿主约定**

- [`plugin_worker`](FsRover/pluginworker.h) 是模块复用的串行队列。宿主在对应队列上建立 `viewer_session`，以 `open()` 和 `request()` 提交操作。Windows 宿主自行管理 Shell 队列。对象、来源、处理器和回调在构造时绑定；宿主负责让队列和模块存活到 `close()` 的共享结果完成。GUI 不同步等待这些结果。
- `stream()` 可返回整个文件、子区间或指定资源的只读 COM 视图。P4.2 由 `web_document` 在模块工作线程上将资源回调转到 ABI 1.1 函数表。未提供资源读取器时只允许源文件视图，配置了读取器则禁止绕过资源表直接取源文件。调用线程通过自由线程封送器访问视图，GUI、后端和模块线程上的阻塞读取均被拒绝。每个克隆独立定位，同一游标的并发操作返回 `STG_E_INUSE`。
- `cancel_current()` 只取消当前操作。读取失败时返回零字节，游标不前移，调用者丢弃缓冲内容。声明长度之内意外读到零字节按 I/O 故障处理。`close()` 可重复调用，立即撤权并唤醒尚未执行的请求，等待在途回调返回后安排唯一一次清理。来源代次失效时宿主通过弱引用登记表自动发起相同清理。残留 COM 视图返回 `STG_E_REVERTED`。

### 5.5 WebView2 宿主

宿主按 [WebView2 分发说明](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution)使用 [Microsoft.Web.WebView2 1.0.3650.58](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3650.58) SDK，静态链接 Loader，按需检测 Evergreen Runtime 和所需接口。缺失时仅禁用 Web 入口，不自动安装。按 [WebView2 线程模型](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/threading-model)在有消息泵的 STA 创建、调整和关闭控制器。

1. 每个会话分配不可预测的独立 HTTPS 来源，如 `https://<随机值>.viewer.invalid/document.pdf`。先注册拦截规则，再导航到入口。无须监听本地端口。按来源、请求方法和插件资源表校验请求，统一解析相对路径并校验编码、目录边界、分隔符和别名。未知资源、越界路径和已撤销的会话须返回明确的错误响应，不能因未设置响应而回退到网络或宿主文件系统。
2. `WebResourceRequested` 取得 deferral，将请求副本交给工作队列。回到所属 STA 复核代次，调用 `CreateWebResourceResponse` 设置响应，再完成 deferral。成功、失败、异常和关闭均须且只能完成一次。按[响应流约定](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/icorewebview2webresourceresponse)，完成前须确保整个响应区间可读，不能依赖之后向流追加数据。响应流独立保活，事件结束后仍可能收到读取。
3. 仅支持 `GET` 与 `HEAD`。完整响应为 `200`，`HEAD` 无正文。对 `GET` 的合法单段字节范围返回 `206` 和 `Content-Range`，只暴露该区间；不可满足时返回 `416` 和 `bytes */总长度`。多段请求首版忽略 Range 并按完整响应处理。检查端点、后缀范围和长度溢出。由宿主生成准确的 `Content-Type`、`Content-Length`、`Accept-Ranges: bytes`、`Cache-Control: no-store` 和内联显示策略。不得把插件字符串直接拼入响应头。
4. 按[安全指南](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)限制顶层和子框架导航、外部子资源、新窗口、外部协议、下载及权限请求。关闭宿主对象和不需要的消息桥，对书内内容禁用脚本并设置 CSP。隐藏不需要的 PDF 保存、打印按钮，同时验证快捷键和菜单。工具栏隐藏不能代替访问控制。
5. 使用独立[用户数据目录](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder)和 InPrivate 配置。关闭时注销事件、关闭控制器，待浏览器释放目录后清理，并处理异常退出残留。`no-store` 和 InPrivate 均不能证明明文从未落盘。若无法满足敏感来源的保密要求，禁用相应预览并说明原因。浏览器进程不隔离宿主内的 EPUB 解析代码。

**P4.2 实现边界**　只为 Windows 镜像设备 `(imgN)` 及其分区提供手动入口。对解密卷、物理设备、组合设备及二次映射不开放。用户启用对应包后仍须逐次确认内容可信且非敏感。宿主不自动运行处理器。Runtime 缺失时菜单置灰，所需接口不可用时终止初始化。

- 入口和资源键使用未经 URL 编码的相对 UTF-8 路径，最长 2048 字节。宿主只接受规范拼写，拒绝空段、点段、段尾的点或空格、控制字符、反斜杠、冒号、百分号、查询和片段标记。浏览器先解析相对引用，锚点不参与资源查找。宿主对解析后的路径执行解码与重新编码比对，只向插件传递本会话内的键。键不映射到宿主文件。插件仍须按本书清单拒绝未声明资源。
- 每个窗口最多同时等待 64 个资源请求，最多记录 4096 个不同的键。同一键的 ID、长度、类型、标志均不得变化。资源须有 `RP_STREAM_RANDOM` 且长度已知。只接收 [MIME 白名单](FsRover/webprotocol.cpp)中的小写类型，不接收参数。PDF 限 x64、最大 16 MiB。实际文档与测量边界见 P4.3。
- 宿主使用 `%LOCALAPPDATA%\FsRover-WebView2\<GUID>\data`。关闭窗口后异步等待浏览器退出再清理。下次预览关闭时重试有会话标记且不再使用的残留目录。浏览器自身的后台活动和磁盘缓存不在内容拦截保证之内。
- Windows 构建通过 [packages.config](FsRover/packages.config) 从 NuGet 还原 SDK，静态 Loader 的 BSD 三条款见 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)。升级时同步该配置、[工程路径](FsRover/FsRover.vcxproj)及[测试链接路径](tests/plugin/run.py)，复核签名和许可，重跑三架构构建、包检查和运行测试。Evergreen Runtime 由系统独立维护，不打包或在运行时下载。

### 5.6 Windows Shell Preview Handler

系统预览复用 [Shell 预览宿主机制](https://learn.microsoft.com/en-us/windows/win32/shell/preview-handlers)，不为各扩展名单独创建 Rover DLL。宿主遵循 [Preview Handler 调用约定](https://learn.microsoft.com/en-us/windows/win32/shell/building-preview-handlers)。

1. 用户选择系统预览后，异步用 [`AssocQueryStringW`](https://learn.microsoft.com/en-us/windows/win32/api/shlwapi/nf-shlwapi-assocquerystringw)、`ASSOCSTR_SHELLEXTENSION` 和 `{8895b1c6-b41f-4c1c-a562-0d564250836f}` 查询扩展名对应的 CLSID。核对注册和信任策略，显示实际处理器和发布者信息（若可验证），在用户确认后复核 CLSID。仅用 `CLSCTX_LOCAL_SERVER` 激活 `IPreviewHandler`，允许系统代理 `prevhost.exe` 或处理器自己的本地服务器。失败时不退回加载进程内 DLL。进程外激活不保证低完整性、无缓存或无网络访问。
2. 首选 `IInitializeWithStream::Initialize(stream, STGM_READ)`。查询流接口返回 `E_NOINTERFACE` 时再检查 `IInitializeWithFile`，据此提示用户可用的路径选项。已支持流但初始化、读取或预览失败时保留阶段和 HRESULT，不自动换路径。首版不构造虚拟 `IShellItem`。处理器可能自行缓存或另开文件，敏感来源按策略限制。
3. 只有用户明确选择已有挂载时，才用新实例调用 `IInitializeWithFile::Initialize(path, STGM_READ)`。核对同一对象、逻辑视图、来源代次、Dokan/WinFsp 挂载实例及可见的只读路径。不能保证映射一致、挂载正在撤销或处理器看不到路径时拒绝。路径会暴露挂载命名空间，须在选择时说明。预览期间持有挂载引用，关闭后释放。不得自动挂载、提权、创建临时明文文件或向 Rover 插件提供真实路径。
4. 用带消息泵的专用 STA 承担可能阻塞的 COM 调用，为处理器提供 `IObjectWithSite::SetSite` 所需的 `IPreviewHandlerFrame`，调用 `SetWindow`、`DoPreview`，转发 `SetRect`、焦点及加速键。关闭时调用 `Unload`、`SetSite(nullptr)`，释放接口并销毁容器。处理器退出或无响应时停止投递，撤销流并报告失败，不强杀共享代理或用户的 Office 进程。

**P4.5 实现边界**　普通权限在“设置 → 插件”按会话勾选系统预览，无需 Rover DLL。沿用 Web 的镜像来源限制。右键单个文件选择“系统预览”，在独立 STA 查询默认关联，RTF 另查 Windows 内置 CLSID 并去重。仅列出机器 PreviewHandlers 清单中有本地固定盘服务器注册的处理器，拒绝当前用户覆盖的 CLSID 和 TreatAs 重定向。确认窗口显示机器注册名、CLSID、服务器及离线签名检查取得的发布者，无法验证时明示。签名信息只描述注册文件，不能证明运行中进程的身份或隔离程度。

STA 在确认后重新查询所选注册，成功取得流接口后才打开来源。主窗口的模态对话框负责取消、读取量、诊断和排空。处理器子窗口放在 STA 自己的顶层窗口中，避免把主线程输入队列连接到外部窗口。STA 每秒调用 QueryFocus 检查连接。15 秒无消息泵进展即撤销流，关闭排空后仍阻塞且已等待 3 秒则允许主窗口继续。卡住的 STA 及其窗口可能保留到调用返回或程序退出。不会结束共享代理进程。

**P4.6 实现边界**　只有流接口查询返回 `E_NOINTERFACE` 且文件接口可用时才检查本进程挂载表。释放探测实例，核对镜像或分区、来源代次、挂载实例及只读映射。在确认窗口显示后端、盘符路径（长路径缩略）和访问范围，独立的“通过已有挂载预览”按钮默认不选中。确认后复查注册和权限，用新实例初始化。任何一步失败都不会试另一个盘符、自动挂载、提权、提取或向 Rover 插件提供路径。

- GUI 持有挂载表，检查 UTF-8 往返和路径分量。STA 核对解析结果、普通文件属性、可用的 inode 和逻辑长度。拒绝符号链接、大小写冲突、设备别名、流名、WinFsp 转义字符和达到 MAX_PATH 的路径。Rover 查询在后端串行执行。只读句柄的最终 NT 路径必须与挂载时的 DOS 设备目标和相对路径一致，卷必须报告只读。传给处理器的是普通盘符路径。宿主无法原子约束其他进程如何解析路径或阻止其缓存、联网及另开文件。
- 预览持有挂载引用及只共享读的文件句柄。撤销时停止会话，处理器卸载、接口释放、句柄关闭后通知 GUI 继续卸载。通知按实例编号匹配，迟到通知不会命中新挂载。处理器卡住时保持引用，可能延迟卸载及退出。来源代次失效或切换文件名编码后须重新挂载才能复用路径。
- WinFsp 仍优先。普通权限可使用已安装且支持当前会话的 Dokan 驱动，安装驱动仍需提权。Dokan 除只读卷标志外还在打开阶段拒绝写入和删除意图。关闭内嵌驱动只移除安装功能，不禁用已安装的挂载后端。

**本机前期探测（普通权限 x64，非产品验收）**

| 关联或显式候选 | `IInitializeWithStream` | `IInitializeWithFile` | 验证范围 |
|---|---|---|---|
| DOCX、RTF 默认 Word，XLSX 默认 Excel，PPTX 默认 PowerPoint | 不支持 | 支持 | 仅 COM 激活及接口查询，Word 16.0.17932.21222 |
| PDF 默认 Microsoft PDF Previewer（Edge 159.0.4402.72） | 不支持 | 支持 | 仅 COM 激活及接口查询 |
| 显式 Windows RTF Previewer | 支持 | 不支持 | 合成内存流 43 字节，`DoPreview` 成功，RichEdit 读回预期文字，`Unload` 成功 |

该表只记录前期接口探测。P4.0 已补测本机可见窗口和本地样本路径，见第 7 节。P4.5 已验证镜像内 RTF 流及仅路径诊断。已有挂载上的实际显示见 P4.6 验收。

## 6. 插件开发与验证示例

以 `org.fsrover.entropy/file` 为例。该 Inspector 无扩展名限制，由用户主动运行。开发者只需处理逻辑字节和结果，不接触窗口、磁盘路径或 GRUB。

```text
init       校验版本、容量和服务，提供一个 Inspector 描述
inspect    取得 max_read 和 size，清零 256 个 uint64 计数器
循环        检查取消，以 min(max_read, 1 MiB) 调用 read_at
            失败则返回原始状态，成功且 got 为 0 则结束
            累加实际字节，检查偏移溢出，按 got 推进，每累计 16 MiB 及完成时报告进度
提交        发布总字节数与每字节 Shannon 熵，返回最后的报告状态
shutdown   释放本模块资源
```

计数为 `nᵢ`、实际总字节数为 `N` 时，对非零项计算 `pᵢ = nᵢ / N`，结果为 `−Σ pᵢ log₂(pᵢ)` bit/byte。空文件显示“无数据”，全零非空文件为 0，每种字节恰好各出现一次为 8。已知大小与实际读取量不符时将结果标为不完整，不发布完整报告。熵值仅描述字节分布，不据此断言文件已加密。

开发者验证接口时，按顺序提取本文第 4 节六段 C 声明到临时头文件。分别用 C 和 C++ 模式检查宿主及定义 `RP_BUILD_PLUGIN` 的插件视角。语法检查不能证明函数签名以外的运行行为。P1 还需要单独编译模块并从真实宿主加载，核对导出符号、结构体字段偏移、返回状态和资源回收。

## 7. 分阶段实施与验收

P1 已提供 Windows 实验性基础，P2 已验证连续读取和报告语义，P3 已接入 PE、EXIF 结构化检查和 HEX 联动，P4 验证长寿命会话、Web 文档和系统预览，P5 验证设备访问。P6 复用已验证的接口，P7 提供进程隔离，P8 用字体预览验证分页位图。每阶段保留可禁用的新路径，达到替换条件前保留原有入口。

### P1　SDK、管理器与后端桥接

当前实现由 [Windows 管理器](FsRover/pluginhost.cpp)、[GUI](FsRover/plugindlg.cpp)、[后端](FsRover/backend.cpp) 和 [共用模型](common/plugin) 组成。以下限制适用于 P1。

- 仅从本地固定磁盘、临时目录外的程序目录发现 `plugins/<目录>/plugin.json`。提权会话采用第 3.3 节的随包校验策略。启用仅限本次会话，按需加载前重新核对清单和 DLL 集合。关闭入口不会热卸载。
- Windows 模块名使用 ASCII 字母、数字、点、下划线或连字符，以 `.dll` 结尾。最多扫描 256 个包，每包最多 128 个 DLL。P1 阶段仅 Inspector 可执行，手动选择时扩展名匹配项优先。P1 以文本显示报告，P3 起使用结构化视图。
- 单个模态对话框绑定本次选择、任务与来源代次。各模块各有串行工作线程，文件仅由后端打开一次。卸载或设备移除保守地使所有旧流失效。单次最多读取 1 MiB，复用现有底层缓存。Inspector 返回前必须归还额外引用。跨调用持有流留给 P4。
- [独立回归测试](tests/plugin/run.py)覆盖以下验收项。版本兼容通过模拟的次版本与哨兵验证，未知长度通过隐藏真实文件的大小提示验证。

- 建立独立 SDK、Windows 清单解析和加载器、模块队列、流适配、报告模型、插件管理与全局禁用入口。先接入最小测试 Inspector，Viewer 和 DeviceTool 服务按实际实现开放。无服务时处理器不可执行。
- 用独立 C 与 C++ 模块覆盖缺入口、错误架构、同名 ID、坏清单、越界路径、缺依赖、空函数指针、版本过高、短结构、长结构、枚举失败与初始化回滚。检查旧宿主和新插件双向兼容，缓冲尾部哨兵不变，`shutdown` 次数正确。
- 通过宿主打开镜像内文件，对照独立提取的原始字节核验乱序读、短读、零长度、未知长度、超过 4 GiB 的偏移、溢出和取消。覆盖挂载读取与插件读取交错、退出时在途读、卸载后同名来源复用。禁用插件后内置查看器仍工作。

### P2　Entropy Inspector

[独立 DLL 项目](plugins/entropy/entropy.vcxproj)随 `Rover.slnx` 构建到
`build/<平台>/plugins/entropy/`，从清单模板写出对应架构的 `plugin.json`。
发行包包含 DLL 与清单。与 P1 相同，必须按会话确认启用，不根据包名自动授信。
处理器 `org.fsrover.entropy/file` 不设置扩展名和探测回调，选择后从偏移 0 连续读取，
按 `min(max_read, 1 MiB)` 分块，使用 256 个 64 位计数器。非空文件输出
`RP_SIZE` 和 `RP_F64`，空文件第二项为本地化的 `RP_TEXT`。长度不符返回
`RP_E_IO` 并说明读取不完整，底层错误原样传递，不发布部分结果。

[回归脚本](tests/plugin/entropy.py)和[宿主测试](tests/plugin/entropy_host.cpp)
按以下要求验证。计时从提交检查任务到收到完整报告，读取次数统计插件流在后端发起的
`rover_file_read`，峰值工作集包含整个宿主进程。

- 实现第 6 节的连续读取、进度、取消及报告展示。GUI 提供“检查”入口，显示插件名称和实际读取量。
- 用三类已知分布、真实文件、归档内部文件及注入中途错误的流验证。与独立统计结果比较。记录峰值内存、后端读取次数和耗时。重复取消、切换文件和关窗，确认无过期报告，其他任务不被取消。

### P3　结构化检查与 HEX 联动

[PE Inspector](plugins/pe/pe.c) 随 Windows 发行包提供，启用方式与 P2 一致。
同一模块的两个处理器共享有界的 PE32 / PE32+ 头解析。宿主按扩展名排序并检查
MZ 前缀，插件自行验证签名、可选头、计数与原始节范围。插件不加载目标映像，
不递归访问目录内容，最多处理 96 个节、16 个目录、4096 字节可选头。

- `org.fsrover.pe/image` 报告 PE / COFF 字段和节表。链接指向文件内的头、
  节表及各节原始数据。无文件数据的节不提供链接。非打印节名以警告和十六进制表示。
- `org.fsrover.pe/directories` 区分文件偏移和 RVA。证书目录使用文件偏移。
  目录表链接只定位 8 字节表项，地址明显超出映像或文件时标记警告。
- [报告窗口](FsRover/pluginreport.cpp) 由右键或文件属性中的“检查”显式打开。
  组和表按层级导航，复制选中行，导出完整 UTF-8 JSON。顶层 `records` 按提交顺序记录
  kind、depth、label、values。每个值保留 type、severity 和 value。整数、时间、大小、
  范围的 offset 和 length 使用十进制字符串，字节为十六进制，浮点数为可往返的 JSON 数值。
  沿用 16 层、128 列、10 万值、16 MiB 预算，拒绝不合法的 UTF-8。
- 已知流长度、非空且未过期的范围可以跳转到内置 HEX。窗口按行对齐，
  逐字节标记半开区间，后端检查来源代次。设备移除或卸载使旧链接失效。

[EXIF Inspector](plugins/exif/exif.c) 使用独立的 `org.fsrover.exif/metadata` 处理器。
支持 JPEG 扫描数据前的首个 EXIF APP1、经典 TIFF、PNG eXIf 和 WebP EXIF。
使用相同的按会话授权和只读流，不解码图像，不检查像素数据或 PNG CRC。

- 按 TIFF 字节序解析 IFD0、Exif、GPS、互操作目录、SubIFD 和后续目录。概览列出常用字段，
  有完整方向和有效度分秒时计算 GPS 十进制度数。保留原始分数和拍摄时间字符串。
- 每个目录一张表，给出标签编号、名称、类型、数量、值和文件范围。内联值指向目录项内
  的实际字节，外部值相对 TIFF 头定位并受容器边界约束。目录和 JPEG 缩略图另有范围。
  无效方向或零分母显示警告。MakerNote 不递归解析，二进制预览最多 256 字节，
  超长值标明预览，JSON 使用同一快照，HEX 保留整个范围。
- 最多扫描 4096 个段或块。目录队列最多 32 项，从根目录起最多 8 跳，
  所有目录合计最多 4096 个标签。每次检查最多 4096 次插件流读取，每次最多 4 KiB。
  宿主的前缀匹配单独计数。无元数据返回 `RP_E_UNSUPPORTED`，循环、截断或越界返回
  `RP_E_CORRUPT`，预算耗尽返回 `RP_E_LIMIT`，取消和流错误原样传递。

[PE 回归](tests/plugin/pe.py)、[EXIF 回归](tests/plugin/exif.py)及[界面验收步骤](tests/plugin/README.md)覆盖以下要求。

- 优先实现 EXIF 或 PE Inspector。接入属性页、组、表、警告、复制、JSON 导出与逻辑范围跳转。限制解析深度、表长度和报告总量。
- 对照独立工具核实真实文件的字段与偏移。验证截断、非法偏移、异常计数、嵌套超限、无元数据和同一模块多个处理器的情况。在真实 GUI 中检查 HEX 位置和长度，确认切换来源后旧链接失效。

### P4　Windows 文档查看与系统预览

目标是在镜像内直接阅读 PDF、EPUB，并按本机能力使用系统预览。先使用受信任的包与受控样本。P4.1 完成后，Web 路线（P4.2～P4.4）与 Shell 路线（P4.5～P4.6）可独立推进、启用和验收。P4.6 是可选兼容功能。分页位图、自动单文件挂载及临时提取不在 P4 范围内。

#### P4.0　验证底层行为

- 在独立 Windows 原型中用虚拟 HTTPS、内存流和受控大文件比较完整响应与 Range。记录 Runtime 版本、请求区间、首屏前实际读取字节、首次可见时间、重复翻页耗时、各进程峰值内存及正常和异常退出后的磁盘残留。不能用 `NavigationCompleted` 或成功设置响应代替可见首屏。
- 对照第 5.6 节重测处理器及版本，区分关联发现、进程外激活、接口支持、初始化和实际显示。记录未安装、仅路径和已注册但激活失败的情况。
- 若 WebView2 整份读取或内存开销超过预算，明确可接受的文件上限及超限提示，再决定支持范围。无法限制外部访问或满足缓存策略时收紧适用来源。两条路线分别记录继续或暂缓的依据。

**P4.0 结论（2026-12-21，普通权限 Windows x64）**　[独立原型与复现步骤](tests/plugin/p4/README.md)记录了各档位的首屏、翻页、内存及残留。P4.2 已在资源层执行以下 PDF 长度与架构限制。

- **WebView2 有条件继续。** Runtime 159.0.4402.72 的主动 Range 对照通过，但内置 PDF 阅读器对四档合成样本均只发一次完整 GET。500 MiB 档首屏约 5.9 秒，进程树私有内存采样峰值约 5.5 GiB。16 MiB 档约 0.59 秒、305 MiB，64 MiB 档最高 764 MiB。暂以单窗口进程树私有内存 512 MiB 为试验预算，建议 x64 首版只允许单个已知长度且不超过 16 MiB 的 PDF。文档复杂度仍会影响内存，接入后复测。超限提示“此 PDF 超过 16 MiB 预览上限，可改用 HEX 查看或手动提取”。未知长度不尝试整流探测。暂缓大文件和其他架构的 PDF 支持。
- **Shell 流式预览继续，路径兼容留给 P4.6。** Windows RTF Previewer 通过内存流显示了样本文字。Word（DOCX、默认 RTF）、Excel、PowerPoint 和 Edge PDF 均只支持文件初始化，生成的本地文件可见。不得据此推断已有挂载可用。未知扩展名查无关联，激活失败只做了故障注入。
- **两条路线均限可信、非敏感样本。** InPrivate 加 `no-store` 仍留下浏览器数据。正常和强制退出后在隔离目录中均未检出原样标记，无法排除暂存、变换后的数据或其他目录中的副本。尚未验证全面阻止外联，解密卷等敏感来源暂不开放。

#### P4.1　会话、任务与共享流

- 实现第 5.4 节的会话授权、调度与 `IStream`。用实际镜像对照独立提取的内容和哈希，覆盖乱序、短读、EOF、克隆并发、超过 4 GiB 的偏移、越界、慢速定位及失败注入。记录后端打开次数和读取量。
- 验证跨会话借用、重用过期任务、切换文件、取消单次读、延迟释放、来源移除及同名重挂。与目录操作和挂载读取交错时 GUI 保持响应，关闭后无在途任务或文件引用。回归 P1～P3 的 Inspector 限制。

**P4.1 验收（2026-12-21）**　[复现步骤](tests/plugin/README.md#p41-viewer-sessions-and-streams)。x64 使用 Release 对象和 Win32 测试窗口，Windows FAT 启动镜像中 1,118,152 字节的文件与 7-Zip 提取结果一致。FAT 乱序、全读及克隆用例打开一次、读取 37 次共 1,191,901 字节。压缩 ZIP 回跳和全读打开一次、读取 7 次共 5,590,775 字节，输出与 Python 独立解压一致。计数在 Rover 文件接口层采集。

跨会话、过期任务、取消与失效、同名来源复用、延迟释放、关闭排空和后端关停用例通过。真实 WinFsp 挂载读取与目录和 Viewer 读取交错，窗口持续处理消息。x86、ARM64 仅编译。未接入 WebView2 或系统预览 UI，测试资源回调不代表正式 Web 插件。

#### P4.2　Web 宿主与资源协议

- 同步 SDK、清单解析、处理器校验、菜单与 WebView2 容器。用测试模块验证新旧宿主协商、入口与资源读取、`200/206/416`、`HEAD`、并发子资源、失效请求和关闭中的 deferral。
- 验证跨会话 URL、路径穿越、外部资源、脚本、下载和权限限制。覆盖 Runtime 缺失、浏览器进程失败、无插件、提权和全局禁用。核对 Loader、SDK 来源、版本、许可、更新方式、三架构构建及发布包。

**P4.2 验收（2026-12-21）**　[复现步骤](tests/plugin/README.md#p42-web-viewer)。Windows x64、Evergreen 159.0.4402.72，在 Release GUI 内从 TAR 选择单个文件，加载独立编译的 ABI 1.1 测试 DLL。真实页面取得入口和两份并发 CSS，页面脚本没有改变标题，外部导航、子框架、下载和定位被阻止。右键、Ctrl+S、Ctrl+P 未打开菜单或对话框。关闭慢请求触发取消，浏览器主进程异常终止后可返回主窗口。无插件和 `--no-plugins` 时无 Web 入口。无效 Runtime 路径使入口置灰。提权限制使用令牌模拟。

- 用 1.0 和 1.1 调用方、旧前缀及错误函数表验证协商。用真实 Runtime 创建请求与响应，向生产回调注入可计数的事件参数，验证跨会话、非法方法、未知键、`HEAD`、`200/206/416` 的头与区间内容、撤销时 `410` 和 deferral 单次完成。路径规范化及溢出另做边界测试。测试不代表内置 PDF 阅读器会主动发送 Range。
- 验证 InPrivate、正常退出清理、过期目录重试和活动目录保护。P1～P4.1 回归通过，含 WinFsp。x64、x86、ARM64 Release 各 0 警告、0 错误，本地按工作流组装并核对三个 ZIP、架构、依赖和许可。另用改动前的 1.0 头文件独立编译 C Inspector，x64 新宿主加载通过。x86 GUI 也通过页面显示、缩放窗口、右键与快捷键、关闭冒烟检查。ARM64 未运行。尚未验证真实 UAC、全机无外联或无明文残留。

#### P4.3　PDF Viewer 插件

- 接入 `org.fsrover.pdf/document`。用镜像中的多页、旋转、透明、超大页面、损坏和口令保护样本验证翻页、缩放、搜索、选择及失败提示。与独立阅读器对照可见页码、方向及代表性页面，记录无法从内置阅读器取得的指标。
- 复测 P4.0 的首屏、读取量、缓存及内存指标。连续缩放、切换、关闭和卸载不得串页或遗留流。按实测声明支持范围，不以实现 Range 推断按需读取。

**P4.3 验收（2026-12-21）**　[复现步骤](tests/plugin/README.md#p43-pdf-viewer)。Windows x64 提供 [PDF 模块](plugins/pdf/pdf.c)，默认关闭。普通权限启用 PDF 后选择“打开方式 → PDF Viewer”。仅接收已知长度、支持随机读且从偏移 0 开始为 `%PDF-n.n` 的文件。保留当前逻辑流，仅将 `document.pdf` 的读取转发至当前调用的 `read_at`。宿主在资源查询时执行 16 MiB 上限。无自定义探测时，若扩展名已命中则跳过冗余的 64 KiB 前缀读取。即使扩展名匹配，模块仍检查版本头。管理员模式下的随包校验见第 3.3 节。

- 从 Release GUI 打开 TAR 和 FAT16 镜像内的样本。核对页码输入、前后翻页、连续缩放、文字选择和搜索，`Prism` 在第 3 页命中两次。用 Poppler 对照顺时针旋转 90°、半透明叠色、14,400 pt 方形页面，以及 183 页《The Gpg4win Compendium》的第 1、2、90、183 页。工具栏显示文档内序号，可能与印刷页码不同。损坏正文、错误口令由内置阅读器提示，正确口令可打开。伪造扩展名及超限分别显示格式和大小提示。
- 在带真实浏览器的测试窗口中复用生产 STA 代码、Release 后端与插件，使用两个与 P4.0 同版式的合成样本。Runtime 159.0.4402.72，每档 3 次，每次往返翻页 4 次。时间为中位数，包含可见帧轮询开销。内存为约 50 ms 间隔的进程树私有字节总和最大值。源读取为 Rover 逻辑字节，含插件的 8 字节文件头检查。

| 文件字节 | 首屏前 / 总读取字节 | 从会话打开到可见 ms | 从创建环境到可见 ms | 从导航回调返回到可见 ms | 翻页 ms | 私有内存峰值 MiB |
|---:|---:|---:|---:|---:|---:|---:|
| 1,049,642 | 1,049,650 / 1,049,650 | 528.6 | 481.0 | 254.8 | 107.4 | 303 |
| 16,777,216 | 16,777,224 / 16,777,224 | 618.2 | 575.8 | 377.4 | 105.5 | 337 |

- 每次 PDF 只收到一次完整 GET，无 Range。首次可见前已读完，翻页未再读源文件。P4.0 的 16 MiB 为填充量，原文件共 16,778,284 字节，已验证被拒绝。上表第二档缩减填充量并更新交叉引用偏移，使文件恰好达到上限。当前保留 16 MiB 限制，未承诺复杂文件也在 512 MiB 预算内。宿主未取得阅读器内部页树、实际绘制时刻、缓存命中次数或物理读盘量。
- 轮换文件、启动中关闭、阅读中卸载、重用相同路径均未见串页。关闭后旧流失效，检查后端文件表为空。正常结束后专属目录和重定向 TEMP 内无测试文件。额外强制结束测试宿主后残留 144 个文件共 6,823,480 字节，未发现原样标记，下次预览后已清理。无法排除其他缓存或明文副本。仅适用于可信、非敏感文档。
- x64、x86、ARM64 Release 均 0 警告、0 错误。按工作流本地组装发布 ZIP 并检查 PE 架构、导出及清单，仅 x64 包含 PDF。P1～P4.2 回归通过，含 WinFsp 和提权令牌模拟。未运行真实 UAC、ARM64 或远程 CI。

#### P4.4　EPUB Viewer 插件

- 用同一资源接口实现 EPUB 阅读。对照独立阅读器验证目录、章节顺序、前后跳转、滚动、相对链接、中文、图片、样式和嵌入字体。
- 用缺失 OPF、损坏 ZIP、重复路径、解压超限、外链、脚本和 DRM 样本验证拒绝或受限显示，核对缓存回收、跨书隔离和关闭时的解压取消。

**P4.4 验收（2026-12-22）**　[复现步骤](tests/plugin/README.md#p44-epub-viewer)。[EPUB 模块](plugins/epub/epub.cpp) 使用 ABI 1.1 的 `org.fsrover.epub/document`，无需修改 SDK。默认关闭，普通权限在“设置 → 插件”启用 EPUB，再选择“打开方式 → EPUB Viewer”。

- [归档层](plugins/epub/archive.cpp) 仅经当前任务的只读逻辑流访问单卷 ZIP。核对首项 mimetype、目录与本地头、路径、重名和范围。只接受 Store、Deflate，按需解码并校验实际长度、CRC。直接编译仓库的 miniz 源码，未引入 GRUB 调用。输入 ≤256 MiB，目录 ≤4 MiB、最多 4095 项，单项解压 ≤16 MiB、压缩比 ≤200:1，声明总量 ≤128 MiB。一轮会话累计解码预算 256 MiB，含淘汰后重读。资源缓存按最近使用顺序淘汰，容量 24 MiB，生成目录、索引、解析工作区、浏览器内存另计。
- [书籍层](plugins/epub/publication.cpp) 使用 Windows XmlLite 读取 container.xml、OPF、导航和章节，禁用 DTD、外部实体及解析器外部访问。容器 ≤256 KiB，OPF 和导航各 ≤2 MiB，单章源 XHTML ≤4 MiB、重建后 ≤8 MiB。目录按 spine 顺序保留封面等辅助页，从 EPUB 3 导航取每章首个标签，缺失时使用文件名。仅提供清单内支持的静态资源和宿主入口目录。重建 XHTML 时筛选元素、属性和书内引用，沿用宿主的 CSP 与隔离来源。支持 CSS、PNG/JPEG/GIF/WebP、TTF/OTF/WOFF/WOFF2。未实现脚本、DRM、字体解混淆、SVG 或固定版式还原，含 encryption.xml 或 rights.xml 的书直接拒绝。
- x64 WebView2 Runtime 159.0.4402.72 对照 MuPDF 1.26.7。合成书把 ZIP、manifest 与阅读顺序打乱，独立解析导航并在 MuPDF 解析目标页，核对标题、三章顺序、中文、锚点、240 像素插图、标题颜色和嵌入 Consolas。首章在参考布局共 5 页，产品使用滚动。实际 WebView2 验证前后章、返回目录、相对链接、滚动、字体加载和脚本限制。[IDPF《白鲸》样书](https://idpf.github.io/epub3-samples/30/samples.html)共 144 个阅读项，编号 001～135 章节全部解码，第一章位于第 7 项，浏览器验证从目录进入该章及跳转第二章。仅对照内容和目的地，未要求排版逐像素相同。
- 缺少 OPF、坏 ZIP、重复与越界路径、CRC、DTD、加密标记、项数、压缩比及单项和总量超限样本按预期失败。外链和脚本被移除，保留正文。两本同路径资源并发读取互不串书。两个 13 MiB 资源验证命中、淘汰及相同 ID 重读。在真实 DLL 的解压轮询处控制时序，关闭会话后任务取消、引用释放、队列排空。正常关闭后测试配置目录已回收，不保证系统无缓存或无外联。
- Release x64、x86、ARM64 均 0 警告、0 错误，本地核对三个发布 ZIP。x64、x86 真实 GUI 打开并滚动合成书，x64 另验《白鲸》与错误提示。ARM64 仅编译和包检查。管理员策略使用令牌模拟，未运行远程 CI。

#### P4.5　Shell 流式预览

- 接入系统预览入口、进程外激活、STA 容器和只读流。先用镜像中的真实 RTF 验证 Windows RTF Previewer，覆盖默认关联被 Word 接管时的手动选择。按实际可用处理器补测其他格式。
- 验证真实内容、窗口缩放、焦点、键盘、切换、关闭、处理器异常和退出。对仅路径、无处理器、权限拒绝及失效来源给出明确诊断，无隐式文件提取。

**P4.5 验收（2026-12-21）**　[复现步骤](tests/plugin/README.md#p45-shell-stream-preview)。Windows 普通权限，独立目录中只放 FsRover.exe。以下为 x64 产品窗口，RTF 手选和切换另在 x86 产品窗口复测。

| 格式与处理器 | CLSID | 版本 | 产品结果 |
|---|---|---|---|
| RTF 手选 Windows RTF Previewer | {A42C2CCB-67D3-46FA-ABE6-7D2F3488C7A3} | shell32 10.0.26100.10248 | prevhost.exe 中 RichEdit 显示两份流内容 |
| 默认 RTF、DOCX 的 Word | {84F66100-FF7C-4FB4-B0C0-02CD7FB668FE} | 16.0.17932.21222 | 仅路径 |
| XLSX 的 Excel | {00020827-0000-0000-C000-000000000046} | 16.0.17932.21222 | 仅路径 |
| PPTX 的 PowerPoint | {65235197-874B-4A07-BDC5-E65EA825B718} | 16.0.17932.21222 | 仅路径 |
| PDF 的 Microsoft PDF Previewer | {3A84F9C2-6164-485C-A7D9-4B27F8AC009E} | 159.0.4402.72 | 仅路径 |

- TAR 内 .NET 授权文档 eula.rtf 的标题、列表和正文可见，逻辑读取 13,581 字节。点击聚焦、Page Down、调整窗口后重排、关闭后切换至 36 字节的合成 RTF 均通过。模拟设备移除得到 0x80030102，重新打开后从主窗口退出，进程退出码为 0。
- 仅路径各项只做激活及接口查询，流接口均返回 0x80004002，确认支持文件接口后停止，未传递路径或文件内容。无关联返回 0x80070483。本机 TXT 关联的用户级 PowerToys Monaco 未通过机器注册策略，提示 0x80070005。未更改默认关联。
- x64 混合测试的重定向 TEMP 留下 Excel 和 PowerPoint 的 4 个诊断日志共 50,042 字节，未匹配到样本完整原文或成员名。x86 仅 RTF 测试的重定向 TEMP 为空。检查不覆盖全部系统代理、其他缓存或网络活动。
- 替身验证取消、确认后候选变化、拒绝激活、初始化和渲染失败、RPC 断连、模拟心跳超时、正常卸载及迟到读取拒绝。未终止真实处理器。Release x64、x86、ARM64 构建通过，ARM64 仅编译，提权限制用令牌模拟验证。

#### P4.6　复用已有只读挂载（可选）

- 分别验证 Dokan、WinFsp 下的实际 Office 文档和 PDF。记录进程可见性、文件锁、写入拒绝、卸载协商、处理器关闭后解锁及同盘符复用。未挂载、挂载功能关闭或视图不一致时，保留流式入口，禁止误开其他文件。
- 按处理器、版本、格式和挂载后端记录实际显示结果。某项未通过时只停用该组合，不把接口探测计为路径预览成功。

**P4.6 验收（2026-12-22）**　[复现步骤](tests/plugin/README.md#p46-mounted-file-preview)。Windows x64 普通权限，使用 P4.0 生成的真实格式样本封装为 TAR。下表为生产对话框与真实进程外处理器的窗口检查，CLSID 与 P4.5 表相同。

| 格式 | 处理器及版本 | WinFsp 2.1.25156 | Dokan 2.3.1.1000 |
|---|---|---|---|
| DOCX | Word 16.0.17932.21222 | 标题及横线可见 | 标题及横线可见 |
| XLSX | Excel 16.0.17932.21222 | A1 文字可见 | A1 文字可见 |
| PPTX | PowerPoint 16.0.17932.21222 | 幻灯片文字可见 | 幻灯片文字可见 |
| PDF | Microsoft PDF Previewer 159.0.4402.72 | 蓝色 ONE 页，页码 1/2 | 蓝色 ONE 页，页码 1/2 |
| RTF | 默认 Word 16.0.17932.21222 | 正文可见 | 正文可见 |

- Office 各自的 EXE 和 PDF 的 prevhost.exe / WebView2 均有可见子窗口。早期采样出现过一次 Word RTF 白屏，另一次重复 DOCX 截图未通过可见性检查。验证程序改为稍后调整窗口并等待非空画面。两个后端的未授权取消只激活一次，确认后均重新激活。独占读在持有句柄时返回 32，关闭后可立即成功。没有预览句柄时，申请写权限分别返回 5 和 19。预览期间卸载 DOCX 触发 0x80030102，释放后同一盘符可挂载另一镜像，旧实例通知失效。
- 独立目录只放 FsRover.exe，完整 GUI 在两个后端验证 DOCX、PDF、手选 Windows RTF Previewer 流式显示、未挂载诊断、取消、预览中卸载和同盘符重新挂载。未初始化挂载管理器、代次或编码变化、不同设备、链接及歧义路径均未交出路径。
- Release x64、x86、ARM64 构建通过，x86、ARM64 仅编译。x64 另验证分别关闭内嵌 Dokan、管理功能及同时关闭时的 GUI 构建。处理器与驱动结论仅限上述本机版本及样本。未验证跨用户会话、物理拔盘、真实提权、全机无缓存或无网络访问。

### P5　设备诊断 DeviceTool（SMART 与 SSD Flash ID）

**状态**　P5.0 已完成独立构建与离线验证，P5.1 已接入 Windows 宿主和独立 Linux 验证程序。P5.2 已接入直连协议，P5.3 已完成桥接离线审核与异常处理。P5.4 已默认随 Windows 管理功能构建 SMART 包，可用 `/p:FSROVER_BUNDLE_SMART=0` 单独关闭。实盘验证范围与旧版字段覆盖尚未达到移除条件。P5.0～P5.4 用同一份 SMART 插件源码服务 Windows 和 Linux，P5.5 已完成 Flash ID 离线解析，P5.6 已接入独立包并限制为标准识别，P5.7 留待逐项审核厂商命令。P5 交付 Windows GUI 的设备诊断、可独立构建的 Linux 插件及验证程序。GTK 和 CLI 的产品入口留给 P6。迁移期间保留 [现有 Windows 对话框](FsRover/smartdlg.cpp) 和可选 libcdi 作对照，不为 libcdi 另写插件，不在新查询失败时自动调用旧实现。

#### SMART 构建与依赖

- 在 `plugins/smart/` 下，`plugin.cpp` 负责 ABI、库初始化与清理，`device.cpp` 负责平台定位与只读访问，`ata.cpp`、`nvme.cpp`、`scsi.cpp` 负责协议查询，`report.cpp` 将结果转换为第 4.3 节的报告。MSBuild 与 CMake 共用查询和报告源码。
- 在 `plugins/smart/third_party/smartmontools/` 用 Git 子模块固定原版上游提交。首次构建独立插件或更新依赖后，在仓库根目录执行 `git submodule update --init -- plugins/smart/third_party/smartmontools`。主仓库维护 [平台配置](plugins/smart/config/)、[补丁](plugins/smart/patches/)和[升级说明](plugins/smart/README.rover.md)。MSBuild 与 CMake 共用 [prepare.py](plugins/smart/prepare.py)，检查提交后只在构建目录的副本上应用补丁。子模块初始化后可离线构建，无需 `ref/` 或系统安装的 smartmontools。
- 参考树为 [8.0 开发版](https://github.com/smartmontools/smartmontools/blob/main/doc/CHANGELOG.md)，`libsmartmon` 的 C++ 接口仍在演进。按 `lib/Makefile.am`、`src/os_win32/vc17/libsmartmon.vcxproj` 和 `src/examples/lsdisk.cpp` 核对各平台依赖。将库静态链接入 `smart.dll` 或 `smart.so`，Linux 使用位置无关代码。只导出 `rover_plugin_init`，异常在插件内转换为 `rp_status`，不跨模块传递 C++ 对象或释放对方分配的内存。宿主不链接该库，运行时不启动 `smartctl` 或 `smartd`。
- 首版仅用随插件编译的硬盘数据库。核对 `lib/knowndrives.cpp` 的初始化路径，确保内置条目实际生效，且不会从程序目录、系统目录或用户配置加载外部覆盖项。数据库更新随源码版本一起审核、构建和发布。
- 包目录为 `plugins/smart/`，包含 `plugin.json` 与当前架构的模块。拟用 `org.fsrover.smart/health`，清单声明 `kind = device_tool`、`device_kinds = ["physical"]`，模块声明 `RP_CAP_DEVICE_TOOL`，处理器的 `probe = NULL`。总线提示只用于筛选。Windows 将清单与 DLL 纳入第 3.3 节的随包摘要及加载检查，管理功能关闭时不注册、不打包。

#### 目标设备与执行顺序

1. 宿主从设备树的已选整盘建立快照，绑定会话身份、设备代次、定位信息和任务 ID。按第 4.5 节过滤对象与权限，直访包须经单独批准并由用户启用。发现、右键菜单、初始化和枚举均不访问设备。检查权限失败、无宿主盘或禁用插件时不加载新模块。
2. 用户选择“诊断 → SMART”或刷新后，宿主复核选择与权限，在该模块的串行队列上调用 `run`。插件通过 `get_info` 取得本次借用信息，按下表打开唯一目标，核对实际打开的设备再查询。库的全局状态和输出钩子归模块工作线程管理。无需 GRUB 流或挂载回调，提取期间仍可打开和刷新。
3. `RP_DIAG_OPEN` 与 `RP_DIAG_REFRESH` 各生成一份新快照。每次只打开指定设备，结束时关闭，无全盘扫描或跨任务设备句柄缓存。同一窗口有在途请求时禁用重复刷新。命令间及提交前检查取消，关闭窗口使通知失效。退出时先停止接受新任务，等待在途调用返回再销毁模块，不承诺中断驱动正在执行的单次 I/O。
4. 宿主在查询前后核对设备身份、代次，发布时再检查窗口与任务。拔出、同号替换或无法确认仍是原设备时返回 `RP_E_GONE`，作废旧报告并要求重新选择。普通刷新失败只在身份仍有效时保留标注采集时间的上次报告。借用的 `device/job/report` 和字符串均不得跨调用保存。

| 平台 | 定位与复核 |
|---|---|
| Windows | 仅接受宿主确认的整块 `windisk`。将 `physical_number = N` 直接映射到 `\\.\PhysicalDriveN`，与 smartmontools 的 `/dev/pdN` 对应。结合系统设备实例、打开目标及宿主代次复核，不能只比较盘号、型号或容量。旧路径按 `CDI_INT_DISK_ID` 对照，不能拿扫描下标匹配 |
| Linux | 由宿主从选中的整盘块设备确定主次设备号，结合 sysfs 设备关系和代次确认身份。插件解析对应设备节点并对已打开对象核对 `st_rdev`。NVMe 还要核对命名空间与控制器的归属，标明健康日志的实际作用域。节点复用或映射歧义时停止查询 |

Linux 包声明最低 ABI 1.2。使用定位信息前须检查协商版本、`struct_size >= RP_END(rp_device_info, disk_sequence)`、`locator_flags & RP_LOC_BLOCK` 和非零 `disk_sequence`。主次设备号可复用，因此同时传递内核 `diskseq`，打开后用 `fstat` 和 `BLKGETDISKSEQ` 复核。缺少定位能力返回 `RP_E_UNSUPPORTED`，已选设备与映射不符返回 `RP_E_GONE`。不得复用 `physical_number`、解析 `identity` 或接受用户任意路径。Windows 继续使用已有前缀。P6 沿用验证后的约定。

#### SMART 只读命令与报告

仅允许为当前设备读取身份和健康数据。审核范围从设备类型识别、打开、桥接透传一直到关闭，包含自动探测、数据库预设与失败重试。不接受调用者传入的设备类型串、命令行参数或任意 IOCTL。禁止启停 SMART、启动自检、清除日志、更改配置和更新固件。拒绝未审核的桥接协议及 RAID 成员探测。例如参考树 `lib/dev_jmb39x_raid.cpp` 的打开流程会写唤醒扇区，必须在打开前排除。遇到未知桥接返回不支持，不逐个尝试透传协议。宿主的 `RP_QUERY_NVME_HEALTH` 服务另行验收。Flash ID 的命令准入见 P5.6～P5.7，SMART 查询不得调用这些厂商命令。

| 报告 | 允许的查询与解释 |
|---|---|
| 设备概要 | 读取设备标识，显示型号、固件、容量、接口及可获得的序列号。区分宿主总线和内部协议，日志及验证材料默认省略序列号 |
| ATA / SATA | 读取 Identify、SMART 返回状态、属性和阈值。按数据库匹配型号与固件，列出 ID、名称、当前值、最差值、阈值、属性状态和原始值。温度、通电时间、读写量与寿命仅在单位和含义可靠时换算 |
| NVMe | 读取 Identify 和 SMART / Health Information 日志。分别呈现 Critical Warning、温度、可用备用空间及阈值、Percentage Used、读写量和介质错误。超过 64 位的计数用 `RP_TEXT` 提交完整十进制串，保留原始字节，明确控制器与命名空间范围 |
| SCSI / SAS | 读取标准 Inquiry、容量及支持的只读日志页，展示可用的异常信息、温度和错误计数。未提供的 ATA 属性或寿命字段留空 |

- 分开显示设备自报健康、属性是否超过阈值、温度告警和寿命指标。未知值明确标识，不按零或健康处理，不将 `Percentage Used` 直接当作 CDI 健康评级。未知厂商属性保留 ID 和原始字节。十进制与十六进制来自同一次读取，按明确的字节序生成两列，GUI 仅切换列可见性。复合原始值保留格式说明，禁用文件偏移跳转。
- 设备报告故障属于有效结果，用 `severity` 标记。可选字段缺失时标明缺项及原因。仅取得身份、没有可用健康数据时，按原因返回 `RP_E_UNSUPPORTED`、`RP_E_DENIED`、`RP_E_IO` 或 `RP_E_CORRUPT`。取消返回 `RP_E_CANCELLED`。报告写入失败沿用第 4.3 节的整份丢弃规则。

#### P5.0　固定依赖与独立构建

- 按上述布局裁剪源码，复核各文件许可和再分发材料。核对上游 `make config-vc` 生成的配置头与平台差异，适配 v145、静态 CRT 和 Linux CMake。先以最小插件和独立调用程序验证初始化、注册及退出。
- Windows x64、x86、ARM64 的 Release 构建须零警告、零错误。连同 Linux x64 Release 分别检查构建产物、导出、动态依赖和模块大小。确认符合第 3.3 节的包限制，宿主没有新增必需依赖。在可运行架构验证内置数据库的已知型号匹配、未知型号回退和外部覆盖项不生效。区分仅编译与实际加载结果。

**P5.0 验证记录（2026-12-22）**　[构建和复现步骤](tests/plugin/smart/README.md)及[源码清单、配置与许可](plugins/smart/README.rover.md)。固定 smartmontools `2c2bd31b8380`，内置数据库 `8.0/6381`。独立输出到 Windows `build/<平台>/p50/plugins/smart/` 和 Linux `build/p50/linux-build/plugins/smart/`。尚未加入产品加载和发布流程，`run` 返回 `RP_E_UNSUPPORTED`，不枚举或打开设备。

| Release 目标 | 模块字节数 | 实际验证范围 |
|---|---:|---|
| Windows x64 | 678,912 | DLL 加载、注册、退出、卸载及离线数据库 |
| Windows x86 | 576,512 | 在 x64 Windows 上运行 x86 检查程序和 DLL，同上 |
| Windows ARM64 | 681,472 | 交叉编译与静态包检查，未运行 |
| Linux x64 | 713,496 | WSL Ubuntu 加载 SO，CTest 2/2、离线数据库与系统调用跟踪 |

- Windows 独立工程和产品解决方案三架构各 0 警告、0 错误。四个包均只有清单与当前架构模块，模块仅导出 `rover_plugin_init`，均低于 16 MiB。Windows 模块直接依赖系统 DLL，Linux 模块直接依赖 libstdc++、libgcc_s、libc。产品宿主均未新增 SMART 必需依赖。
- 可运行目标用独立 SDK 调用程序验证 1.0/1.1 协商、短结构拒绝及重复加载和卸载。另用相同静态库验证合成 Samsung SSD 870 EVO 1TB、未知型号、全表正则与预设。无覆盖、有效覆盖、损坏覆盖三组均通过。Linux 跟踪未观察到外部数据库访问或设备查询。未验证实盘、设备授权、GUI、发布 ZIP 或远程 CI。

**子模块迁移复验**　改用原版子模块与三份本地补丁后，上表四个模块大小不变。Windows 三架构独立工程重新构建通过，x64、x86 与 Linux x64 重跑注册、数据库和覆盖检查。独立目录通过 GitHub 初始化固定提交后，Windows x64 和 Linux x64 也可构建和运行。缺子模块、版本不符或补丁冲突时停止构建。两套 CI 构建任务已配置子模块检出与独立检查，未改发布包清单，未运行远程 CI。

#### P5.1　DeviceTool 宿主与设备身份

- Windows 接入清单、授权、设备树菜单、模块队列、报告窗口和刷新。用测试处理器验证整盘筛选、借用期、重复刷新、取消、关闭、退出及过期通知。确认切换选择、设备移除、盘号复用后旧结果不能发布到新对象。
- 用 Linux 独立宿主验证定位方案、同名节点替换、命名空间映射以及缺少定位能力时的返回值。若扩展 SDK，核对结构长度、字段偏移及新旧宿主与插件交叉加载。记录验证边界，不将独立程序计为 GTK 或 CLI 验收。

**P5.1 实现与验证（2026-12-22）**　[复现步骤](tests/plugin/smart/README.md)及[设备服务](FsRover/plugindevice.cpp)。

- P5.1 验收时 Windows 默认构建可不初始化子模块。P5.4 起默认启用 `/p:FSROVER_BUNDLE_SMART=1`，管理功能开启的构建生成 SMART 包并将两个文件的 SHA-256 写入宿主。需管理员令牌、宿主盘模式、可信随包摘要、会话启用和单独直访批准。发现和菜单不打开设备，原有 libcdi 入口保留。管理功能关闭时不构建或注册该包。
- 设备树只从整盘 `windisk hdN` 记录 DOS 对象映射和代次。用户发起查询后，模块线程打开指定目标核对盘号、GUID、对象映射、设备类型和总线。RAID、虚拟盘、存储空间和未知总线在加载模块前拒绝。每次调用独立借用 `device/job/report`，设备报告拒绝 `RP_RANGE`。刷新时保留上次成功报告的时间，身份失效则关闭窗口。宿主设备查询服务暂不提供协议命令。
- Windows x64、x86、ARM64 默认 Release 和独立 SMART 工程均 0 警告、0 错误。x64 额外验证随包开关及管理功能关闭。x64 测试程序使用真实插件管理及报告对话框与[测试 DLL](tests/plugin/smart/device_fixture.cpp)，模拟令牌和存储元数据，验证两次授权、菜单派发、过期借用、刷新去重、失败保留、取消、关闭、切换、移除、同号替换及退出卸载。另通过 Inspector、随包信任和 Viewer 回归。x86 独立模块运行通过，ARM64 仅构建与静态检查。
- [Linux x64 独立宿主](tests/plugin/smart/device_host.cpp) CTest 3/3。新宿主加载 P5.0 模块，旧版本宿主被新模块拒绝。模拟 sysfs 树覆盖缺少定位字段、同名和同号复用、分区、命名空间与控制器错配。WSL 虚拟盘另验证 sysfs 和 `O_PATH` 的 `st_rdev`，普通用户只读打开返回 `RP_E_DENIED`。未验证真实提权、物理拔插、实盘协议、真实提取并发、GTK、CLI 或远程 CI。
- `rp_device_info` 的 `physical_number / locator_flags / block_major / block_minor / disk_sequence` 偏移在 Windows x64、ARM64 和 Linux x64 为 48/52/56/60/64，大小 72。Windows x86 为 40/44/48/52/56，大小 64。Windows 仅返回至 `physical_number` 的 1.0 前缀。不可将旧版结构尾部的对齐填充解释为有效定位标志。

#### P5.2　协议查询与结构化报告

- 分别接入直连 ATA、NVMe、SCSI 查询。用已知回包覆盖正常、告警、阈值缺失、厂商未知、超大计数、短响应和错误状态。记录命令序列，确认只查询选中目标，切换进制不新增 I/O。
- 在 Windows GUI 打开和刷新实际设备，与同版本 `smartctl` 的只读查询逐项核对原始值、单位和告警。分别记录每种协议的真实设备覆盖，合成回包不能代替实盘。提取期间验证菜单、刷新和取消，检查提取结果未受影响。

**P5.2 实现与验证（2026-12-22）**　[只读命令清单](plugins/smart/README.rover.md)、[验证与实盘对照步骤](tests/plugin/smart/README.md)。

- [设备适配层](plugins/smart/device.cpp)仅对宿主选定的整盘发送固定命令，不调用通用探测、扫描或重试路径。Windows 在插件打开目标后由宿主再次核对设备实例。ATA 和 SCSI 透传要求读写访问掩码，只发送数据输入或不传输数据的状态命令。Linux 复核设备号、diskseq 和 NVMe 归属。查询之间检查取消，不能保证中断已进入驱动的调用。
- [ATA](plugins/smart/ata.cpp) 用 libsmartmon 的内置预设、属性解码及阈值规则。[NVMe](plugins/smart/nvme.cpp) 显示控制器健康日志，保留十个 128 位计数和每读写单位 512,000 字节的说明。[SCSI](plugins/smart/scsi.cpp) 只读取设备声明支持的指定日志页。[报告窗口](FsRover/pluginreport.cpp)在同一快照切换十进制与十六进制，模拟设备测试确认切换未增加任务或打开次数。
- Windows x64 提权集成测试使用 Release 宿主代码、实际菜单、报告对话框及随包 DLL。测试程序提供两个已知整盘项及会话授权，未通过主窗口枚举设备。提取 TAR 期间分别打开、切换进制、刷新、取消下一次刷新并关闭。2,048 个文件共 8 MiB 逐字节相符。未测试中断驱动内阻塞命令。
- 使用同一上游提交构建的 `smartctl pre-8.0-667` 在测试前后只读采样，两块盘的两份快照均通过[对照](tests/plugin/smart/compare.py)。SATA hd4 的 30 条属性、阈值状态、解码、原始值和 40 °C 温度一致。NVMe hd7 的十个计数、单位、告警、备用空间与寿命字段一致。两份报告均为 27 °C，对照采样为 27 °C 和 28 °C。
- Windows x64、x86、ARM64 启用随包选项的 Release 解决方案和独立检查工程均为 0 警告、0 错误。x64、x86 和 WSL Linux x64 运行了加载、数据库和[协议回放](tests/plugin/smart/protocols.cpp)，Linux CTest 3/3。ARM64 仅交叉编译和静态包检查。没有直连 SCSI/SAS 实盘，该协议仅验证已知回包。未在 Linux 实盘查询，未验证桥接、物理拔插、发布 ZIP 或远程 CI。

#### P5.3　桥接与异常路径

- 按桥接芯片、固件、下游协议逐项审核 USB SAT 和 USB NVMe，保留准入依据及命令记录。验证未批准的桥接、写扇区型协议和不明确的映射在发出相关命令前被拒绝。分别记录实盘拔出、模拟拔出、盘号复用、权限变化、阻塞读取后退出的结果。
- 覆盖普通权限、权限查询失败、无宿主盘、管理功能关闭、`--no-plugins`、包未启用、清单或 DLL 被替换、模块缺失和导出残缺。验证不自动提权、不回退扫描，文件浏览及其他允许的插件仍可用。

**P5.3 实现与验证（2026-12-22）**　[桥接型号、修订与命令记录](plugins/smart/bridges.md)及[复现步骤](tests/plugin/smart/README.md)。本次按用户确认的范围进行源码审核、离线回放和模拟拔出。没有可用的 USB 硬盘盒，实盘准入清单为空。

- 固定上游 `2c2bd31b8380`。核对 JMS539、RTL9201、ASM1352R 的 SATA 路径及 ASM2362、RTL9210、JMS581/583 的 NVMe 或双协议路径。USB 的 bcdDevice 不能单独证明固件和下游协议。`04e8:61fd` 和 `152d:0583` 在缺少修订信息时各有两种匹配。错误路由可能导致设备断开或 ATA 硬复位。JMB39x 打开时写四个唤醒扇区，排除整个路径。
- [离线回放](tests/plugin/smart/bridges.cpp)让上游转换器向内存 SCSI 目标发送 SAT-16 四条、ASMedia E6 和 Realtek E4 各两条命令，逐字节核对 CDB、方向、长度及无额外命令。生产模块不使用这些 USB 转换器。Windows 宿主在加载 DLL 前拒绝 USB、RAID 和总线冲突，SCSI/SAS 在宿主和插件打开的句柄上分别复核适配器。Linux 校验 sysfs 上级路径，拒绝 USB/UAS 和不明确的映射。仅凭系统描述符不能排除隐藏实际传输层的控制器。
- Windows x64 用真实管理器、菜单和报告窗口配合测试 DLL 与模拟系统响应。模拟移除使旧代次失效，同号换盘因实例 GUID 改变而丢弃结果。访问被拒绝、权限撤销或一次令牌查询失败都会停止查询。退出时等待模拟阻塞读取返回，再转发关闭消息并卸载。未执行物理拔插或验证内核驱动的阻塞时长。
- 普通权限、无宿主盘、未启用及关闭管理功能分别验证了 SMART 不可用和 Entropy 可用。令牌查询失败、`--no-plugins` 下插件不可用，仍能浏览文件。清单和 DLL 篡改、批准前替换、缺 DLL 及已固定摘要但缺 `rover_plugin_init` 的模块均被拒绝，逐项复验 TAR 列表、内容和 Entropy。测试没有触发提权或扫描其他盘。
- Windows x64、x86、ARM64 的显式随包 Release 解决方案、独立检查工程及 x64 关闭管理功能的解决方案均 0 警告、0 错误。Windows x64/x86、WSL Linux x64 实际加载并回放，ARM64 仅编译与静态包检查。Linux CTest 3/3，三个离线程序的系统调用跟踪中均无设备节点打开或 ioctl。未修改默认发布配置或 libcdi。

#### P5.4　同盘对照、发布与移除 libcdi

- 同机同盘依次记录旧对话框、SMART 插件和 `smartctl` 结果。按 SATA、NVMe、USB 桥区分已覆盖型号与限制，SCSI/SAS 在旧实现无数据时单列。核对型号、容量、温度、属性状态、原始值、寿命与健康差异，区分计数变化、解释规则和读取缺失。`smartctl` 与插件共享上游代码，另用 libcdi 或独立解码核对关键字段。分别测首次打开至报告可见、单盘刷新耗时和访问设备数。
- 同步 [MSBuild](FsRover/FsRover.vcxproj)、[发布工作流](.github/workflows/msbuild.yml)、测试说明、README、GUI 帮助及第三方声明。验证 Windows 三架构默认构建和管理功能、内嵌 Dokan 分别关闭及同时关闭的组合。检查输出目录和解压后的发布 ZIP，包含两个主程序、适用的插件及许可材料，随包摘要一致。迁移期保留现有可选 `libcdi.dll`（x64）、`libcdix86.dll`（x86）、`libcdiaa64.dll`（ARM64）及其禁用清理规则，缺库不影响新插件。
- 仅在原支持范围的实盘对照通过、关键字段差异已解释、只读和身份检查通过、发布包可用后移除旧入口、绑定、预编译 DLL 及复制规则。若有功能退化或验证缺口，保留旧入口并列出待补项。移除后复查干净构建与增量构建、ZIP 无旧 DLL，禁用或缺少 SMART 插件时基础浏览仍可用。

**P5.4 实施与验收（2026-12-22）**

- Windows 默认构建固定插件清单与 DLL 摘要，仍须逐会话启用及直访批准。关闭管理功能同时排除 SMART 与 libcdi。单独关闭 SMART 随包构建不影响旧入口。两项任一关闭即可跳过子模块。管理功能打开但旧 DLL 缺失时清理旧副本，新插件独立可用。
- [发布脚本](scripts/package_windows.py)按构建清单校验目录、文件名、架构和摘要，单独分发 `licenses/smartmontools/`，解压复核每个文件。[验证步骤](tests/plugin/smart/README.md)覆盖三架构和两个原有开关的四种组合。另测 x86 缺少 libcdi、单独关闭 SMART 及恢复默认。
- 实盘使用 Windows x64、实际插件与报告窗口、同版本 smartctl 前后采样，另取回包由 Python 独立解码。旧对话框用 9.9.5 参考源码离线回放，保留属性和健康解释，替换扫描与 I/O。原版可能枚举未授权目标并在失败后尝试启用 SMART，未在实盘执行。

| 直连实盘 | 打开至报告可见 / 刷新 | 核对结果与差异 |
|---|---|---|
| hd4 Netac SSD 512GB，U0330A0 | 85.20 / 112.83 ms | 512110190592 字节，40°C，SMART 通过。30 项当前值、最差值、阈值、状态和六字节原始值一致。旧版按厂商规则显示 A9 寿命 100%，F2/F1 按 32 MiB 单位折算读写量。当前数据库未匹配该型号，保留原值，不推断剩余寿命。 |
| hd7 kimtigo SSD 1TB，SN14320 | 80.29 / 45.94 ms | 1024209543168 字节，告警 0、备用空间 100%、阈值 1%、已用 0%，10 项计数一致。旧版按 100 减已用量显示寿命，另列温度时长、两个传感器与热管理共 8 项。实盘打开和刷新为 33、35°C，smartctl 前后均 34°C，严格温度检查未通过。同一份 307 K 回包在两套解码器和独立检查中均为 34°C。不同时间的采样不能证明偏差原因。 |

每次打开或刷新仅以所选 1 块盘为目标，身份复核可多次打开同一设备。计时为提取期间的一次窗口观测，包含轮询和界面更新。旧对话框回放访问 0 块实盘，无法据此比较全盘扫描与单盘查询的性能。

**P5.4 直连实盘补验（2026-12-24）**

- [多盘对照工具](tests/plugin/smart/README.md#windows-x64-multi-disk-comparison)按显式清单复核设备身份。Windows x64 分别对 4 块 SATA 和 6 块 NVMe 运行 CliRover、实际报告窗口和 smartctl 前后采样。每盘打开、进制切换、刷新及取消下一次刷新通过。旧版仅在普通权限下回放独立采集的同一组数据。Windows x64、x86 与 Linux x64 离线报告一致。
- [NVMe 报告](plugins/smart/nvme.cpp)从原有日志 02 补充原始 Kelvin、最多 8 个保留槽号的传感器、警告和临界温度累计分钟数、两级热管理次数和秒数、GiB 读写量。保留 128 位计数。kimtigo 复测两次 GUI 和 CLI 均为 307 K（34°C），落在前后 34、33°C 之间，独立回包为 306 K（33°C）。此前两次温差原因未确定。
- 4 块 SATA 共 94 行属性。SkyHawk 分开核对六字节原值和使用第七字节的复合解码。ST9500325AS 的 ATA 总状态通过，05 当前值 95、阈值 36、原值 112。libcdi 另按机械盘重映射计数标为注意。现有插件显示归一化阈值状态，尚未提供相同的附加提醒。

**P5.4 附加告警和寿命估算（2026-12-24）**

- [判定范围与依据](plugins/smart/README.rover.md#health-interpretation)参考 CrystalDiskInfo 9.9.5。对明确报告转速的 ATA 盘，05/C5/C6 低 16 位计数达到 1 时在摘要和属性行提示，低四字节全 FF 除外。保留设备自报结果和归一化阈值状态。Netac 指定型号、固件和布局取 A9 低字节；限定的 Samsung 和 Crucial/Micron 系列取 B1、CA 当前值。NVMe 显示扣除已用量的剩余估算。估算不超过 10% 时提醒。
- Windows x64 重新验证四盘。ST9500325AS 的 05 原值 112 在 CLI 和窗口均为警告，SkyHawk 无误报，Netac 为 100%，SN770 为 98%。此前十盘的回包均经新解码器回放。Samsung 和 Crucial/Micron SATA 规则只经合成验证。SN770 传感器 1 的实盘读数 60°C 超出 smartctl 前后均为 59°C 的区间，严格对照仍返回失败。同页回放一致，原因未定。

**移除条件未满足，继续保留旧入口。** 待补受控环境下原版扫描的目标数与耗时、温度采样差异、更多厂商寿命解释、USB 桥接与物理拔出、SCSI/SAS 实机，以及原有 RAID 成员的覆盖评估。当前不自动回退，不开放桥接或 RAID。旧版移除后才适用的清理检查尚未执行。

#### P5.5　SSD Flash ID 离线解码与差分验证

**目标**　先用 C++20 从已保存的元数据和回包生成结构化报告。本阶段不打开设备，可与 P5.0～P5.4 并行。P5.6 依赖 P5.1 的宿主与身份契约，P5.7 按主控逐项验收。Flash ID 的进度和设备覆盖不影响 SMART 发布及 libcdi 的移除。

- **来源与构建**　在 `plugins/flashid/` 移植 [DeSitterUniverse/ssd-flash-id](https://github.com/DeSitterUniverse/ssd-flash-id/tree/418812745c144897491e3e57c731cc0ac81dbe27)（本地只读参考 `ref/ssd-flash-id`，Cargo 版本 0.2.2）。在 `README.rover.md` 记录提交、[原项目](https://github.com/pseudolabel/ssd-flash-id)、源文件对应关系、数据库版本和行为差异。核对两处版权声明，保留 MIT 许可及署名。正常构建和运行均不依赖 Rust、Cargo、参考树或外部命令行程序。
- **模块边界**　`detect.cpp` 仅从标准 Identify 的厂商标识、型号和固件等信息产生候选主控及依据。多个候选、型号子串或单一固件前缀均不足以授权厂商命令。`controllers/` 按已知布局解析回包，显式校验长度、偏移、步长、签名和 Bank 上限。解析器只接收只读字节范围，无权发起 I/O。`nand_db.cpp` 用常量表移植 `src/nand_db.rs` 的匹配顺序、掩码和厂商特例，`report.cpp` 负责第 4.3 节的报告。
- **报告语义**　概要列出型号、固件、主控、识别依据和有效 Bank 数。逐行保留原 Bank 编号、原始 ID（`RP_BYTES`）、厂商、颗粒类型、工艺或层数、页大小和匹配依据。区分设备返回值、数据库匹配、规则推断和未知。全零或全 FF 空槽跳过，后续编号不前移。保留实际长度，例如 Innogrit 的 6 字节 ID 不把补齐的两个零当作实测值。混用颗粒逐行显示，不从首行推断整盘配置。只有一条内嵌 ID 且无槽号时标为“未提供 Bank”，不推断颗粒总数。

**验收**　在 `tests/plugin/flashid/` 保存脱敏样本、来源、预期字段及复现说明。用同一组字节分别运行参考 Rust 的纯解析逻辑与 C++ 实现，核对每个字段和 Bank 顺序，记录刻意保留的差异。覆盖已知及未知厂商、相似前缀、冲突线索、6/8 字节 ID、空槽、混合颗粒、截断回包及错误布局。另用人工标注样本核对原始偏移与长度。离线一致性只验证解码，不证明命令只读或设备兼容。

**P5.5 实施与验收（2026-12-22）**

- [独立 C++20 静态库](plugins/flashid/CMakeLists.txt)只接收保存的元数据及指定布局的回包。支持 18 个离线布局，覆盖参考树 13 个控制器源文件。标准 Identify 解析不返回序列号，候选识别保留冲突依据，不选择回包布局。报告经 `rp_report_api` 输出，保留每条 ID 的实际宽度、原槽号及回包偏移。来源、MIT 许可、常量表版本及与参考实现的差异见[移植记录](plugins/flashid/README.rover.md)。
- [离线验证](tests/plugin/flashid/README.md)使用人工标注的合成回包。34 组报告、82 组无效或空输入、2,184 组 NAND 向量通过。固定 Rust 版本在内存传输上核对元数据候选、Bank 顺序和数据库字段。另核对 2 份合成及 P5.4 已脱敏的 2 份实盘 Identify。后两份仅验标准身份，不作为实盘 NAND ID。
- Windows x64、x86 与 WSL Linux x64 的独立 Release 测试均通过，报告输出及数据库字段一致。ARM64 仅交叉编译。Linux ASan/UBSan 通过。未构建或发布 Flash ID 动态库，未接入 GUI、发送设备命令或验证任何主控的实盘兼容性。

#### P5.6　独立 Flash ID 插件、同盘互斥与标准识别

- **包与入口**　使用 `org.fsrover.flashid/identify`，包内仅放 `plugin.json` 和 `flashid.dll` 或 `flashid.so`。按 `device_tool` 注册物理盘处理器，声明 `RP_CAP_DEVICE_TOOL`，`probe = NULL`。与 SMART 分别打包、校验、授权和禁用。可共用身份复核、句柄管理与错误转换源码，不链接 SMART 模块或 libsmartmon。发现、启用、右键菜单、SMART 查询和刷新均不得触发 Flash ID。只有用户显式选择“诊断 → SSD Flash ID”或在其报告中刷新才发起查询。
- **同盘互斥**　宿主在派发 `run` 前，以已核实的物理设备身份统一协调 SMART、Flash ID 和迁移期仍可用的旧 SMART 入口。别名映射到同一设备，涉及控制器级命令的 NVMe 命名空间按共同控制器互斥。冲突立即返回 `RP_E_BUSY`，旧入口提示设备忙。旧 libcdi 首次全盘扫描期间与所有直访诊断互斥。不同设备仍遵守模块串行规则。仅在登记与释放任务时持调度锁，不持锁调用插件或等待 I/O。
- **生命周期**　沿用 P5.1 的权限、代次、取消和过期结果检查。任务取消或窗口关闭后，等实际调用返回、设备句柄关闭再释放占用，失败路径也须释放。每次刷新重新确认目标和适用范围。设备被拔出或替换时返回 `RP_E_GONE` 并撤销旧报告。互斥只约束本进程的诊断任务，不阻塞 GRUB 队列，也不保证外部进程独占。
- **传输层**　`transport/` 将 Windows SDK 的 ATA 透传与 NVMe 协议查询、Linux 的 SG_IO 与 NVMe ioctl 封装为插件内部的固定操作。首版只接受能唯一定位的直连 SATA 或 NVMe SSD。按平台核对目标、协议、状态、实际传输长度与返回区间，设置有限超时。拒绝 USB 桥、RAID/VMD、映射不明及权限不足的目标，不自动切换适配器或协议。SDK 不增加任意命令、路径或裸句柄接口。
- **首条可用路径**　本阶段只发送标准 Identify。对已确认采用该布局的 SATA 型号与固件，从 512 字节 ATA IDENTIFY DEVICE 原始数据的偏移 `0x127` 取 8 字节，不套用字符串字交换。不能仅凭首字节命中厂商表认定为 NAND ID。NVMe 标准识别只用于核实身份和候选主控。没有已确认的 ID 来源时返回 `RP_E_UNSUPPORTED`，不转入厂商探测。

**验收**　Windows x64、x86、ARM64 和 Linux x64 分别检查 Release 构建、导出与依赖。用模拟传输记录成功及拒绝路径的全部请求，确认无厂商命令。验证两个插件分别缺失或禁用、两个窗口同盘竞争、不同命名空间、旧扫描冲突、取消后迟到完成、盘号复用及异常退出。以实际 SATA 设备对照 Identify 原始字节与 GUI 报告。没有匹配实盘时只记录离线与模拟结果。Linux 独立宿主验证与 P6 前端验收分列。

**P5.6 实施与验收（2026-12-22）**　[操作范围与限制](plugins/flashid/README.rover.md)、[构建与复现](tests/plugin/flashid/README.md)。

- Windows 管理功能开启时用 `/p:FSROVER_BUNDLE_FLASHID=1` 生成独立包并固定清单和 DLL 摘要。默认值为 0。x64 单独关闭 SMART 时 Flash ID 仍可用，关闭管理功能时两包和对应摘要均移除。独立模块不依赖 SMART、libsmartmon 或 libcdi，SDK 未改。Windows 三架构随包 Release 均 0 警告、0 错误，逐一核对摘要和许可。
- [互斥登记](common/plugin/diagnostic.h)在模块队列外先占盘号，随后在后台核对设备 GUID 和 NVMe 适配器端口。无法定位端口时保守地与所有 NVMe 任务互斥。旧版首次扫描和无法核实直连定位的旧版更新占用全部诊断。取消、异常、关窗和退出不会提前释放在途调用。仅约束本进程。
- Windows x64 用模拟令牌、磁盘和 libcdi 回调驱动实际对话框。验证两包各自缺失、未启用、篡改拒绝、同盘同模块和跨模块竞争、同控制器不同命名空间、旧扫描及刷新冲突、取消后迟到完成、同号换盘、阻塞期间退出和卸载。正常入口仍是模态，双窗口由测试程序嵌套创建。合成 SATA 结果打开和刷新均显示 2C68044AA9010203、偏移 295，再换盘时关闭旧报告。
- Windows x64、x86、WSL Linux x64 独立 Release CTest 各 3/3。真实模块验证加载、ABI 与拒绝路径，另在测试模块替换系统调用并链接唯一合成型号。请求记录只见 ATA 0xEC 或 NVMe Identify Controller，拒绝歧义拓扑、USB、RAID/VMD、非 SSD、权限和身份不符。覆盖错误状态、短传输、返回区间、异常清理及 Windows NVMe 超时排空。ARM64 仅交叉编译和静态检查。四目标均只导出 `rover_plugin_init`。Linux 为独立宿主，未接入 GTK 或 CLI。
- 本机 Netac SSD 512GB / U0330A0 的 P5.4 脱敏 Identify 在 0x127 起 8 字节全零，三平台回放均返回 `RP_E_UNSUPPORTED`。参考实现没有可核实的型号与固件组合，[正式准入表](plugins/flashid/profiles.cpp)为空。当前无法在实盘提供 NAND ID。未发送实盘命令、验证真实提权或物理拔插，未执行 P5.7、发布或远程 CI。

#### P5.7　按主控审核厂商命令与实盘验收

**准入规则**　按主控型号、固件范围、直连拓扑、平台和驱动维护明确的允许清单。逐项记录识别证据、命令用途、数据方向、作用域、预期响应、命令次数上限、超时及副作用依据。只有唯一匹配且完整调用序列已通过只读审核时才能执行。禁用跨厂商试探、强制指定主控及未知固件回退。参考工具的 `--no-probe` 仍可能执行已选主控的厂商命令，不能作为只读保证。

| 候选路径 | 首版处理 |
|---|---|
| SMI NVMe、Innogrit NVMe | 优先审核单次诊断页读取。按已确认的主控和固件选择布局，核对主控标识、Bank 边界与回包长度。未知布局拒绝解析 |
| Phison NVMe | 先独立审核系统信息页及其签名。逐 Bank 请求另外审核和限次，信息页缺少 ID 时不自动扩大查询范围 |
| Realtek NVMe、Realtek SATA | 涉及解锁或前置设置命令，暂缓 |
| Maxio、Marvell、Tenafe NVMe | 包含写方向请求或多步握手，暂缓 |
| SandForce、JMicron/Maxio SATA | 涉及 SMART WRITE LOG、解锁或写方向命令，首版排除 |
| SMI、Yeestor SATA 特殊 LBA 序列 | 需另审触发条件与副作用，P5.6 的内嵌 ID 支持不授权这些操作 |

- **执行与失败**　Windows 核对 NVMe [命令支持及影响信息](https://learn.microsoft.com/windows/win32/api/nvme/ns-nvme-nvme_command_effects_data)。`CSUPP` 只表示支持。拒绝可能修改逻辑块、命名空间或控制器能力的命令，核对并发限制。要求独占且宿主无法保证时不执行。Linux 同样须有独立的只读依据。仅凭数据传入方向或命令成功不能确认无副作用。证据不足返回 `RP_E_UNSUPPORTED`。命令间检查取消与身份，拒绝、超时、短传输或签名冲突后停止，按原因报告权限、I/O 或数据错误，不换协议重试，不发布半份报告。
- **实盘验收**　先用回放检查命令序列和拒绝行为，再按已审核组合在对应实盘验证。逐项记录设备型号、固件、平台、驱动、拓扑、请求次数、耗时、脱敏回包及 Bank 对照。检查重复打开、刷新、同盘冲突和失败后正常读取。拒绝路径须证明未发送禁止命令。命令记录、厂商依据和实盘结果分别保留，不能用一次成功查询或抽样数据不变推断所有固件只读。
- **发布**　只发布通过对应平台实盘验收的组合。无合格厂商路径时保留已验证的标准识别范围。复查第 3.3 节的随包摘要、P5.4 的构建开关与 ZIP，确认管理功能关闭时不携带该包，缺包仍可独立使用 SMART。同步支持矩阵、已知限制、许可、帮助及验证记录。数据库或协议更新须重跑差分测试并复核受影响的准入项。

### P6　GTK 与 CLI

- 在 [CMake](CMakeLists.txt) 接入 Linux 插件宿主与共用代码，保持 GTK 可选。GtkRover 先适配结构化报告。Web 资源接口可另行评估 WebKitGTK，未提供对应容器时过滤处理器。Shell 预览限 Windows，分页位图按实际实现接入。CliRover、LinuxRover 提供 `--inspect <插件ID/处理器ID>` 与 `--json`，沿用现有输入路径语法。P5 的 SMART 与 SSD Flash ID 模块各自复用已验证的报告和身份检查，只有显式选择整块物理盘并满足对应模块的直访授权时才运行。仅显式检查命令加载模块，普通列目录和 FUSE 启动不触发插件。
- 对同一真实镜像及嵌套文件比较 Windows 与 Linux 的结构化数据、状态和偏移。CLI 成功返回 0，失败返回非零，诊断走 stderr，JSON 只在成功时写完整结果。分别验证 Linux CLI、GTK 交互和受影响的挂载路径。未安装 GTK 时仍可构建 CLI。SMART 另以同一物理盘对照 Windows 与 Linux 的设备定位、日志作用域、原始值及告警。Flash ID 对双方已准入的设备比较 Bank 编号、原始 ID 和识别依据，平台支持差异单列。验证普通权限、设备节点复用和缺失插件，镜像测试不计为设备诊断验证。

#### P6 实现与本地验收

- 两个 CLI 使用 `--inspect org.fsrover.pe/image '(img0)/efi/boot/bootx64.efi' --json` 等显式命令。文件处理器还包括 `org.fsrover.pe/directories`、`org.fsrover.exif/metadata` 和 `org.fsrover.entropy/file`。默认文本，JSON 复用有序记录格式，整数和字节范围使用十进制字符串。成功返回 0，参数错误返回 2，执行错误返回 1。检查与列举、映射、扫描、提取和 FUSE 互斥。`--no-plugins` 禁用新入口。
- 新前端采用随包清单和模块双 SHA-256 校验。Windows CLI 复用固定磁盘目录锁、CNG、System32 依赖搜索和设备核验。Linux x64 使用 OpenSSL 3 libcrypto 核对构建摘要，从程序旁的 `plugins/` 下按固定包名打开普通文件，禁止跟随符号链接。将已验证的模块字节复制到密封 memfd，通过 `/proc/self/fd/N` 和 `RTLD_NOW | RTLD_LOCAL` 加载。未授权第三方加载，不接受命令行提供的库路径。仅校验本次选中包，缺包不影响其他入口。Linux 安装或重打包时须保留原始模块字节。
- [GtkRover](GtkRover/inspect.cpp) 在文件右键“检查”中列出可用 Inspector，设备右键“诊断”仅对有权限且可定位的整盘启用。选择包即授权本次任务。主线程管理选择代次、取消和结果窗口，工作线程执行模块调用，逐次将文件操作投递给 GRUB 属主。关闭时先取消并等待工作线程关闭流，再停止挂载和后端。CLI 直接在属主线程顺序执行。P6 未增加 Web、Shell 或分页位图入口。分页位图见 P8.5。
- Linux x64 在根 CMake 中用 `ROVER_BUNDLE_SMART`、`ROVER_BUNDLE_FLASHID` 分别开启设备包，默认均关闭。Windows 沿用管理功能及各包开关。CLI 的 `--inspect org.fsrover.smart/health --allow-device org.fsrover.smart '(hdN)'` 与 `--inspect org.fsrover.flashid/identify --allow-device org.fsrover.flashid '(hdN)'` 必须使用本机已确认的整盘替换示例中的 hdN。只接受同一包的单次授权，禁止同时附加镜像或窗口。Windows 需要管理员令牌，Linux 要求真实和有效 UID 均为 0，GTK 浏览授权不传给诊断插件。直接查询前后再次核对身份。Linux 以实际打开的 fd 取得设备号和 diskseq，拒绝已识别的虚拟总线、RAID 和非 PCIe NVMe。Flash ID 仅限 P5.6 标准识别。
- [可复现步骤](tests/plugin/README.md)和本地材料 `build/p6/`。Windows x64 与 Linux x64 对照真实 UEFI Shell 2.2 25H1 ISO 和 TAR 内的同一 ISO，三个 EFI 文件的两类 PE 报告、熵和失败状态一致。五份 P3 EXIF 样本共 151 个范围一致。Linux 两设备包开启时 CTest 9/9，另验证关闭 GTK 的 CLI。GTK 实际右键选择、报告、禁用、取消、更换选择及运行中退出通过。CLI 和 GTK 均实测 FUSE 只读、错误和卸载。普通权限拒绝与模拟节点复用通过。WSL 只有 Hyper-V 虚拟盘，未验证两端同一物理盘的 SMART 和 NAND Bank 数据，未执行 P5.7 或远程 CI。

### P7　独立进程与后续扩展

- 为复杂解析器增加独立宿主。由子进程在本地实现同一 SDK 函数表，IPC 只传带长度、版本、请求 ID 和对象代次的消息。通过受限 ID 代理流与取消，分块传报告和 Web 资源，受限共享缓冲传像素。WebView2 和 Shell 的进程模型均不能替代此处对 Rover 插件的隔离。禁止序列化 C 指针、函数地址或整个本机结构体。
- 父进程校验消息类型、长度、范围、对象归属和资源预算。另行配置低权限、文件及网络访问限制。子进程崩溃、超时、非法响应或提前退出应只终止本会话，释放流和共享缓冲，主窗口与其他插件仍能使用。单独验证限制是否实际生效。
- 由 Rover 插件直接创建的原生 Win32/GTK 子窗口、配置服务和需要真实路径的 `materialize` 均另设可选扩展，不占用 1.0 必需字段。临时文件方案须明确用户授权、解密内容策略、配额、权限、正常及异常退出清理后再开放。

#### P7 实现与本地验收

- **范围**　FsRover、CliRover、LinuxRover 和 GtkRover 用本程序的 `--rover-parser` 内部入口启动独立宿主，子进程在进入正常 GUI、GRUB 或 CLI 路径之前接管专用通道。每次文件检查、每个 Windows Web 文档和每个分页位图会话各用一个子进程。父进程保留审核、源文件和队列，子进程使用 [SDK](sdk/rover_plugin.h) 的本地函数表、清单注册和探测。没有进程内重试。DeviceTool 继续走 P5，Shell 仍是独立的系统预览路径。仅使用已信任的包。
- **协议**　[wire.h](common/plugin/wire.h) 的 32 字节小端帧头按顺序为负载长度和版本（各 32 位）、请求号和会话代次（各 64 位）、消息类型和对象号（各 32 位）。同一会话串行调用，回调绑定当前请求。私有通道只有一个流，任务、报告和像素区分别使用固定对象号。借用引用只在子进程内计数。字符串和字节块使用 32 位长度，数值逐字段编码，禁止传递本机对象、指针及函数地址。子进程没有 GRUB 入口的授权。
- **父进程核验**　单帧最多 1 MiB + 4 KiB，读取、报告分块和 Web 读取每块最多 1 MiB。单会话上限为 800 万个接收帧、1 TiB 源读取请求、32 MiB 报告编码、16,384 个资源 ID、单资源 512 MiB 和 1 GiB Web 读取请求。报告通过原有 16 MiB 接收器重建，复核列数、深度、UTF-8、浮点数和范围，正常退出后才提交。资源按会话核对 ID、长度、标志和 MIME，沿用路径、来源和 PDF 16 MiB 限制。位图仅在 Viewer 会话分配 16 MiB 匿名共享区，父侧只读映射，检查页码、尺寸、DPI、跨度和容量，成功才逐行复制可见像素。
- **Windows**　[独立 AppContainer](common/plugin/windows_worker.h) 不授予网络能力。Job 限单进程、512 MiB 和关闭终止。仅继承两端管道和可选位图区。父进程锁定原包，将 DLL 复制到本次随机目录（总计 ≤64 MiB），对该容器授予读取和执行，锁定路径后与原件逐字节比较。结束时清理代码副本和容器配置。未将源文件导出到临时目录。系统允许访问部分共享文件和容器自有存储，强制终止父进程可能留下代码副本或配置。WebView2 缓存仍受 P4 限制。
- **Linux x64**　[启动代码](common/plugin/linux_worker.h) 仅保留私有套接字、密封的模块和可选像素 memfd。禁止提权，root 启动时先清空附加组并切换到 UID/GID 65534。禁用 core，地址空间上限 512 MiB。Landlock 不授予文件访问，dlopen 前安装 seccomp 允许列表，加载后叠加收紧的过滤器。缺失限制时检查失败。需要 glibc 的 `posix_spawn_file_actions_addclosefrom_np`、内核 Landlock、seccomp 和可执行密封内存文件。
- **失败诊断**　`startup_failure` 是终止启动的私有响应，携带状态和至多 4096 字节的诊断，父进程不再发 `finish`。隔离不可用、模块加载失败、入口或描述符不符分别返回 `RP_E_DENIED`、`RP_E_IO`、`RP_E_ABI`，初始化返回的有效错误原样传递。区分协议错误、断连和预算耗尽，超时和预算耗尽返回 `RP_E_LIMIT`。不改变公开 SDK。
- **回收**　请求内超过 10 秒无完整消息或单次调用超过 15 分钟终止解析器。仅在宿主执行源流 `read_at` 时暂停两项计时，返回后重置无响应计时，发送回复继续受限。取消仍生效，允许短暂协作退出。驱动内阻塞的单次读取仍需等其返回。异常时丢弃本次结果，撤销流授权、清理映射、收回子进程。Windows 浏览器缓存命中时也定期检查解析进程。没有开放原生子窗口、配置服务或 `materialize`，未改 SDK 布局。
- **本地结果**　[复现步骤](tests/plugin/README.md#p7-parser-isolation)。Windows x64 与 Linux x64 分别通过 8 类错误帧、崩溃、提前退出、无响应、取消、关闭失败、跨块报告、位图边界和重试测试。私有文件读写被拒绝，Linux 创建套接字被拒绝，另用 root 启动 LinuxRover 读取 4 GiB 合成 TAR，确认子进程 UID/GID 均为 65534、无附加组且有效能力为零。Windows 父进程回环连接成功且监听端未收到容器连接。此结果仅覆盖测试端点。Windows PDF 空闲退出自动关闭预览，可在原主窗口重开。WebView2 测试覆盖查询时退出及释放后端流。GTK 在熵扫描中终止解析器后可继续查看 PE。三架构 Windows 构建及 ZIP 校验、x64/x86 和 Linux x64 的真实及嵌套 ISO 报告对照、Linux CTest 10/10 通过。ARM64 仅交叉构建和包检查。未验证真实 Windows 提权、任意第三方模块、全部网络环境或远程 CI。位图仅用测试模块验证，保留草案。

### P8　分页位图窗口与字体预览

#### P8.0　FreeType 与隔离原型

- [font.vcxproj](plugins/font/font.vcxproj) 固定 FreeType 2.14.3，选择 GPL-2.0-or-later 许可分支。只编译 SFNT、TrueType、CFF、PostScript 支持、灰度栅格化与所需基础模块。禁用文件流、环境属性、zlib、SVG 和资源叉猜测。上游源码无本地修改。构建、许可及格式边界见[插件说明](plugins/font/README.md)。
- [独立验证程序](tests/plugin/font_host.cpp)直接通过产品会话与 P7 子进程打开真实字体。一个会话最多读取 128 MiB 已知长度的字体，按 `max_read` 和 1 MiB 分块，合并短读。文件数据只保存在子进程内存，集合共用同一份数据。无需安装字体、提取临时文件或借用系统字体。

#### P8.1　通用宿主

- [打开方式](FsRover/plugindlg.cpp)合并 `viewer` 和 `web_viewer`，分别检查平台服务。仅位图路径可使用嵌套镜像，[后端](FsRover/backend.cpp)在打开流前沿至多 16 层 loopback 核对宿主镜像根。拒绝物理盘、解密卷和无效来源。提权时仍须匹配同一构建的包和摘要。
- [窗口](FsRover/bitmapview.cpp)复用 Direct2D 工厂和 [Viewer 会话](FsRover/viewerstream.cpp)，每次先查询当前页，再按 512 × 512 的可见块串行请求。切页和 DPI 变化立即撤销旧显示代次，仅允许一个在途块完成，丢弃过期结果，关窗才取消活动任务并排空。宿主保留可见纹理，设备丢失恢复用的 CPU 像素缓存最多 32 MiB。复制按当前 DPI 单独组装不超过 32 MiB 的完整页面，完成前不会清空剪贴板。
- 支持输入页码、前后翻页、Home、End、适应页面或宽度、100%、滚动、拖动、Ctrl+滚轮缩放及 Ctrl+C。字体解析、页内布局和辅助标签均在插件中，SDK 和 IPC 无新增字段。

#### P8.2～P8.3　字体样张和字形网格

- `org.fsrover.font/preview` 接受 TTF、OTF、TTC、OTC 中的可缩放轮廓，每个集合最多 64 个字体。每页 864 × 648 pt，前 N 页为各 Face 样张，随后按 Face、GID 顺序分页，每页 16 × 8 格。页数在会话内固定。每格给出 GID 和可用的首个 Unicode 标量，不把符号编码解释为 Unicode。
- [绘制](plugins/font/raster.cpp)按请求 DPI 加载无 hinting 轮廓，在页坐标中裁剪，使用 FreeType 灰度扫描线合成不透明 BGRA8。样张使用 12～72 pt，缺字跳过，符号字体从前 1,024 个字形取样。辅助标签使用内置小型 ASCII 字模，长名称截短，未覆盖字符用问号代替。可变字体只取默认实例，彩色字体只显示可用的单色轮廓。未实现复杂文字塑形、WOFF/WOFF2 或彩色合成。

#### P8.4　随包发布与本地验收

- [发布检查](scripts/package_windows.py)对三个 Windows 架构核对 GUI 摘要、双文件包和 FreeType 许可，CLI 摘要不含 Font。[复现步骤](tests/plugin/README.md#p8-font-viewer)涵盖 FontTools 对照、分块、复制和 GUI 操作。
- Windows x64、x86、ARM64 Release 与 ZIP 校验通过。x64 隔离测试使用 7 份真实字体及 FontTools 合成的混合 OTC，验证 72 与 117 DPI 选定页拼接、行尾、首个网格映射、嵌套 TAR、损坏与超限、来源失效和关闭。复制通过替代剪贴板接收器对照。x64 TAR、x86 FAT16 真实窗口验证导航、缩放、拖动和错误提示。ARM64 仅交叉构建与包检查，未验证真实提权、系统剪贴板粘贴、远程 CI 或全部字形。第 8 节冻结条件仍适用。

#### P8.5　GtkRover 分页位图窗口

- Linux x64 的 [CMake 构建](common/plugin/build.cmake)在首次配置时检测 GTK 和 FreeType 子模块，同时具备时默认生成 `plugins/font/{plugin.json,font.so}`。可用 `ROVER_BUNDLE_FONT=ON/OFF` 显式选择。CI 要求启用。仅构建 LinuxRover 时无需 FreeType，也没有 CLI 预览命令。
- [文件菜单](GtkRover/inspect.cpp)按随包清单缓存扩展名和签名提示，右键时不读取文件。选择“预览…”后，按扩展名命中的查看器优先列出，其他声明了签名的查看器在后端共用一次文件前缀读取。只读取签名所需范围，最多 64 KiB，当前字体清单需 4 字节。读取失败和无匹配分别提示。选择 Font Viewer 后才启动隔离解析器，重新检查输入并打开本次会话。`--no-plugins` 禁用入口。选择时及打开前在 GRUB 属主线程[核对镜像来源](common/plugin/bitmap_source.h)，与 Windows 共用最多 16 层的 loopback 限制。镜像使用期间沿用设备引用计数保护。
- [会话](common/plugin/inspect.cpp)核对清单和模块摘要，将密封的模块交给 P7 子进程。每个窗口由单独的工作线程串行驱动，读流通过 [GTK 后端](GtkRover/backend.cpp)的普通队列执行。关窗后取消并关闭流，应用退出时先等待会话结束再停后端。无 SDK 或 IPC 格式变更。
- [窗口](GtkRover/bitmapview.cpp)按 GTK 缩放系数和页面尺寸计算 DPI，按需请求可见的 512 × 512 像素块，使用 Cairo 显示。每个会话同时最多请求一块，翻页和变更 DPI 时丢弃过期结果。支持页码、前后页、Home、End、适应页面或宽度、原始大小、拖动、滚轮和 Ctrl+滚轮。Ctrl+C 按当前 DPI 重新拼接完整页面，最多 32 MiB，完成后再写入 GDK 剪贴板。
- [验证步骤](tests/plugin/README.md#p85-gtkrover)包含无需桌面的 CTest、Windows 与 Linux 像素对比和实际窗口检查。本地在 WSL2 Linux x64 的 X11 虚拟显示器上验证，未覆盖原生 Wayland。P8.6 的字体格式、塑形和交互扩展另行评估。

### P9　Certificate Inspector

在 Windows 的“设置 → 插件”中按会话启用 `org.fsrover.cert`，或在 GtkRover 的“检查”中选择处理器。例如在 CLI 中执行：

```sh
CliRover -f sample.tar --inspect org.fsrover.cert/x509 '(img0)/leaf.der' --json
LinuxRover -f sample.tar --inspect org.fsrover.cert/pkcs7 '(img0)/signed.p7b'
CliRover -f sample.tar --inspect org.fsrover.cert/authenticode '(img0)/x64.sys'
```

- **P9.0 平台解码与隔离**　[插件入口](plugins/cert/cert.cpp)使用 ABI 1.0 的 Inspector、Stream 与 Report，按 P7 在受限子进程中执行。Windows 使用 [Crypt32 和 BCrypt](plugins/cert/wincrypt.cpp)，Linux x64 使用已有的 [OpenSSL 3 libcrypto](plugins/cert/openssl.cpp)。先按 PKCS#7 解码以兼容传统 Authenticode，再尝试 CMS。平台库校验对象能否解码，[共享代码](plugins/cert/cert.h)按有界长度遍历原始编码，统一字段与文件范围。未扩展 SDK、IPC、权限或系统依赖搜索范围。
- **P9.1 X.509**　`x509` 读取单张 DER 或一个及以上 PEM `CERTIFICATE` 块。按编码顺序保留名称属性、序列号、有效期、公钥与签名信息，计算原始证书 DER 的 SHA-256 和 SHA-1 指纹。[扩展](plugins/cert/x509.cpp)支持基本约束、KU、EKU、SAN、SKI、AKI、CRL 分发点和 AIA。未知扩展保留 OID、关键标志与前 256 字节，未知关键扩展给出警告。时间在界面及文本中显示 UTC，在 JSON 中保留 Unix 秒的十进制字符串。DER 可跳转到证书、公钥、签名和扩展。PEM 只定位原文块，跳过私钥等其他块，不输出其内容。
- **P9.2 PKCS#7 / CMS**　`pkcs7` 支持二进制和 PEM `PKCS7` / `CMS` 中的 [SignedData](plugins/cert/signed.cpp)，包括仅带证书的集合、分离签名与 CAT 中的签名信息。分组展示嵌入证书、SignerInfo、声明的签名时间、传统副签和时间戳令牌。不把证书集合顺序当作证书链。签名者按编码完全匹配的签发者和序列号或 SKI 定位，缺失和歧义单列。候选签发者关系仅按名称及可用的密钥标识推断。
- **P9.3 PE 内嵌签名**　`authenticode` 与原有 PE 插件[共享 PE32 / PE32+ 头解析](plugins/common/pe_image.h)。Security Directory 使用文件偏移。验证证书表边界、与节数据的重叠、记录长度和 8 字节对齐，支持多条 WIN_CERTIFICATE、嵌套签名、声明的文件摘要及时间戳。未知版本或类型仅报告记录及警告。无内嵌表时不判断是否另有目录签名。除探测前缀外，只读取必要的头、节表及证书表。

**边界**　仅查看元数据。有效期以宿主时钟比较，不验证文件摘要、签名、时间戳或信任链。不使用系统根证书，不执行 OCSP 或 CRL 联网查询。证书中的地址只作文本显示。仅支持确定长度编码，不展开流式不定长 BER、PFX/P12、CSR 或独立 CRL。单个输入或 PE 证书表最多 16 MiB，单张证书最多 1 MiB，每次最多 256 张证书、256 个签名消息、256 个签名者、32 条 PE 记录，嵌套最多 4 层，每张证书最多 256 个扩展。仍受 P3 报告和 P7 会话限制。解析失败、取消、来源移除或超限时丢弃本次报告。

[验证步骤](tests/plugin/README.md#p90p93-certificate-inspector)使用仓库三种架构的 Dokan 驱动及独立生成的证书，核对真实 CLI、隔离进程、错误路径与 HEX 范围。

#### P9.4　证书插件发布与回归

- [Windows 打包](scripts/package_windows.py)核对三个架构的清单、模块、双宿主摘要、机器类型及三个 Inspector ID。[工作流](.github/workflows/msbuild.yml)在上传前对 x64、x86 暂存目录的 CliRover 运行证书用例。ARM64 只做构建和包检查。
- Linux x64 在启用和关闭 GTK 时均安装证书模块和公共许可声明。[工作流](.github/workflows/linux.yml)解开 AppImage，逐字节比较证书包，核对 libcrypto 和许可文件，并以包内运行库执行 LinuxRover。[GTK 后端测试](tests/plugin/cert_gtk.cpp)从嵌套 TAR 读取文件，使用实际后端队列和 P7 子进程。对照 CLI 全部记录，验证读取中取消、损坏、超限、卸载、重挂和再次成功。
- [发布回归](tests/plugin/cert.py)在临时副本中逐一移除或改动清单和模块。检查应失败且无 JSON，普通列表仍可用，恢复包后可以重新检查。另行验证两个平台的 P7 故障用例。运行方法和 GUI 检查项见[测试说明](tests/plugin/README.md#p94-certificate-release-checks)。
- 本地 Windows 三架构 Release、ZIP 校验通过。x64、x86 与 WSL2 Linux x64 实测 28 个 TAR 成员和 6 个独立生成样本的报告一致。Linux CTest 含 GTK 6/6、仅 CLI 5/5。Windows x64 实测解压包的 PE 报告、JSON 和时间戳 HEX 跳转。Xvfb 下实测原生 GtkRover 及 AppImage 的三类报告。未运行 ARM64、真实提权、Wayland 或远程 CI。证书检查仍只展示离线元数据。

## 8. 发布与 ABI 冻结

**2026-12-24**　[SDK 1.2](sdk/README.md) 冻结同一目标平台的 1.0～1.2 公共前缀和调用语义。[清单 schema 1](sdk/MANIFEST.md) 单独版本化。宿主权限、插件准入、隔离进程协议、GUI 行为和具体设备支持范围独立演进，详见[兼容矩阵](sdk/COMPATIBILITY.md)和[变更记录](sdk/CHANGELOG.md)。

`python scripts/package_sdk.py build` 生成 `FsRover-Plugin-SDK-1.2.zip`。`plugin-sdk` 测试从解压目录独立编译 [Inspector 示例](sdk/examples/prefix.c)，核对目标与导出，在可执行平台通过产品隔离解析器验证短读、空文件、范围和读取失败。Windows 标签发布流程将通过验证的 SDK 单独列为附件并计算 SHA-256。

[ABI 回归测试](tests/plugin/abi/README.md)已接入 Windows 构建与 Linux x64 CTest。四个平台保存独立布局基线，C 和 C++ 在默认及五种指定对齐上限下编译检查。当前注册代码和三个历史 SDK 调用程序分别加载归档模块与当前源码编译的模块。交叉编译的 Windows ARM64 只检查布局、架构和导出。1.0 Entropy、1.1 PDF 为历史源码构建，1.2 设备定位使用测试模块。正式发布后仍须保留原始发布二进制，继续验证跨版本加载。

| 检查项 | 允许标记完成的证据 |
|---|---|
| ABI | Inspector、DeviceTool 和 Web Viewer 分别用实际模块脱离宿主源码独立编译，按协商版本验证。Shell 属宿主功能。分页位图已有 Windows 和 Linux x64 GtkRover 字体插件验证，旧二进制兼容验证另列。Windows 三架构和 Linux x64 分别保存结构大小、对齐、字段偏移和导出清单。执行新旧宿主与插件交叉加载。若 Linux 接入尚未验证，只标记 Windows 范围 |
| 构建与发布 | Windows Release x64、x86、ARM64 零警告零错误。管理与挂载开关组合、无插件、缺可选依赖及解压后 ZIP 均核对。Linux 分别记录 CMake Release、CLI 和可用的 GTK 目标 |
| 真实路径 | 记录输入来源、文件哈希、独立参照、前端、架构、设备或镜像类型与复现步骤。将合成测试、GUI 交互、实际挂载、实盘结果和远程 CI 分开报告 |
| P4 预览 | 分别列出 WebView2 Runtime、Shell CLSID 与版本、输入方式、可见内容、读取量、缓存和关闭结果。注明哪些项目仅探测接口。未评估 P7 隔离前不默认向不可信文档开放复杂解析器 |
| 失败恢复 | 加载失败不影响基础浏览，拒绝越权入口，取消、重复开关、卸载和退出不遗留请求及文件引用。独立进程隔离只在 P7 验收后声明 |
| 文档与维护 | 随实现同步 SDK 示例、README、GUI 帮助、翻译、第三方许可和验证记录。冻结时发布头文件、清单规范、兼容矩阵与变更记录，后续每次变更运行旧二进制回归 |

同一主版本保留既有字段、数值、所有权和线程语义，无法兼容时另起主版本。
