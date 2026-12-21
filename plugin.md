# FsRover 插件机制设计与实施计划

**状态**　Windows P1 已接入实验性 Inspector，P2 已实现 [Entropy Inspector](plugins/entropy/entropy.c)。[SDK 头文件](sdk/rover_plugin.h) 是当前编译依据，目标 ABI 1.0 尚未冻结。Viewer、DeviceTool、Linux 前端和进程隔离仍在计划中。冻结条件见第 8 节。

**试用**　构建 Windows Release 解决方案或解压完整发布包，启动 FsRover。在“设置 → 插件”中核对并启用 `org.fsrover.entropy`，右键选择“检查 → Entropy Inspector”。[测试说明](tests/plugin/README.md)包含独立验证步骤。用 `--no-plugins` 启动会跳过发现和加载。

**信任边界**　首版仅运行受信任的本机 DLL / SO。进程内插件与宿主共享权限、地址空间和崩溃风险。只读 API 约束合规插件，不能隔离任意原生代码。管理员会话尤其需要限制加载来源。

**阅读指引**　接入新插件可从[清单示例](#31-安装包与清单)、[接口定义](#4-sdk-的-c-abi-定义)和[开发示例](#6-插件开发与验证示例)开始。实现宿主时重点核对[调度与退出](#5-调度取消与退出)和[分阶段验收](#7-分阶段实施与验收)。

## 1. 用户操作与职责

用户选中镜像中的 PDF，在“打开方式”中选择阅读器。宿主取得该文件的只读流，插件按需读取尾部索引和页面内容，宿主显示页面。选择“检查”可查看同一插件提供的文档属性。两项功能使用同一个模块，各有独立的处理器 ID、任务和生命周期。整个过程无需挂载或提取文件。

| 能力 | 入口与输入 | 返回给宿主的结果 | 首批用途 |
|---|---|---|---|
| Viewer | 文件菜单，单个逻辑 Stream | 可持续翻页的会话、页面尺寸、像素区域 | PDF、字体、Office |
| Inspector | 文件属性页或“检查”，单个逻辑 Stream | 分组、字段、表格和可定位的文件范围 | 熵分析、EXIF、PE、证书 |
| DeviceTool | 设备树“诊断”，选中的 Device | 同一套结构化报告，支持重新查询 | SMART、NVMe 健康日志、经审核的厂商诊断 |

一个模块可以注册多个处理器，每个处理器恰有一种能力。用户偏好以 `插件 ID/处理器 ID` 保存。宿主按处理器类型、输入、平台和可用服务决定是否显示入口。插件不直接修改菜单、资源或主窗口。

- HEX、文本保留为内置入口。Markdown 还承担帮助显示，图片、文件属性、哈希和文件映射继续内置。可在宿主内部统一菜单注册，无需拆 DLL。
- GRUB 负责文件系统、分区、卷管理、解密和过滤器。文件插件通过 SDK 只能取得所选对象，不接收密钥、任意路径打开接口或 GRUB 对象。
- 第一版由宿主绘制报告和页面。交互式播放器、数据库编辑式界面等需要的原生子窗口扩展另行版本化。文件写回、挂载回调、设备配置、固件更新均不在范围内。
- 缺少插件、依赖或配置时，现有浏览、提取、挂载、内置查看器仍可使用。提供禁用全部外部插件的启动选项，进入此模式时跳过发现和加载。

## 2. 宿主接入点

| 当前实现 | 对插件机制的约束 | 拟议改动 |
|---|---|---|
| [文件菜单](FsRover/mainlist.cpp)、[设备菜单](FsRover/maintree.cpp) | 菜单按对象和忙碌状态启用，SMART 可独立于提取运行 | 菜单只读注册表快照，命令绑定选择快照，执行前复核对象 |
| [查看结果分发](FsRover/main.cpp)、[HEX 缓存](FsRover/hexview.cpp) | 内置查看器分别核对请求序号 | 新任务按请求 ID 和窗口代次单独路由，避免逐个通知插件 |
| [后端协议](FsRover/backend.h)、[分块读取](FsRover/backend.cpp) | `run_read_chunk` 每次打开、定位、读取、关闭，`backend_call` 为挂载等同步请求提供优先服务 | 新增普通优先级的流请求，复用后端文件对象，保留挂载服务机会 |
| [Rover API](grub/rover/rover.h)、[线程守卫](grub/rover/guard.c) | 单一属主、禁止回调内重入，违规会终止进程 | SDK 不包含上述头文件，不导出 Rover API 函数表 |
| [SMART](FsRover/smartdlg.cpp)、[构建开关](FsRover/build_config.h) | libcdi 直接访问设备，首次扫描可能耗时，现有实现缓存会话 | 将扫描和查询移到专用工作线程，保留设备匹配、刷新和可选依赖语义 |
| [GTK 后端](GtkRover/backend.h)、[Windows CLI](CliRover/main.cpp)、[Linux CLI](LinuxRover/main.cpp) | GTK 使用工作队列，CLI 顺序调用，FUSE 单线程 | 共享注册、匹配、报告模型，分别适配线程调度 |

建议目录及依赖方向如下。第三方编译插件只需 SDK 和自己的依赖。

```text
sdk/rover_plugin.h              公共 C 声明，按功能拆分的头文件由它汇总
common/plugin/                  清单、注册表、匹配、流调度契约、报告模型
FsRover/                        Win32 加载器、后端适配、菜单与绘制
GtkRover/                       GTK 适配、主循环与绘制
CliRover/  LinuxRover/          显式执行 Inspector，文本和 JSON 输出
plugins/{entropy,exif,pdf,smart}/  独立构建、依赖与清单
tests/plugin/                   ABI 兼容模块、错误注入、真实文件和前端回归
```

## 3. 发现、选择与加载

### 3.1 安装包与清单

每个插件占用独立目录。以下示例为拟议的 Windows x64 安装包 `plugins/pdf/plugin.json`，同目录包含 `pdf.dll` 及其私有依赖。Linux 包改用对应目标和 SO 文件名。

```json
{
  "schema": 1,
  "id": "org.fsrover.pdf",
  "name": "PDF",
  "version": "0.1.0",
  "abi": { "major": 1, "min_minor": 0 },
  "target": "windows-x64",
  "module": "pdf.dll",
  "handlers": [
    {
      "id": "pages",
      "name": "PDF Viewer",
      "kind": "viewer",
      "extensions": [".pdf"],
      "signatures": [{ "offset": 0, "hex": "255044462D" }],
      "priority": 50
    },
    {
      "id": "properties",
      "name": "PDF Properties",
      "kind": "inspector",
      "extensions": [".pdf"],
      "priority": 0
    }
  ]
}
```

- 清单采用 UTF-8。顶层示例字段及每项的 `id/name/kind` 必填。ID 只允许小写 ASCII 字母、数字、点、下划线和连字符，长度 1～128 字节。插件 ID 全局唯一，处理器 ID 在模块内唯一。重复键、冲突 ID、错误类型和未知 schema 拒绝注册并记录原因。
- `target` 首批取 `windows-x86`、`windows-x64`、`windows-arm64`、`linux-x64`，按宿主进程架构筛选。`version` 是发行版本字符串，`abi` 决定二进制兼容性。`kind` 取 `viewer`、`inspector`、`device_tool`。
- 文件处理器可声明扩展名和固定偏移签名，各自为候选提示，缺省均为空。扩展名含前导点，按 ASCII 忽略大小写匹配文件名后缀。任一签名逐字节相等即命中，前缀不足时该签名不命中。两者全空表示仅手动选择的通用处理器，如熵分析。设备处理器用 `device_kinds` 和 `buses` 限定范围，首版只接受 `["physical"]`，总线省略表示不限。`priority` 为 −100～100 的整数，默认 0。
- 建议初始上限为每份清单 64 KiB、每模块 64 个处理器、每处理器 16 个签名。签名为非空偶数位十六进制，偏移为非负整数，整个范围须落在前 64 KiB。超限拒绝清单。未知的可选描述字段可忽略。

### 3.2 选择流程

1. 启动时只扫描配置的安装根下一层目录。拒绝绝对模块名、分隔符、父目录、路径重定向越界及非普通文件。检查清单和启用策略，缓存不可变描述。禁用、冲突或不兼容的条目在管理页显示原因。
2. 右键按元数据列候选，不同步读盘，不调用插件。用户发起预览或检查后，宿主按需异步读一次共享前缀。已知大小时不越过逻辑 EOF。读取失败与格式不匹配分别报告。
3. 自动选择先考虑有扩展名或签名命中的处理器。已启用且可信的候选可按需加载并执行 `probe`。只有返回 `RP_OK` 时才读取输出参数 `score`，0 表示淘汰，1～100 表示置信度。探测失败或分值越界时排除该项并记录原因。未实现探测时按签名命中 80、仅扩展名命中 30 计。探测仅能读取借用的前缀和元数据，禁止另开流、扫描设备或弹窗。
4. 用户明确指定的处理器优先，仍须通过权限、输入和平台检查。自动候选依次按有效用户偏好、置信度、优先级降序及完整 ID 字典序升序排列。仅在自动打开返回 `RP_E_UNSUPPORTED` 时尝试下一项。损坏、I/O 错误或取消直接报告，提供 HEX/文本入口。Inspector 由用户选择具体项目，避免打开属性时自动扫描整文件。

### 3.3 信任与加载策略

Windows 所有插件默认关闭，用户显式启用后仅在本次会话有效。普通权限允许用户自行信任第三方包。提权时仅允许同一构建随附的 Entropy、PE、EXIF 包。程序目录须位于本地固定磁盘的非临时位置。便携版依赖可信的主程序和构建环境，SHA-256 用于确认插件与构建时的文件一致，不能验证主程序本身的发布者。

- Release 构建按平台先生成三个独立插件。GUI 项目的 `HashBundledPlugins` 只取显式标记的项目输出，对每个包的 `plugin.json` 和同名 DLL 原始字节分别求 SHA-256，生成中间文件 `bundled_plugins.inc` 并编入宿主。发布时须使用同一批产物，不能再单独重签、重排 JSON 或替换 DLL。
- 提权时在解析清单前按包目录、文件名和摘要验证清单，随后检查 DLL。启用和首次加载前复核，令牌查询失败即拒绝。启用期间持有文件和路径各级目录句柄，拒绝重解析点。当前随包 DLL 无私有依赖，单个 DLL 上限 16 MiB，包内出现其他 DLL 即拒绝，依赖搜索仅指定 [`LOAD_LIBRARY_SEARCH_SYSTEM32`](https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)。引入私有依赖前须扩展构建摘要和加载策略。

加载前再次核对包、目标和路径。Windows 按绝对路径加载，限制依赖搜索范围。Linux 使用绝对路径和局部符号作用域，打包时核对依赖解析。模块初始化器在入口协商前就可能执行，因此信任检查必须先于加载。禁止在 DLL 入口、静态构造和析构中启动工作、调用宿主或访问设备。

成功初始化后校验实际 ID、发行版本、处理器集合、类型、函数表和能力位。与清单冲突则整包拒绝，不保留部分注册。管理页记录模块、阶段、错误码和可读原因。日志默认不记录完整源路径、原始内容、密钥或设备序列号。首版禁用立即阻止新任务，更新和卸载需重启。

## 4. SDK 的 C ABI 定义

以下各 `c` 代码块按出现顺序拼接，构成一份可独立检查语法的候选公共头文件。所有 `rp_` 和 `RP_` 名称属于 SDK。只查找名为 `rover_plugin_init` 的 C 符号，其余调用走函数表。插件构建定义 `RP_BUILD_PLUGIN`，宿主动态解析 `rp_init_fn`，无需导入库。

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
#define RP_HEADER uint32_t struct_size; uint32_t abi_version
#define RP_END(type, field) (offsetof(type, field) + sizeof(((type *)0)->field))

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
#define RP_CAP_VIEWER      0x01u
#define RP_CAP_INSPECTOR   0x02u
#define RP_CAP_DEVICE_TOOL 0x04u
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

状态简写均带 `RP_E_` 前缀。失败时输出默认无效，特殊情况由接口单独说明。异常在各自模块边界内转换为状态码。禁止跨 ABI 抛出异常、传递 STL、CRT 文件对象、编译器枚举、位域或依赖平台宽度的 `long`。使用目标平台默认 ABI、默认对齐和本机字节序，不使用 packed。Windows x86 必须核对最终无修饰导出名，必要时用 `.def` 文件指定。

### 4.2 任务与只读 Stream

```c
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

### 4.5 DeviceTool 与设备服务

```c
#define RP_DEVICE_PHYSICAL 1u
#define RP_QUERY_NVME_HEALTH 1u
#define RP_DEV_NVME_HEALTH 0x01u

typedef struct rp_device_info {
	RP_HEADER;
	uint32_t kind;
	uint32_t services;
	const char *bus;
	const char *model;
	const char *identity;
	uint64_t size;
	uint32_t physical_number;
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
- 首个 SMART 插件为显式批准的 Windows 特例，沿用 libcdi 自有 I/O。按 `CDI_INT_DISK_ID` 匹配物理盘号，不能用扫描下标代替。首次打开按需扫描，刷新只更新目标，同一次查询从 libcdi 缓存取得十进制和十六进制两种原始值，作为同一表中两列提交。宿主切换列可见性，无需新增设备访问。设备变化使缓存失效。不能确认仍是同一设备时返回 `GONE`。缓存不得保存借用的 `device`。
- 第三方库可能扫描所有盘，宿主选择的对象无法限制这种行为。仅对单独批准的设备包允许直接访问。设备服务不开放时不加载这类包。SSD Flash ID 等厂商访问须逐项确认只读性、适用型号和失败行为，未经审核不发布。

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

typedef rp_status (RP_CALL *rp_init_fn)(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

RP_EXPORT rp_status RP_CALL rover_plugin_init(uint32_t abi_version,
	const rp_host_api *host, rp_plugin_api *plugin);

#ifdef __cplusplus
}
#endif
#endif /* FSROVER_PLUGIN_H */
```

- `locale` 为宿主界面语言标签，例如 `zh-CN`。默认按启动时语言选择文本。`jobs` 必备，`streams/reports/devices` 可为空。Viewer 需要流，Inspector 需要流与报告，DeviceTool 需要设备与报告。缺服务时过滤对应处理器，插件须能在缺少可选服务时完成纯描述注册。
- `handler_count` 为 1～64。`get_handler` 按从 0 开始的索引枚举不可变描述符，越界返回 `INVALID`。每项仅与 `kind` 对应的函数表非空，该表中列出的函数全为必需。`probe` 对文件可选，对设备必须为空。`capabilities` 是全部处理器对应 `RP_CAP_*` 位的并集。回调中的 `id` 为模块内 ID。
- 宿主在模块专属的串行工作队列中调用初始化、枚举、探测、执行、关闭和销毁，同一模块不并发。`module` 由插件管理，无状态实现可为空。各模块可以并行解析，GRUB 访问始终串行。设备直访问与文件解析有不同信任要求，首版将 libcdi 插件独立打包。
- 宿主函数表及语言字符串有效至 `shutdown` 返回。插件元数据、描述符和函数表同样有效至该时刻。其余字符串默认 UTF-8、NUL 结尾、无内嵌 NUL，`author/description` 可为空指针。输入指针只在约定期间借用。跨模块输出使用调用者缓冲、同步复制或创建方提供的释放函数。宿主不会 `free` 插件对象。

### 4.7 版本与结构体大小协商

1. 版本高 16 位为主版本，低 16 位为次版本。清单主版本不符或最低次版本高于宿主时跳过加载。入口参数和 `host->abi_version` 均为宿主最高支持版本。初始化不得依赖完整新结构才能读取公共的两个 `uint32_t` 字段。
2. 宿主清零自己分配的 `rp_plugin_api`，填入 `struct_size = sizeof(rp_plugin_api)` 和最高版本。插件先保存容量并验证双方必要前缀，再选择双方支持的最高共同次版本。无交集返回 `RP_E_ABI`。1.0 各结构的必要前缀到本文列出的最后一个字段为止，可空字段也要占位。
3. 输入表由提供者填写实际可读长度和版本。输出结构由调用者先清零并填容量、版本，被调用者逐字段写入完整可容纳的部分，返回实际有效字节数及选定版本。不得用本地 `sizeof` 覆盖较小的调用者缓冲。`get_info`、`page_info` 同样遵循此规则。输出对象指针和普通标量无需头部。
4. 对公共头部之后的任何字段 `f`，先验证表指针、主版本、协商次版本是否支持该字段以及 `struct_size >= RP_END(T, f)`，再读取并检查函数指针。输入表可以比协商版本新，只读共同前缀。次版本只能尾部追加可选字段。不得移动、复用旧字段、扩大内嵌联合体或改变旧语义。新增必需行为升主版本。
5. 例如未来 1.1 在 `rp_host_api` 尾部追加可选日志函数。1.0 插件在 1.1 宿主上选择 1.0，忽略日志。兼容 1.0 的 1.1 插件在旧宿主上不得读取尾部。依赖日志才能工作的版本须声明 `min_minor = 1`。结构长度充足也不能绕过版本检查。
6. 初始化失败由插件自行回滚，宿主不调用 `shutdown`。初始化成功须返回完整、可用的销毁入口。后续枚举或清单核对失败时，通过已验证的 `shutdown` 清理一次。若成功返回的表本身损坏，禁止调用未验证指针，将模块停用并保留至进程退出。

## 5. 调度、取消与退出

### 5.1 一次读取的执行顺序

以下以 Windows PDF 翻页为例。箭头表示跨线程提交或完成通知。同步等待只发生在插件工作线程，结果通知不依赖 GUI 消息泵。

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
| `rp_report`、`rp_device` | 单次运行由宿主借出 | 返回即失效，保留的快照由宿主拥有 |
| `buffer`、`pixels` | 发起方分配并保证容量 | 同步调用返回即停止访问，禁止把借用地址放入异步结果 |

取消以任务为单位，不能把插件的取消操作映射为全局 `backend_cancel()`。待执行请求从队列摘除并完成一次。已开始的读取待当前驱动调用返回，再丢弃数据并完成取消。等待者退出前须确认后端不会再写入调用者缓冲，或使用由请求独立持有的中转缓冲。单次阻塞 I/O 和不合作的进程内插件无法保证即时中止。

### 5.3 卸载、退出与失败恢复

1. 用户请求卸载来源时，将来源及依赖它的子镜像标记为关闭中，拒绝新引用。若仍有活动查看器，提示关闭相关会话或放弃卸载。物理移除直接使旧代次失效，后续读取返回 `GONE`。禁止用同名的 `loop0` 或 `hd0` 重新绑定旧流。
2. 退出时先停止新命令、取消任务、唤醒排队等待者。GUI 异步等待，不在后端停机后等待仍依赖它的插件。执行完 `close`、释放所有流、等待后端关闭文件并回收来源引用，之后再卸载相应设备。
3. 仍有流引用或插件调用未返回时不得强制释放代码或共享内存。正常路径按初始化逆序调用 `shutdown`，回收工作线程，再停止 Rover 后端并结束进程。首版不提供热重载。
4. 普通错误仅影响当前处理器。进程内崩溃可能终止整个宿主。启动禁用选项用于恢复。独立进程阶段才引入超时终止和单插件崩溃恢复。

## 6. 插件开发与验证示例

以 `org.fsrover.entropy/file` 为例。该 Inspector 无扩展名限制，由用户主动运行。开发者只需处理逻辑字节和结果，不接触窗口、磁盘路径或 GRUB。

```text
init       校验版本、容量和服务，提供一个 Inspector 描述
inspect    取得 max_read 和 size，清零 256 个 uint64 计数器
循环        检查取消，以 min(max_read, 256 KiB) 调用 read_at
            失败则返回原始状态，成功且 got 为 0 则结束
            累加实际字节，检查偏移溢出，按 got 推进并报告进度
提交        发布总字节数与每字节 Shannon 熵，返回最后的报告状态
shutdown   释放本模块资源
```

计数为 `nᵢ`、实际总字节数为 `N` 时，对非零项计算 `pᵢ = nᵢ / N`，结果为 `−Σ pᵢ log₂(pᵢ)` bit/byte。空文件显示“无数据”，全零非空文件为 0，每种字节恰好各出现一次为 8。已知大小与实际读取量不符时将结果标为不完整，不发布完整报告。熵值仅描述字节分布，不据此断言文件已加密。

开发者验证接口时，按顺序提取本文第 4 节六段 C 声明到临时头文件。分别用 C 和 C++ 模式检查宿主及定义 `RP_BUILD_PLUGIN` 的插件视角。语法检查不能证明函数签名以外的运行行为。P1 还需要单独编译模块并从真实宿主加载，核对导出符号、结构体字段偏移、返回状态和资源回收。

## 7. 分阶段实施与验收

P1 已提供 Windows 实验性基础，P2 已验证连续读取和报告语义，P3 已接入 PE、EXIF 结构化检查和 HEX 联动，P4 验证长寿命 Viewer，P5 验证设备访问。P6 复用已验证的接口，P7 独立演进。每阶段保留可禁用的新路径，达到替换条件前保留原有入口。

### P1　SDK、管理器与后端桥接

当前实现由 [Windows 管理器](FsRover/pluginhost.cpp)、[GUI](FsRover/plugindlg.cpp)、[后端](FsRover/backend.cpp) 和 [共用模型](common/plugin) 组成。以下限制适用于 P1。

- 仅从本地固定磁盘、临时目录外的程序目录发现 `plugins/<目录>/plugin.json`。提权会话采用第 3.3 节的随包校验策略。启用仅限本次会话，按需加载前重新核对清单和 DLL 集合。关闭入口不会热卸载。
- Windows 模块名使用 ASCII 字母、数字、点、下划线或连字符，以 `.dll` 结尾。最多扫描 256 个包，每包最多 128 个 DLL。仅 Inspector 可执行，手动选择时扩展名匹配项优先。P1 以文本显示报告，P3 起使用结构化视图。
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
按 `min(max_read, 256 KiB)` 分块，使用 256 个 64 位计数器。非空文件输出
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

### P4　PDF Viewer

- 确定渲染库并记录来源、版本、许可证、平台产物及更新方式。实现打开、尾部索引读取、分页、缩放、分块渲染、取消和缓存。首版对需要未提供功能的文档明确报告不支持，不静默生成临时明文文件。
- 覆盖多页、旋转、透明、超大页面、损坏和受口令保护的 PDF，比较独立阅读器的页数、尺寸和代表性页面。分别测量首次可见页面、重复翻页、后端打开次数及峰值内存。连续缩放、关闭和卸载时不得显示旧像素或遗留流。
- 进程内原型限定为受信任包与受控样本。面向不可信文档默认开放复杂解码器前评估 P7 隔离条件。

### P5　SMART DeviceTool

- 将现有 libcdi 绑定、扫描会话和查询移动到可信插件。报告保留型号、容量、健康、温度、属性状态和十六进制切换。首次扫描异步，刷新不重扫全部设备。迁移前后用同一设备比对，再决定移除旧实现。
- 保持 `FSROVER_ENABLE_ADMIN_FEATURES` 与 `FSROVER_EMBED_DOKAN` 独立。同步 [MSBuild](FsRover/FsRover.vcxproj) 与 [发布工作流](.github/workflows/msbuild.yml)，核实 x64、x86、ARM64 分别使用 `libcdi.dll`、`libcdix86.dll`、`libcdiaa64.dll`。插件私有目录、运行产物和最终 ZIP 一致，禁用或缺库不形成必需依赖。
- 验证无宿主盘模式、普通权限、管理功能关闭、DLL 缺失或导出残缺、设备拔出和盘号复用。实盘验证分 SATA、NVMe、USB 桥记录，确认提取期间菜单和刷新仍可用。模拟回包不能代替实盘结果。后续 NVMe 服务与 Flash ID 按设备逐项验收。

### P6　GTK 与 CLI

- 在 [CMake](CMakeLists.txt) 接入 SO 与共用代码，保持 GTK 可选。GtkRover 适配页面和结构化报告。CliRover、LinuxRover 拟提供 `--inspect <插件ID/处理器ID>` 与 `--json`，沿用现有输入路径语法。仅显式检查命令加载模块，普通列目录和 FUSE 启动不触发插件。
- 对同一真实镜像及嵌套文件比较 Windows 与 Linux 的结构化数据、状态和偏移。CLI 成功返回 0，失败返回非零，诊断走 stderr，JSON 只在成功时写完整结果。分别验证 Linux CLI、GTK 交互和受影响的挂载路径。未安装 GTK 时仍可构建 CLI。

### P7　独立进程与后续扩展

- 为复杂解析器增加独立宿主。由子进程在本地实现同一 SDK 函数表，IPC 只传带长度、版本、请求 ID 和对象代次的消息。通过受限 ID 代理流与取消，分块传报告，受限共享缓冲传像素。禁止序列化 C 指针、函数地址或整个本机结构体。
- 父进程校验消息类型、长度、范围、对象归属和资源预算。另行配置低权限、文件及网络访问限制。子进程崩溃、超时、非法响应或提前退出应只终止本会话，释放流和共享缓冲，主窗口与其他插件仍能使用。单独验证限制是否实际生效。
- 原生 Win32/GTK 子窗口、配置服务和需要真实路径的 `materialize` 均另设可选扩展，不占用 1.0 必需字段。临时文件方案须明确用户授权、解密内容策略、配额、权限、正常及异常退出清理后再开放。

## 8. 发布与 ABI 冻结条件

| 检查项 | 允许标记完成的证据 |
|---|---|
| ABI | P1～P5 的三类实际模块均能脱离宿主源码，使用 SDK 及各自的依赖独立编译。Windows 三架构和 Linux x64 分别保存结构大小、对齐、字段偏移和导出清单。执行新旧宿主与插件交叉加载。若 Linux 接入尚未验证，只标记 Windows 范围 |
| 构建与发布 | Windows Release x64、x86、ARM64 零警告零错误。管理与挂载开关组合、无插件、缺可选依赖及解压后 ZIP 均核对。Linux 分别记录 CMake Release、CLI 和可用的 GTK 目标 |
| 真实路径 | 记录输入来源、文件哈希、独立参照、前端、架构、设备或镜像类型与复现步骤。将合成测试、GUI 交互、实际挂载、实盘结果和远程 CI 分开报告 |
| 失败恢复 | 加载失败不影响基础浏览，拒绝越权入口，取消、重复开关、卸载和退出不遗留请求及文件引用。独立进程隔离只在 P7 验收后声明 |
| 文档与维护 | 随实现同步 SDK 示例、README、GUI 帮助、翻译、第三方许可和验证记录。冻结时发布头文件、清单规范、兼容矩阵与变更记录，后续每次变更运行旧二进制回归 |

冻结前优先用实际插件验证设计，避免把某个渲染库、设备库、C++ 容器或宿主线程实现固化到公共 ABI。发布后同一主版本保留既有字段、数值、所有权和线程语义，无法兼容时另起主版本。
