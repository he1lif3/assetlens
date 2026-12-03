# AssetLens — 内网资产梳理与展示

一个面向**防守方**的内网资产盘点工具：主动探测存活主机与开放端口，识别服务、产品与版本，提取 Web/服务指纹，统一入库并以看板形式展示，支持一键导出资产清单用于漏洞自查。

> **使用边界**：仅用于你已获授权的企业内部网络。工具只做只读探测（TCP 连接、普通 HTTP GET、协议 Banner 读取），**不做爆破、不做漏洞利用、不写入目标系统**。请自行控制扫描速率并遵守内部变更管理流程。

---

## 它能解决什么

- 内网到底有哪些 IP、哪些系统、开了哪些端口——一张清单说清楚
- 端口背后跑的是什么服务、什么产品、什么版本（如 `8080 → Jenkins 2.441`）
- Web 应用是什么（CMS / OA / 中间件 / 框架 / 设备控制台），带命中证据
- **和上一轮比变了什么**：新开的端口、消失的服务、版本升级——漂移一眼可见
- **版本自动关联 CVE**：不用导出 CSV 人工比版本号，直接给出受影响资产清单（含 KEV / EPSS / GHSA / 公开利用线索）
- **情报定期保鲜**：配一个「关联计划」，让漏洞结论每天/每周自动更新，不必每次全量重扫

## 界面结构

左侧是固定导航栏，功能按页面拆开，不堆在一个长页面上：

| 分组 | 页面 | 内容 |
|---|---|---|
| 资产 | **资产清单** | 筛选、搜索、详情抽屉（含 TLS 证书）、产品官方图标 / 站点图标（有优先级）、导出 CSV/JSON |
| 资产 | **资产趋势** | 按定时任务看存活主机、开放服务、Web 服务、关联 CVE 的逐轮折线 |
| 风险 | **漏洞自查** | 版本→CVE 结论、等级/KEV 筛选、受影响资产 |
| 操作 | **发起扫描** | 目标、端口集预设、扫描量预估、资产分布图 |
| 操作 | **定时任务** | 扫描计划（模板 + 频率）：每天/每周/固定间隔自动扫描，可选自动关联 CVE |
| 操作 | **关联计划** | CVE 关联计划（频率 + 独立排期）：定期自动跑情报关联，不重新扫描 |
| 操作 | **消息推送** | 通知渠道（企微/钉钉/飞书/Teams/微信/Webhook/邮件）+ 新资产/新漏洞规则 + 推送历史 |
| 操作 | **扫描历史** | 每轮扫描的目标、端口集、来源（手动/定时）、结果，点「趋势」直达该计划的走势 |
| 操作 | **指纹库** | Web / 服务指纹、端口映射、端口集清单，支持手动添加自定义规则并热加载 |
| 系统 | **用户管理** | 账号增删改、角色（只读/运维/管理员）、重置口令、登录与变更留痕（仅管理员可见） |

侧栏底部常驻概览（存活主机 / 开放服务 / Web 服务 / 已识别产品 / 离线服务 / CVE 高危）与指纹库规模，导航上直接显示待关注数量（CVE 条数）。地址栏支持 `#cve`、`#trend`、`#finger`、`#scan`、`#schedule`、`#notify`、`#history` 直达，刷新后停留在原页面；窄屏（≤900px）导航自动折成顶部横排。

## 技术栈

| 层 | 选型 | 说明 |
|---|---|---|
| 扫描引擎 | Python 3.10+ / asyncio | 异步并发 TCP 探测，单目标异常隔离 |
| Web/API | FastAPI + 原生 JS 看板 | 无前端构建步骤，改完即生效 |
| 存储 | SQLite (WAL) | 单文件，零运维，适合 < 500 IP |
| 指纹库 | YAML 规则文件 | 端口映射 / Web 指纹 / 服务 Banner 三类，可自由扩展 |
| 交付 | Docker 镜像 | 指纹库、前端、配置全部打进镜像，服务器端拉取即用 |

参考了 [巡风](https://github.com/ysrc/xunfeng) 的资产识别+插件化思路、[BeeScan](https://gitee.com/lidongyi18/BeeScan-web) 的扫描端/展示端流程、[TideFinger](https://github.com/TideSec/TideFinger_Go) 与 [DBJ](https://gitee.com/x1hy9/DBJ) 的指纹组织方式，以及 Wappalyzer / WhatWeb 的 Web 指纹特征思路（**仅参考思路，未复制其源码或规则数据**）。

---

## 端口集预设（扫描页下拉菜单）

扫描页「端口集」下拉由 `fingerprints/profiles.yaml` 驱动，改文件重启容器即可生效，无需改代码。内置五档：

| 预设 id | 名称 | 覆盖范围 | 适用场景 |
|---|---|---|---|
| `common` | 常规 · 快速摸底 | 指纹库 `common_ports` | 首次摸底、快速核对 |
| `web` | Web 应用 · 管理后台 | 指纹库 `web_ports` | 只盘 Web 资产台账 |
| `enterprise` | 企业级 · 内网常见服务 | 全部已编目端口 + 域控/数据库/中间件/运维/容器/VPN/工控 | **日常资产梳理主力集** |
| `audit` | 漏洞自查 · 高危暴露面 | 边界/VPN、Java 中间件、未授权数据库与缓存、远程管理口 | 严重漏洞公布时优先扫 |
| `full` | 全端口 · 1-65535 | 完整 TCP 端口 | 单台/小网段深度排查 |

- 「企业级」用 `source: port_services` 引用指纹库全部已编目端口，**规则库扩充后自动带入**，不用手动维护端口列表。
- 下拉选「自定义表达式…」即可手写 `22,80,443,8000-8100`；反过来手动改输入框，下拉会自动跳到「自定义」。
- 选中后下方会显示该预设说明和**预计探测量**（主机数 × 端口数）；全端口或超量时变橙/红警示并在开始前二次确认。
- `config.yaml` 的 `scan.max_probes`（默认 2,000,000）是单次扫描连接总数上限，防止误选全端口 + 大网段打爆内网；需要更大范围时请拆分批次，或调高该值（环境变量 `ASSETLENS_MAX_PROBES`）。
- CLI 同样支持预设：`python -m assetlens scan -t 10.0.0.0/24 -p enterprise`。

自定义预设示例（追加到 `profiles.yaml` 的 `profiles` 列表）：

```yaml
  - id: ot
    name: 工控网段专用
    description: 只扫产线常见协议
    ports:
      - "102,502,1883,44818,47808,4840,2404"
```

预设支持 `source`（`common_ports` / `web_ports` / `port_services` / `full`）、`include`（组合其他预设）、`ports`（端口表达式列表）三种来源，合并去重后升序排列。

---

## 定时扫描计划（扫描模板 + 排期）

「定时任务」页把 **目标网段 + 端口集 + 并发** 存成一份计划，按频率自动触发扫描，配好之后不用每天手点。计划同时充当**扫描模板**：列表里的「载入」可以把它一键填回「发起扫描」页，改两个参数再单跑一次。

| 频率类型 | 说明 | 示例 |
|---|---|---|
| `daily` | 每天固定时刻 | 每天 02:00 |
| `weekly` | 每周指定几天 + 时刻 | 每周一、四 21:30 |
| `interval` | 固定间隔（5 分钟 ~ 30 天） | 每 12 小时 |

每个计划还可以单独勾选：

- **扫描完成后自动关联 CVE 情报** —— 扫完立刻跑一轮 NVD/KEV/EPSS 关联，台账和漏洞结论同步更新（CVE 有缓存，重复查同一个 CPE 不重复占配额）
- **保存后启用** —— 不启用就只是一个模板，不会自动跑

### 调度是怎么跑的

调度器是 Web 进程内的常驻协程（不依赖宿主机 cron，容器内也能用），每 `schedule.tick_seconds`（默认 20 秒）检查一次到期计划：

- **不并行**：正在扫描或正在关联 CVE 时，到期的计划顺延 5 分钟重试，不会叠加两轮扫描把内网打爆
- **不补跑风暴**：停机/重启后，错过执行时间超过 `schedule.catch_up_minutes`（默认 60 分钟）的轮次直接跳过，只提醒不执行；60 分钟以内则照常补上
- **不重复触发**：计划一触发就先把 `next_run_at` 推到下一轮，写完才启动扫描
- **失败自愈**：目标写错、端口表达式被改坏导致计划不可用时，自动停用并在「上次执行」里写明原因，不会每 20 秒报一次错
- **运行留痕**：扫描历史里「来源」列会标出定时计划名，`trigger_type=schedule` 也进了 `scan_runs` 表

> 调度器跑在应用进程内，因此**只用单 worker 启动**（默认 `python -m assetlens serve` 就是单进程）。若改成 `--workers 2` 以上，会出现同一计划被多个进程同时触发。

### 相关配置（config.yaml）

```yaml
schedule:
  enabled: true            # 总开关，关掉后计划保留但不再触发
  tick_seconds: 20         # 检查间隔（5-300 秒）
  catch_up_minutes: 60     # 停机后多久以内还补跑；0 表示错过就跳过
  auto_cve: false          # 新建计划时「自动关联 CVE」的默认勾选
```

对应环境变量：`ASSETLENS_SCHEDULE_ENABLED`、`ASSETLENS_SCHEDULE_TICK`、`ASSETLENS_SCHEDULE_CATCH_UP`。

### 计划状态怎么读

列表里「上次执行」会显示 `done` / `cancelled` / `error` / `skipped` 四类结果：

- `done`：完整跑完（只有完整跑完的扫描才会生成快照，进入资产趋势）
- `skipped`：因上一轮未结束、探测总量超限或错过执行窗口而顺延，`跳过 N 次` 会累计
- `error`：执行失败或计划已失效（失效时计划会被自动停用并写明原因）

## CVE 关联计划（定期自动关联）

「关联计划」页独立于扫描计划：只按频率重跑情报关联，**不重新扫描资产**。适合"资产变化不大、但漏洞情报每天在更新"的场景——让 GHSA / OSV / PoC / KEV 结论定期保鲜，而不用每次都全量扫一遍。

- 频率同样支持 **每天 / 每周 / 固定间隔**，表单实时预览"下次执行"
- 与扫描计划共用同一套进程内调度器，但排期存在独立的 `cve_schedules` 表，互不干扰
- 与扫描任务、手动关联**互斥**：任一任务在跑时，到期的关联计划顺延 5 分钟，不叠加、不重复占 NVD 配额
- 行内「运行」可立即插一轮（不改既定排期），跑完自动跳到漏洞自查页看结果
- 原来的「扫描完成后自动关联 CVE」勾选仍然保留，两条路径按需选用
- 服务器停机重启后按 `next_run_at` 继续；错过太久（超过 `schedule.catch_up_minutes`）不补跑

## 资产趋势：按定时任务看每轮走势

每轮扫描完成时把结果固化一份**快照**（`service_snapshots`），趋势页选一个**定时任务**，就把它的多轮快照连成一条线：

| 折线指标 | 取值 | 关心什么 |
|---|---|---|
| 存活主机 | 该轮快照里出现过的不同 IP 数 | 网段里机器变多/变少、整机失联 |
| 开放服务 | 快照条目数（`IP:端口`） | 暴露面整体是收是放 |
| Web 服务 | 常见 Web 端口，或指纹识别为 http/https 的服务 | 页面/接口类暴露面 |
| 关联 CVE | 该轮资产按当前情报库回溯匹配到的漏洞数 | 与版本升级、组件更换的联动 |

页面从上到下：

- **4 张 KPI**：最新一轮的主机 / 服务 / Web / CVE，并标出相对上一轮的变化
- **每轮走势折线图**：顶部切换指标看同一计划的历史；每个指标单独一套纵轴刻度，避免「2 台主机」和「40 个漏洞」挤在一张图里被压平
- **服务 Top 10**：最新一轮的服务类型排行，右侧带相对上一轮的增减
- **每轮增减**：最近 12 轮的新增 / 消失 / 属性变化分组柱状图
- **轮次明细**：逐轮时间、主机、服务、Web、CVE 与变化数，新的一轮排在最上面

**为什么只选定时任务、不选任意两轮**：计划把「目标 + 端口集」固定下来，轮次之间才可比；任意两轮相减只会得到「这轮没扫那个端口」这种噪音。跨计划更是如此——每日巡检只扫 22 端口，全量扫描扫 2000 个端口，相减会把 1900 多个端口全判成「消失」。

边界与口径：

- 扫描历史里点某行的「趋势」，直接跳到该轮所属计划的走势页
- 计划的目标/端口集被改过：对应轮次在明细表里标「范围变更」，折线说明里也会提示不要跨这些点比较
- CVE 数按**当前**情报库回溯计算到每一轮，不代表那一轮当时已披露的漏洞数量
- 只对**完整跑完**的扫描建快照；中途取消的扫描范围不全，不进趋势
- 手动扫描不进趋势（目标临时拼的，连不成线）；要长期跟踪就把范围存成定时计划，哪怕一周一次

### 离线判定

服务不是「这一轮没扫到」就立刻判死，而是累计未命中：

- 只有**该 IP 和该端口都在本轮扫描范围内**、且本轮没探测到，才计一次未命中（`miss_count`）
- 连续 `drift.offline_after`（默认 **2**）轮都没出现，才标记 `state=offline`
- 一旦重新探测到，立即恢复在线并清零计数
- 离线资产**不计入**首页统计，清单默认只看在线（可切「仅离线 / 全部状态」），详情里会写明「连续 N 轮未发现」

> 缩小范围扫描（比如只扫一个网段）不会误杀其它网段的资产——范围外的服务不参与未命中计数。

---

## 资产清单：合并视图与版本区间筛选

### 同一 IP 合并成一行

清单默认「按 IP 合并」：一台机器一行，端口做成 chip 平铺（`80 http`、`445 smb`、`3306 mysql 5.7.25`），版本贴在端口后面一一对应，不会张冠李戴。

- 端口多时只显示前几个，其余折成 `+N 个`；点 IP 或 `+N` 展开该 IP 的完整端口子表
- 点端口进原有详情抽屉（TLS / 指纹 / Banner / 关联 CVE 都不变）
- 右上角可切「按服务明细」，回到一行一个 `IP:端口` 的老视图
- **CSV / JSON 导出不受影响**，始终是服务级明细

合并不是前端把当前页拼一下——那样分页和计数都会错。实现是**后端按 IP 聚合**：先按服务级条件筛选（含下面的版本区间），再按 IP 分组，**分页按主机数算**（上千条服务可能只对应几百台主机），IP 按数值排序（`10.0.0.10` 排在 `.9` 之后，不是字符串序）。两个视图共用同一套筛选条件构造，行为一致。

### 按组件版本区间筛选

漏洞公告写「nginx ≤ 1.31 受影响」时，直接反查这一类资产：清单工具栏填 `组件名 + 比较符 + 版本号`，支持 `≤` `<` `=` `≥` `>` 五种比较，选完实时提示当前条件（如「筛选：nginx ≤ 1.31」）。

版本比较**必须按语义比，不能比字符串**——`1.9` 的字符串序大于 `1.31`，但语义上远小于。所以：

- 按数字段逐段比较，缺失段补 0（`1.31` = `1.31.0`）
- 支持 `v` 前缀、前导零老写法（`003.008` = `3.8`）
- 识别预发布标记并降级排序：`dev < alpha < beta < rc < 正式版`（`1.2.3-rc1 < 1.2.3`）
- 发行版后缀不干扰（`1.2.3-ubuntu` = `1.2.3`）

实现上不是查出来再在内存里筛，而是把比较函数注册成 **SQLite 自定义函数 `vercmp`**，让 `WHERE`、`COUNT`、分页全在 SQL 层正确工作。合并视图下筛选时，命中的端口 chip 高亮、不命中的淡显（按服务过滤，与明细视图行为一致）。

---

## 资产详情：TLS 证书与站点图标

### TLS 证书详情

HTTPS / SMTPS / IMAPS 等 TLS 端口握手后，会把服务器证书解析出来一并入库，详情抽屉里单独一块「TLS 证书」：

| 字段 | 说明 |
|---|---|
| 主体 / 颁发者 | CN、O、OU（内部系统常见自签，颁发者与主体相同会标「自签名」） |
| 有效期 | 起止时间 + 剩余天数；已过期标红，30 天内标橙 |
| SAN | 证书覆盖的域名与 IP（判断证书是否真的对这个地址有效） |
| 序列号 / 签名算法 / 公钥 | 例如 `sha256WithRSA` / `RSA 2048`、`ecdsa-with-SHA256` / `EC P-256` |
| 协议 / 套件 | 协商出的 `TLSv1.3 / TLS_AES_256_GCM_SHA384` |
| SHA256 | 证书 DER 的 SHA-256 指纹，可直接与运维手上的证书比对 |

实现上**没有引入 cryptography 依赖**：`assetlens/x509.py` 用纯 Python 解析 DER（Name / Validity / SAN / SPKI / 签名算法），解析失败只返回空，绝不影响扫描主流程。资产清单里只在「过期 / 30 天内到期 / 自签名（且不在 30 天内）」时打标，避免整列都是绿色噪声。

CSV 导出会带上 `tls_issuer` / `tls_not_after` / `tls_days_left`，可以批量核对哪些证书要过期。

> 只做 TLS 握手读证书，**不校验证书链、不发起任何需要认证的请求**。

### 资产图标：先看产品官方图标，再退回站点图标

识别到产品后，在资产清单、详情抽屉里显示 16×16 图标，按固定优先级取：

| 顺序 | 来源 | 说明 |
|---|---|---|
| 1 | 产品官方图标（`web/static/product-icons/`） | 身份确定的程序，用厂商图标。所有 nginx 不管什么版本、哪台机器，都是同一个绿色徽标 |
| 2 | 目标站点自己的 favicon（`data/icons/`） | 产品没收录进图标库时，退回这台机器真正返回的图标 |
| 3 | 都没有 | 不显示图标，只留产品名文字（Telnet、SMTP 这类协议本来就没有厂商图标） |

产品图标：
- 映射表 `fingerprints/product_icons.yaml`：识别到的产品名 → 图标文件，精确匹配（`Apache HTTP Server` 和 `Apache Shiro` 是两个条目，不做模糊猜测）
- 图标取自厂商官网 favicon，**随镜像一起分发**，内网机器不需要联外网；刷新用 `python tools/fetch_product_icons.py --force`
- 图标文件缺失时自愈：产品图标 404 会自动退回该机器的站点图标，再失败就隐藏，不留破图
- 老数据不用重扫：产品图标是接口返回时按产品名实时补的

站点图标（扫描时采集，仅在没匹配到产品图标时展示）：
- 扫描到 HTML 响应时顺手取页面声明的 `link rel=icon` 或 `/favicon.ico`，按内容哈希存到 `data/icons/`（同一张图只存一份）
- 只接受 ICO / PNG / GIF / JPEG，**SVG 不存**（可内嵌脚本），单文件上限 64 KB
- 文件名是 SHA-256 前 20 位，`/api/icon/{name}` 有严格正则校验，杜绝路径穿越
- 接口走只读放行（`<img>` 标签没法带认证头），只暴露图标文件本身

## 漏洞自查：版本 → CVE 自动关联

不用再导出 CSV 人工比对版本号。「漏洞自查」页点一次「关联 CVE 情报」，会把每个 `产品 + 版本` 映射成 CPE，去 [NVD](https://nvd.nist.gov/) 拉该产品的全部 CVE，再用本地版本比较判断你的版本是否落在受影响区间里。

### 数据来源

| 来源 | 用途 | 缓存 |
|---|---|---|
| NVD CPE API | 产品名 → `vendor:product`（如 `nginx` → `f5:nginx`、`nginx:nginx`、`igor_sysoev:nginx` 三个命名空间） | 30 天 |
| NVD CVE API | 按 CPE 前缀拉取带版本区间的 CVE | 24 小时 |
| CIRCL CVE API | 拉厂商 CNA 的原始版本区间，用于「新 CVE 补漏」（见下） | 30 天 |
| CISA KEV | 已在野被利用的漏洞目录，命中会打 `KEV` 标记并排在最前 | 7 天 |
| FIRST EPSS | 未来 30 天被利用概率，用于同等级内排序 | 12 小时 |

**多源情报富化**（在 NVD 结论之上叠加，不改变"是否受影响"的判定，只补充处置线索）：

| 来源 | 用途 | 补充信息 | 缓存 |
|---|---|---|---|
| GitHub Advisory | 按 CVE 反查 GHSA 编号、修复版本、审核状态 | `ghsa_id` / `ghsa_url` / `fix_version`（随结论返回，供 API 与二次开发使用） | 30 天 |
| OSV.dev | 反查别名与 CVSS 向量，交叉验证；GHSA 缺失时补位 | 同上 | 30 天 |
| ExploitDB / PoC | 从 NVD references 的 `Exploit` 标签提取公开利用链接（零额外请求） | `exploit_ref`（公开利用链接） | 随 NVD 缓存 |

> 看板上 CVE 编号列**只保留 `KEV` 一个标记**——GHSA / PoC / 已修复这些标签实测价值低于干扰，已从界面撤掉，但数据仍在 API 返回里，需要时可以直接取。
>
> 富化是"锦上添花"：GitHub 匿名限额 60 次/小时，所以 `cve.enrichment.max_cves` 默认只富化前 100 个 CVE，且结果缓存 30 天；配了 `github_advisory.token` 可提到 5000 次/小时。某源失败只记进"失败提示"，不影响主结论。

### 产品名 → CPE：三层映射，不再靠"记得手工补"

NVD 的 CPE 命名极不统一，同一个产品可能散在多个命名空间：nginx 有 `f5:nginx`、`f5:nginx_open_source`、`nginx:nginx`、`igor_sysoev:nginx` 四个，且 `f5:nginx` 与 `f5:nginx_open_source` **互不相交**——只查前者会整条漏掉只挂在后者的新 CVE。而 vendor 与产品名经常毫无字面关系（`hashicorp:vault`、`ibm:websphere_mq`）。

早期做法是一张手工白名单 `fingerprints/cpe_map.yaml`，问题在于**加指纹和加映射是两件事**，没人会记得同步，于是每加一个产品就欠一笔债，直到某个 CVE 突然消失才被发现。现在改成三层：

| 层 | 文件 | 谁写 | 优先级 |
|---|---|---|---|
| 手工映射 | `fingerprints/cpe_map.yaml` | 人 | 最高，覆盖自动表 |
| 自动映射 | `fingerprints/cpe_map.auto.yaml` | 刷新时自动生成 | 次之 |
| 未映射清单 | `data/cpe_unmapped.json` | 刷新时自动生成 | 页面上展示，等你确认 |

**自动表怎么来的**：映射表里没有的产品，用 NVD CPE 搜索取候选，按「产品名 + 厂商名」双重校验打分，只有 ≥80 分的才采用，并记进 `cpe_map.auto.yaml`，下一轮直接命中、不再消耗 NVD 请求。文件带 `rule_version`，打分逻辑升级后旧表自动失效重建，不会把历史误判一直固化。

**为什么必须校验 vendor**：NVD 里 `gofiber:django` 的 product 就叫 `django`，但那是 Go 的 Fiber 中间件；`django-cms:django_cms`、`micropyramid:django_crm` 更是独立的 CMS/CRM。只看产品名的旧规则会把它们的漏洞全算到 Python Django 头上。现在的规则是：

- 产品名完全一致 **且** vendor 与产品名同源（`djangoproject`、`django_project`、`elastic` 之于 `elasticsearch`）→ 100 分，采用
- 产品名以产品名开头，且 vendor 恰好就是产品名（`nats:nats_server`）→ 80 分，采用
- 产品名以产品名开头，但 vendor 是第三方（`django-cms:django_cms`）→ 70 分，不采用
- 产品名一致但 vendor 无关（`gofiber:django`）→ 60 分，不采用

宁可漏也不认：认错会往告警里塞别人的漏洞，比漏报更难排查。

**看到未映射清单怎么办**：漏洞自查页会列出「N 个产品未能确定 CPE 映射」，每项带上 NVD 候选和命中条数。确认该认哪个后写进 `cpe_map.yaml` 即可永久生效；确认「不该关联」的（工业协议、纯信令）写空数组 `[]` 明确表态，之后不再提示。

> 已知盲区：vendor 与产品名完全无关的产品（`hashicorp:vault`、`ibm:websphere_mq`）自动推断认不出来，必须人工写死——这类是 auto 表的天然边界，只能靠未映射清单暴露出来。

### 新 CVE 补漏：抢在 NVD 回填 CPE 之前

刚披露的高危 CVE 常常「查不到」——不是情报源没有，而是 **NVD 已收录描述和评分，但 `configurations`（CPE 版本区间）还没回填**，分析员回填通常滞后数天。而主链路是按 CPE 查的，区间为空就匹配不到任何资产。

为此加了一条独立补漏通道，**不改动主链路**：

1. 用 NVD `keywordSearch` 按**描述文本** + 发布日期窗口发现近期 CVE（不依赖 CPE，所以刚披露的也能抓到）
2. 只挑「NVD 还没有 CPE 区间、且主线没覆盖」的
3. 从 CIRCL 拉**厂商 CNA 原始记录**（CVE 5.x 里的 `affected[].versions`，带 `version` + `lessThan`）——这正是 NVD 缺失、GitHub Advisory 也没给的东西
4. 转成区间复用现有版本比较逻辑，结论的 `confidence` 标 `cna`

工程上两个必须处理的坑：

- **CNA 区间要按 `affected` 条目（产品线）分组**，不能拍平。比如某条记录同时列了 NGINX Plus（`37.x`、`R33` 起）和 Open Source（`1.x`），拍平后 Plus 的开放区间会把 OSS 的 `1.32` 误判成受影响。
- **keywordSearch 是按描述搜的**，会命中「描述里提到 nginx、实际漏洞在别的产品」的 CVE。它们常用单个版本号 `"0"` 且无 `lessThan` 编码，直接转成 `0 -> *` 会把所有资产一网打尽。所以：产品名/厂商必须**整词命中**才参与判定（不命中就整条跳过，不做 fallback）；单版本无 `lessThan` 按**精确版本**处理；开放区间起点非数字时不参与全覆盖判断。

配置在 `config.yaml`：

```yaml
cve:
  new_cve:
    enabled: true
    lookback_days: 7    # 只补最近 7 天发布（NVD 一般几天内回填，窗口不必大）
    cache_hours: 6      # keywordSearch 缓存
    cna_cache_hours: 720  # CNA 区间缓存（历史区间基本不变）
```

补漏失败（CIRCL 超时、解析异常）只记进「失败提示」，不影响主线结论。

**结论可信度分三档，数据层直接标出来：**

| 档位 | 判定依据 | 展示 |
|---|---|---|
| 区间匹配 `range` | NVD 给出 `versionStartIncluding` / `versionEndExcluding` 等区间 | 正常显示 |
| 精确版本 `version` | CPE 里写死了具体版本 | 正常显示 |
| 全版本 `all` | CPE 是纯通配 `*` 且无任何区间（NVD 未回填版本） | **默认隐藏**，可勾选「含全版本结论」查看 |
| CPE 推断 | 产品名不在 `cpe_map.yaml` 里，靠 NVD keywordSearch 猜出 vendor | 标注「CPE 推断」 |

> 「全版本」这类结论会把十几年前的老 CVE 也算进来（例如 `cpe:2.3:a:openbsd:openssh:*` 无区间的条目），所以默认不展示，避免风险数虚高。真想看全量再勾选。

### 受影响资产怎么看

一个 CVE 常常命中几十台机器，全铺开会把表格撑变形。所以这一列**固定 300px、永远只占一行**：

- 最多显示 2 个 IP，剩下的收进 `+N 更多`
- 表格里只显示 IP（端口不挤占宽度），鼠标停在 IP 上能看到这台机器的端口
- 点任意 IP 或 `+N 更多` 打开完整清单：按 IP 归并、端口逐条列出；超过 6 个 IP 时带筛选框，可按 IP 段或端口过滤
- 弹窗里「复制 IP 列表」可直接贴进工单、封禁脚本或巡检表

### 准确性上做过的取舍

- **CPE 版本 `-` 不等于通配**。NVD 用 `-` 表示「不适用」，早先当成通配会命中一堆无关 CVE，已修正为不匹配。
- **不接受模糊产品名**。自动推断只认整词相同或 `产品名_` 前缀，否则宁可不关联——`samba` 曾被推断成 `sambar:sambar_server`（另一个厂商的产品），导致一堆误报。
- **一个产品查多个命名空间**。只查 `f5:nginx` 会漏掉登记在 `nginx:nginx` 下的条目，反之亦然，所以合并去重。
- **版本变了就清结论**。扫描发现某端口的产品/版本变化时，旧的 CVE 结论会被删除，不会让看板挂着「已经升级掉的版本」的漏洞数，需要重新自查。

### 配额与限速

NVD 无 API key 时限速 **5 次 / 30 秒**，所以所有请求串行排队（默认间隔 6.5 秒）。一轮关联的请求数 ≈ 产品数 + CPE 命名空间数，8 个产品的内网通常 10~20 次请求、1~2 分钟跑完；**结果全部落 SQLite 缓存**，第二次自查基本秒回。

申请一个免费 NVD API key（限速提到 50 次 / 30 秒）会快 8 倍：

```yaml
cve:
  nvd_api_key: "你的-key"
```

内网隔离环境无法出网时，可配置代理 `cve.proxy`（或环境变量 `ASSETLENS_CVE_PROXY` / `HTTPS_PROXY`）；完全离线时该功能只会用已有缓存。

> **边界**：这里只做公开情报 + 版本号区间的**静态比对**，不会去连接目标、不发验证包、不做漏洞利用。命中只代表「这个版本理论上受影响」，是否真的可利用必须人工复核。

---

## 消息推送：新资产 / 新漏洞通知

页面左侧「消息推送」分三块：**通知渠道 → 推送规则 → 推送历史**。渠道与规则都存在数据库里，改完立即生效，不用重启。

**渠道类型**

| 类型 | 说明 | 需要填 |
|---|---|---|
| 企业微信机器人 | 群机器人 Markdown 消息 | Webhook URL；加签时填 secret |
| 钉钉机器人 | 群机器人 Markdown 消息 | Webhook URL；加签时填 secret |
| 飞书机器人 | 自定义机器人文本消息 | Webhook URL；加签时填 secret |
| Microsoft Teams 群组 | Adaptive Card / MessageCard，按级别上色 | 频道「连接器 / Webhook」生成的 URL；无需 secret |
| 微信 · Server酱 | 经 Server酱 Turbo 转发到个人微信，Markdown 正文 | SendKey 完整地址，如 `https://sctapi.ftqq.com/SCTxxx.send`；无需 secret |
| 微信 · PushPlus | 经 PushPlus 转发到个人微信，Markdown 正文 | URL 填 `https://www.pushplus.plus/send`，token 填在「密钥」；或 token 放 URL |
| 通用 Webhook | 发给自建网关 / SOAR / 日志平台 | URL；收到 `{"title","text","markdown"}` |
| 邮件 (SMTP) | 收件人可多个，逗号分隔 | 收件人 + 展开的 SMTP（服务器/端口/账号/密码/发件人/STARTTLS） |

每种渠道都能点「测试」发送一条示例消息，结果写回渠道列表。

**邮件渠道的 SMTP 配置**：新建/编辑邮件渠道时，表单会展开 SMTP 配置区，直接填服务器、端口、账号、密码、发件人、STARTTLS 即可，**每个邮件渠道可以用不同的邮箱**。密码只存服务端，编辑时留空表示沿用原密码。

如果不想在每个渠道重复填，也可以配一个全局默认，作为所有邮件渠道的回退（渠道没填 host 时用它）：

```yaml
notify:
  smtp:
    host: "smtp.example.com"
    port: 25
    username: "alert@example.com"
    password: ""      # 用 ASSETLENS_SMTP_PASSWORD 注入，别写进文件
    from: "assetlens@example.com"
    starttls: true
```

**规则一：新发现资产**

- 触发时机：定时扫描完成后（手动扫描默认不触发，取消勾选「仅定时触发」才会推）
- 重点资产：IP、CIDR（`192.168.1.0/24`）、通配符（`10.0.*`）、子串；留空 = 全部资产
- 关键服务：服务名 / 产品名 / 版本关键词，或**纯数字按端口匹配**（如 `443`、`8080`）；留空 = 全部服务
- 事件：新主机 / 新服务与新端口，可只选其一
- 限定计划：可只绑定某几个定时任务，不选 = 全部计划

**规则二：新发现漏洞**

- 触发时机：一轮 CVE 关联成功后（手动关联默认不推，关联计划与扫描自动关联会推）
- 级别：严重 / 高危 / 中危 / 低危，可多选；不选 = 全部
- 可叠加条件：仅 KEV 在野利用、仅有公开利用线索（Exploit/PoC）、最低 CVSS、重点资产、关键服务
- 同一 IP/端口/服务在推送内容里列出，单条消息最多展示 20 项，其余提示去漏洞自查页看

**去重与边界**

- 同一个资产（`IP:端口`）或同一条漏洞（`service_id + CVE`）只推一次，重复扫描不会刷屏
- 漏洞用 `cve_findings.first_seen` 判定新旧，跨轮关联沿用首次发现时间；版本升级导致的旧结论清除后重新命中会算新发现
- 推送失败（网络不通、errcode 非 0、SMTP 认证失败）写入推送历史，可看错误原因；失败不阻断扫描和关联
- 同一批资产/漏洞只推一次，去重键按本轮命中项生成；重置通知可删除该规则的历史记录
- 「用示例数据测试」走完整筛选 + 发送链路，不依赖当前资产库

---

## 账号与权限

登录采用「用户名 + 口令」，按三种角色区分权限：

| 角色 | 能看 | 能改 | 适合谁 |
|---|---|---|---|
| `viewer` 只读 | 资产、趋势、CVE、扫描历史、导出 | —— | 只看结果的同事、审计 |
| `operator` 运维 | 同上 | 发起扫描、跑 CVE、改指纹、管定时任务 | 日常做资产盘点的人 |
| `admin` 管理员 | 同上 | 再加账号管理、清空资产 | 平台负责人 |

**先说清楚：没有默认账号，也没有默认口令。** 代码里不存在任何硬编码的用户名或密码，首次管理员只能由你自己用环境变量种进去。

> ⚠️ **首次部署必须设置 `ASSETLENS_ADMIN_PASSWORD`。**
> 库里一个账号都没有时，系统判定为「单机免登录」模式：所有接口不再校验身份，访问者一律按 `admin` 处理。也就是说**忘了配这个变量，平台就是敞开的**，内网任何人打开地址都能直接改配置、清空数据、建账号。
> 判断当前是不是这个状态：`GET /api/meta` 返回的 `auth.mode` 为 `none` 即免登录，为 `users` 才是正常需要登录（`auth.users` 是账号数）。

**怎么开起来**

1. 库里没有账号时，给容器两个环境变量直接种出第一个管理员：

   ```bash
   -e ASSETLENS_ADMIN_USER=admin \
   -e ASSETLENS_ADMIN_PASSWORD='<至少 8 位，字母+数字>'
   ```

   首次启动会自动种出这个管理员（只种一次，之后改这里不会覆盖已有账号）。

2. 之后在「用户管理」里增删改账号。登录只支持**用户名 + 口令**，没有共享令牌或应急口令入口。

   已经跑起来但当时漏配了这两个变量？补上后重启一次容器即可：种号只在「库里没有任何账号」时执行，已有账号不会被覆盖。注意数据卷 `assetlens-data` 一旦被删，账号也会跟着消失，下次启动需要重新种。

3. 口令策略：至少 8 位、不能纯数字或纯字母、挡掉常见弱口令；哈希用 PBKDF2-HMAC-SHA256（24 万轮 + 随机盐），库里没有明文。

4. 会话：登录后下发 `HttpOnly + SameSite=Lax` 的 Cookie（HTTPS 下自动加 `Secure`），默认 12 小时过期（`auth.session_hours`）；会话令牌只存 SHA-256 哈希，泄库也换不出可用令牌。

5. 防护：同一 IP + 用户名 5 分钟内失败 5 次锁 5 分钟；改口令 / 禁用 / 删除账号会立即踢掉该账号所有会话；不能禁用或删除最后一个启用的管理员，也不能删或禁用自己。

6. 留痕：「用户管理」页底部记最近 30 条登录成败与账号变更（`GET /api/audit?limit=` 可取更多）。

只读账号登录后，发起扫描、定时任务、指纹增删、清空数据这些入口直接不显示。**服务端同样按角色判定**（读接口要 viewer，写接口要 operator，账号与清空要 admin），绕过界面直接调接口一样是 403 —— 界面隐藏只是体验。

## HTTPS

同一个端口就能跑 https，自签证书首次启动自动生成（用镜像里的 `openssl`，不引额外依赖）：

```yaml
server:
  ssl:
    enabled: true
    certfile: "data/certs/assetlens.crt"
    keyfile: "data/certs/assetlens.key"
    extra_hosts: ["192.168.1.10"]   # 用哪个 IP / 域名访问就写这里
```

或者纯环境变量：

```bash
docker run ... -e ASSETLENS_SSL=1 -e ASSETLENS_SSL_HOSTS='192.168.1.10'
```

命令行等价的开关是 `python -m assetlens serve --ssl`（`--no-ssl` 强制走 HTTP）。

- 证书 SAN 自动写入 `localhost`、容器主机名、容器 IP，再加 `extra_hosts` 里列的地址 —— 用 IP 访问就把 IP 写进去，否则浏览器会报「证书名称不匹配」
- 已有证书剩余有效期 > 7 天就复用，不会覆盖你自己挂进来的正式证书（把 `certfile` / `keyfile` 指到挂载路径即可）
- 证书默认落在 `data/certs/`（数据卷内），重建容器不会换证书；容器内私钥权限 600
- 健康检查同时探 https / http，开了 HTTPS 也不会一直 `unhealthy`
- 自签证书浏览器会提示「不安全」，内网自用属正常；要消掉告警就换成内部 CA 签发的证书
- 开启后原来的 `http://` 地址不可用，收藏夹和脚本要一起改；`Secure` Cookie 只在 https 下回传

## 部署：Docker 镜像（推荐）

镜像自带 `config.yaml`、`fingerprints/`、`web/`，服务器端**不需要 clone 仓库**，只要一个 compose 文件即可。

### 1. 让 GitHub 自动构建镜像

仓库里已配好 `.github/workflows/docker.yml`：push 到 `main` 或打 `v*` 标签时，自动构建并推送到 **GHCR**（`ghcr.io/<用户名>/<仓库名>`），无需自建 registry。

- `main` 分支 → `:latest`、`:main`、`:sha-xxxx`
- `v0.1.0` 标签 → `:0.1.0`
- GitHub Actions 用内置 `GITHUB_TOKEN`，**不需要配置任何密钥**
- CI 会自动把镜像名转成小写（GHCR 限制）；公开仓库的包默认公开，服务器可匿名拉取

> 若包是 private：GitHub → Packages → 该包 → Package settings → Change visibility 改为 Public。

### 2. 服务器端拉取并启动

```bash
# 直接跑（首次启动用 ADMIN_USER / ADMIN_PASSWORD 种出管理员，之后可删掉这两行）
docker pull ghcr.io/<用户名>/assetlens:latest
docker run -d --name assetlens \
  -p 8766:8766 \
  -e ASSETLENS_ADMIN_USER=admin \
  -e ASSETLENS_ADMIN_PASSWORD='<至少 8 位，字母+数字>' \
  -v assetlens-data:/app/data \
  ghcr.io/<用户名>/assetlens:latest

# 或用 compose
export ASSETLENS_IMAGE=ghcr.io/<用户名>/assetlens:latest
export ASSETLENS_ADMIN_USER=admin
export ASSETLENS_ADMIN_PASSWORD='<至少 8 位，字母+数字>'
docker compose pull && docker compose up -d
```

打开 `http://<服务器IP>:8766`，填目标（如 `192.168.1.0/24`），在「端口集」下拉里选一档（默认 `common`），点「开始扫描」。

**数据持久化**：`/app/data` 是命名卷，容器升级/重建不会丢资产。镜像内以非 root 用户（uid 10001）运行——扫描只用 TCP connect / HTTP GET，不需要 root 权限。

**网络可达性**：默认 bridge 模式容器源 IP 是 `172.x`。若内网防火墙按源 IP 放行导致扫描被拦，在 `docker-compose.yml` 里启用 `network_mode: host` 并删掉 `ports` 段（仅 Linux 有效）。

### 3. 环境变量覆盖配置（容器里不用改文件）

| 变量 | 作用 | 默认 |
|---|---|---|
| `ASSETLENS_ADMIN_USER` / `ASSETLENS_ADMIN_PASSWORD` | 首次启动种一个管理员（库里没有账号时生效）。**口令留空则不创建，平台进入免登录模式（任何人都是 admin）** | `admin` / 空 |
| `ASSETLENS_SSL` | `1` 时同一端口启用 HTTPS（自签，首次自动生成） | `0` |
| `ASSETLENS_SSL_HOSTS` | 额外写进证书 SAN 的地址，逗号分隔（如 `192.168.1.10`） | 空 |
| `ASSETLENS_SSL_CERT` / `ASSETLENS_SSL_KEY` | 证书 / 私钥路径（可用挂载进来的正式证书） | `data/certs/*` |
| `ASSETLENS_CONCURRENCY` | 并发连接数 | `250` |
| `ASSETLENS_DEFAULT_PROFILE` | 默认端口集（`common`/`web`/`enterprise`/`audit`/`full`/自定义） | `common` |
| `ASSETLENS_MAX_PROBES` | 单次扫描连接总数上限（主机数 × 端口数） | `2000000` |
| `ASSETLENS_CONNECT_TIMEOUT` | 连接超时（秒） | `1.0` |
| `ASSETLENS_BANNER_TIMEOUT` | Banner 读取超时 | `2.0` |
| `ASSETLENS_HTTP_TIMEOUT` | HTTP 读取超时 | `3.0` |
| `ASSETLENS_HOST` / `ASSETLENS_PORT` | 监听地址 | `0.0.0.0` / `8766` |
| `ASSETLENS_DB_PATH` / `ASSETLENS_FP_DIR` | 数据库 / 指纹库路径 | `data/assets.db` / `fingerprints` |
| `ASSETLENS_DRIFT_OFFLINE_AFTER` | 连续多少轮没探测到才判离线 | `2` |
| `ASSETLENS_CVE_ENABLED` | 是否启用 CVE 关联（`false` 关闭） | `true` |
| `ASSETLENS_NVD_API_KEY` | NVD API key，把限速从 5 次/30 秒提到 50 次/30 秒 | 空 |
| `ASSETLENS_CVE_INTERVAL` | 两次 NVD 请求最小间隔（秒） | 自动（6.5 / 有 key 时 0.8） |
| `ASSETLENS_CVE_CACHE_HOURS` | CVE 查询缓存时长 | `24` |
| `ASSETLENS_CVE_MIN_SEVERITY` | 低于该等级不入库 | `low` |
| `ASSETLENS_CVE_PROXY` | 访问 NVD 的代理（留空则读 `HTTPS_PROXY`） | 空 |

> **首次上线**建议小网段 + `ASSETLENS_CONCURRENCY=50` 试跑，确认对内网设备无影响后再调大。

### 4. 本地自行构建（可选）

```bash
docker build -t assetlens:local .
docker run -d -p 8766:8766 -v assetlens-data:/app/data assetlens:local
# 或取消 docker-compose.yml 里 build: . 的注释，用 docker compose up -d --build
```

---

## 本地开发运行（不推荐用于生产）

```bash
cd assetlens
python -m pip install -r requirements.txt
python -m assetlens serve                        # http://127.0.0.1:8766
python -m assetlens scan -t 192.168.1.0/24 -p common --concurrency 200
```

`config.yaml` 关键项：

```yaml
scan:
  default_profile: common    # 端口集预设 id 或 22,80,443,8000-8100
  max_probes: 2000000        # 单次扫描连接总数上限
  concurrency: 250
  connect_timeout: 1.0
  banner_timeout: 2.0
  http_timeout: 3.0
  banner_grab: true
  http_fingerprint: true
drift:
  offline_after: 2           # 连续 N 轮没探测到才标记离线
cve:
  enabled: true
  nvd_api_key: ""            # 有 key 时 NVD 限速 50 次/30 秒
  min_severity: low          # 低于该等级不入库
server:
  host: "0.0.0.0"
  port: 8766
auth:
  session_hours: 12          # 登录会话有效期（小时）
```

---

## 指纹库扩展（重点）

镜像内的指纹库在 `/app/fingerprints/`，源码在仓库 `fingerprints/`。全部是纯 YAML，**改完需要重新构建镜像并重启容器**（或用 `-v ./fingerprints:/app/fingerprints` 挂载本地目录便于调试）。

当前内置规模：243 条端口映射 / 234 条 Web 指纹 / 80 条服务指纹 / 217 个默认扫描端口 / 42 个 Web 端口，另有 10 种二进制协议探针覆盖 14 个端口。用 `python -m assetlens fingerprints` 可查看实时统计。

### 多文件加载：内置规则 + 补充规则 + 你的私有规则

加载器按文件名排序读取，同名 `id` 以**后加载的文件为准**：

| 匹配模式 | 合并方式 | 内置文件 | 补充 / 自定义 |
|---|---|---|---|
| `ports*.yaml` | `port_services` 按键覆盖；`web_ports`/`common_ports` 列表合并去重 | `ports.yaml` | `ports_extra.yaml`、`ports_custom.yaml` |
| `http*.yaml` | 列表合并，按 `id` 去重（后者覆盖） | `http.yaml` | `http_extra.yaml`、`http_custom.yaml` |
| `services*.yaml` | 列表合并，按 `id` 去重（后者覆盖） | `services.yaml` | `services_extra.yaml`、`services_custom.yaml` |

**建议把你自己内网的 OA / 业务系统规则放进 `*_custom.yaml`**，这样以后升级内置规则不会覆盖你的定制。用 `python -m assetlens fingerprints` 可以随时确认加载了哪些文件、总共多少条规则。

### 页面手动添加（不用改 YAML、不用重建镜像）

「指纹库」页把内置规则摊开给你看：Web 指纹、服务指纹、端口映射、端口集四个清单，支持按名称 / ID / 匹配内容搜索。右上角「+ 添加指纹」可以手动补规则，保存后**立即热加载**，下一轮扫描生效：

| 类型 | 必填 | 可选 |
|---|---|---|
| Web 指纹 | 规则 ID、名称、至少一个匹配条件（响应体 / 标题 / 响应头 / Cookie 包含） | 分类、产品名、版本正则（第一个捕获组作为版本） |
| 服务 Banner 指纹 | 规则 ID、名称、Banner 正则或包含关键字 | 端口限定、分类、版本组 |

规则存在数据库 `custom_fingerprints` 表（与 `data/` 同卷，容器重建不丢），启动时叠加到内存库：**同 ID 覆盖内置规则**，自定义规则排在前面优先命中。删除只针对自定义规则，内置规则只读。想改内置规则仍然建议用 `*_custom.yaml`（可进 Git、可复用），页面适合临时补一个内网系统。

> 规则 ID 只允许小写字母、数字、`-`、`_`（2–41 位），正则保存前会先编译校验，写错会直接报错而不是静默失效。

### 二进制协议探针（不走 YAML）

MySQL、SMB、RDP、Redis、PostgreSQL、Telnet、VNC 这些服务不会主动推送可读 Banner，光靠正则匹配那串乱码是识别不出来的。`assetlens/probes.py` 会按协议规范发**只读协商 / 版本查询报文**并结构化解析：

| 端口 | 探测方式 | 得到什么 |
|---|---|---|
| 3306 / 3307 | 被动读 MySQL 初始握手包 | `MySQL 8.4.7` 或 `MariaDB 10.6.18`、认证插件 |
| 445 | SMB2 NEGOTIATE，失败回落 SMB1 | `SMB 3.1.1` / `SMB 2.1` / `SMB 1.0`，SMBv1 会提示风险 |
| 3389 | X.224 Connection Request | `Microsoft RDP`、协商出的安全协议（TLS / NLA） |
| 6379 | 只读 `INFO` | `Redis 7.0.15`、运行模式 |
| 5432 | PostgreSQL SSLRequest | `PostgreSQL`、是否启用 TLS |
| 23 / 5900 | 被动 Banner（剥离 IAC 协商序列） | `Telnet` / `VNC RFB 003.008` |

全部**不认证、不登录、不执行写操作、不利用漏洞**，与项目「只读探测」原则一致。解析结果统一转成可读文本入库；未知二进制响应只保留可打印片段与 HEX 摘要，**不会把乱码写进资产清单或详情抽屉**。

### 1. `ports.yaml` — 端口到服务映射

```yaml
port_services:
  "8080": { service: http-proxy, name: HTTP-Proxy, category: web }
web_ports: [80, 443, 8080, 8443]
common_ports: [21, 22, 80, 443, 3306, 3389, 8080]   # 默认扫描的端口集
```

### 2. `http.yaml` — Web 应用指纹

```yaml
- id: jenkins
  name: Jenkins
  category: DevOps
  match:
    body_any: ["Jenkins", "/static/js/hudson"]   # 响应体包含任一
    header_any: ["X-Jenkins:"]                    # 响应头（可选）
    title_any: ["Jenkins"]                        # 标题（可选）
    cookie_any: []                                # Cookie（可选）
    favicon_hash_any: []                          # favicon mmh3 hash（可选）
  version_regex: 'Jenkins ver\. ([0-9.]+)'       # 提取版本（可选）
  severity: info
```

命中支持 6 类证据（body/title/header/cookie/favicon/版本正则），多规则命中时按证据强度排序展示。版本提取另有通用兜底：`X-Jenkins: 2.441`、`nginx/1.24.0` 这类格式也能识别。

### 3. `services.yaml` — 服务 Banner 指纹

```yaml
- id: openssh
  name: OpenSSH
  product: OpenSSH
  category: remote-access
  ports: [22]
  match:
    banner_regex: 'SSH-2\.0-OpenSSH_([0-9][0-9.]*)'   # 捕获组 1 为版本
    banner_contains: []
  version_group: 1
  severity: info
```

> 新漏洞公布时：在 `http.yaml` / `services.yaml` 加一条能识别该产品版本的规则 → 重新扫描 → 导出清单按版本筛选。不需要改代码。

## 漏洞自查工作流

**方式一：自动关联（推荐）**

1. 「漏洞自查」页点「关联 CVE 情报」，等进度条走完（无 API key 时 1~2 分钟）
2. 看板按「严重/高危」「仅在野利用」筛选，每行给出**受影响 IP**；命中多台时点 `+N 更多` 看完整清单（含端口）
3. 优先级排序：KEV（在野利用）→ CVSS → EPSS
4. 资产清单的「风险」列会同步显示每个服务的 CVE 数，鼠标可看最高 CVSS

**方式二：手工比对**

1. 看板按产品、端口、服务筛选，或搜索框输入产品名
2. 点任意一行查看**指纹证据**（命中位置、Banner、TLS CN）——确认识别是否可靠
3. 点右上角「导出 CSV」，按 `product` + `version` 列排序/过滤
4. 对照漏洞公告的产品版本范围，锁定需要自查的资产

> 两种方式都以 `product` + `version` 为前提：指纹没识别出版本的服务无法关联 CVE，建议先看「已识别产品」占比，把常驻系统的指纹补齐。

## 清空资产（危险操作）

「清空资产」不在主操作区，而是收在扫描面板底部的**折叠区**「危险操作」里。点击后需先看到将删除的记录数，再手动输入 `CLEAR` 才能提交；后端 `POST /api/clear` 也强制校验请求体 `confirm=CLEAR`，防止误触或脚本误调直接清库。

- 清空会删 `hosts` / `services` / `service_snapshots` / `cve_findings`（快照和漏洞结论依附于资产，不一起清会在对比视图里留下幽灵记录）；**扫描历史（scan_runs）保留**
- 清空前建议先点右上角导出 CSV / JSON 留档
- 扫描进行中会拒绝清空（409）
- 空的确认词 / 少一个字母都不会启用「确认清空」按钮

## 目录结构

```
assetlens/                          # 项目根
├── Dockerfile / docker-compose.yml # 镜像构建与服务器部署
├── .dockerignore / .gitignore
├── LICENSE                         # MIT
├── .github/workflows/docker.yml    # push 后自动构建推送 GHCR
├── config.yaml / requirements.txt / README.md
├── assetlens/                      # Python 包（python -m assetlens）
│   ├── __main__.py / cli.py / settings.py
│   ├── webapp.py                   # FastAPI 路由、扫描启动、定时调度循环、导出、资产趋势、CVE 接口
│   ├── scheduler.py                # 定时计划频率计算与描述（daily/weekly/interval）
│   ├── engine.py                   # 异步扫描引擎（结束写快照 + 离线判定）
│   ├── fingerprint.py              # 指纹加载与匹配（多文件合并）
│   ├── probes.py                   # 二进制协议只读探针与乱码防护
│   ├── x509.py                     # 纯 Python X.509 解析（TLS 证书详情）
│   ├── cve.py                      # CPE 解析、版本区间匹配、NVD/KEV/EPSS 关联
│   ├── port_profiles.py            # 端口集预设加载（profiles.yaml）
│   ├── producticons.py             # 产品名 → 本地厂商图标（优先于站点 favicon）
│   ├── auth.py                     # 账号、口令哈希（PBKDF2）、会话令牌、角色与失败节流
│   ├── tlsconf.py                  # HTTPS 自签证书生成与复用（走 openssl 命令行）
│   ├── health.py                   # 容器健康检查（https / http 都能探）
│   ├── targets.py / db.py          # 目标解析 / SQLite（资产、快照、计划、情报、账号）
├── fingerprints/                   # 多组 YAML 指纹规则 + profiles.yaml + cpe_map.yaml + product_icons.yaml
│                                   #（*_custom.yaml 放私有规则）
├── tools/                          # 运维小工具（fetch_product_icons.py 抓厂商图标）
├── web/                            # 看板静态文件（static/product-icons/ 是产品图标库）
└── data/                           # 运行时生成，已 gitignore / dockerignore
```

## 命令速查

```bash
# 服务器端
docker compose pull && docker compose up -d
docker logs -f assetlens

# 本地开发
python -m assetlens serve                 # HTTP
python -m assetlens serve --ssl           # HTTPS（自签证书缺失时自动生成）
python -m assetlens scan -t 10.0.0.0/24
python -m assetlens fingerprints
```

---

## 开源与许可

本项目代码为**原创实现**，采用 [MIT License](./LICENSE)，你可以自由 fork、push 到自己的 GitHub、修改、商用。参考项目已在上方署名（仅设计思路参考，未复制源码或规则数据）。

**公开仓库前请守住三条红线：**

1. **不要提交真实资产数据**。`data/`、`*.db`、`.env` 已被 `.gitignore` 和 `.dockerignore` 排除，但请再确认一遍：内网 IP 段、扫描结果、导出的 CSV、口令都不要进仓库或镜像。
2. **批量导入外部指纹库前逐个核对许可证**。EHole、TideFinger、nuclei-templates、Wappalyzer 等项目的许可条款各不相同（部分含署名、GPL 或商用限制），不要假定「开源 = 可随意搬运」。本仓库自带的规则是按公开产品特征自行编写的，导入第三方规则时请保留来源并遵守其 LICENSE。
3. **确认公司政策**。这是内网资产盘点工具，公开前确认贵司是否允许将内部工具开源；即便代码公开，也别在 issue / 截图里暴露内网拓扑。

## 免责声明

本工具仅面向合法授权的企业安全建设行为。使用者应确保扫描行为符合适用法律法规并取得必要授权，不得对非授权目标使用。作者不对任何滥用行为承担责任。
