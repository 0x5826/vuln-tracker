# Vuln-Tracker Token 消耗优化行动计划（2026-12-28）

> 基于 `vuln-tracker` 当前架构源码（`scripts/intel_cli.py`、`scripts/fetch_evidence.py`、`scripts/fetch_feeds.py`、`scripts/db.py`、`scripts/ingest_intel.py`、`AGENTS.md`）及 `2026-12-24` / `2026-12-29` 真实运行数据（高峰日新增 107–123 条、抓取 250–369 页、扇出 15–19 个批次、输出 336–406 KB）梳理。

## 一、优化行动总表

| 优先级 | 优化项目 | 具体方案（含落地点与护栏） | 实施难度 | 预估收益（Token / 成本） | 信息准确度影响 | 信息完整性影响 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | **`timeline.detail` 自动同步与模板中文化** | 1. 在 `scripts/db.py` / `scripts/ingest_intel.py` 中，当 `vulnerabilities.summary` 更新为中文时，自动同步覆盖同 CVE 下 `event_type='PUBLISHED'` 且原英文 `detail` 与旧英文 `summary` 前 100 字符一致的时间线记录。<br>2. 在 `scripts/fetch_feeds.py` 中将 `KEV_ADDED`、`POC_PUBLIC` 等固定模板事件直接输出中文。<br>3. **护栏**：仅匹配前缀重合的 `PUBLISHED` 记录，其余独立英文事件保留走 `translate` 队列。 | **低**<br>（~40 行代码） | **总 Token 降 10%–15%**<br>（翻译阶段降 30%–40%；实测 `12-29` 99.1% 的英文 timeline 可免重译，省去 3 个 `extra_tl` 批次与 33 KB 输出） | **持平或微升**<br>消除同一漏洞 `summary` 与 `timeline.detail` 二次翻译导致的措辞不一致或数字抄漏。 | **无损失**<br>0.9% 含独立增量信息的事件仍正常进入翻译队列。 |
| **P0** | **`enrich` 拆分为 Tier 1 / Tier 2 分层研判** | 1. 在 `scripts/intel_cli.py` 与 `AGENTS.md` 中将原 `is_hot` 拆层：<br>• **Tier 1（深度研判）**：`is_kev`、命中 `config/watchlist.json`、`poc_available 且 cvss >= 9.0`、`cvss >= 9.5`，保持全五字段 + 一手取证。<br>• **Tier 2（轻量化入库）**：`仅 PoC 且 cvss < 9.0`、`无 PoC 且 cvss 9.0–9.4`，仅做 `title`/`summary`/`remediation` 中文化与版本校验。<br>2. **护栏**：补全 `config/watchlist.json` 企业重点软件清单；对 Tier 2 开启**条件式单点取证**（仅当 `affected_versions` 为空、含 `<=` 且无明确修复版、或触发 `BAD_VER` 时单次联网核对版本）。 | **低–中**<br>（~30 行代码 + 更新 SOP + 维护 `watchlist.json`） | **总 Token 降 45%–55%**<br>（输入输出双降；实测 `12-29` 68.2% 当日新增可降入 Tier 2，且重字段 `detection_and_hunting`/`mitigation`/`exploit_conditions` 占输出 47.2%） | **事实准确度不变，伪准确减少**<br>避免 AI 对小众开源库硬编泛化的三段式排查步骤；条件式取证可保住 `<=` 闭区间的修复版本核实。 | **可控降级（核心取舍）**<br>Tier 2 漏洞不再默认生成三段式 `detection_and_hunting` 与 `mitigation`；未列入 `watchlist` 的 9.0–9.4 企业组件（如 Wing FTP、HCL、HaloPSA）需靠完善订阅清单拉回 Tier 1。 |
| **P1** | **`fetch_evidence.py` 回显瘦身 + GHSA 走 API** | 1. `fetch_evidence.py fetch` 默认 stdout 仅返回精简索引：`evidence_id`、`lines`、`title`、`cves`、`version_snippets[:8]`、`advisory_links[:5]`、`poc_links[:5]`；`final_url == url` 时省略；`headings` 与 `other_links` 改为 `--verbose` 或 `read --meta` 按需查看。<br>2. 在 `_resolve_fetch_target` 中将 GHSA 网页自动改写路由至 GitHub Advisory JSON API，避免抓取整页 HTML。<br>3. 在 `scripts/fetch_feeds.py` 保留 CVEListV5 完整 `affected` 版本树进 `raw`，减少回抓 CVE AWG 接口。 | **低–中**<br>（~60 行代码） | **证据回显 Token 降 60%–70%**<br>（总 Token 降 10%–18%；高峰日单日直省 6–10 万输入 Token，同时降低后续对话重放膨胀） | **持平或微升**<br>完整净化原文依然无损落盘；GHSA API 直接给出结构化 `vulnerable_version_range`、`first_patched_version` 与原始 Markdown，比 HTML 解析更不易错行。 | **基本无损失**<br>仅极少数博客中落在 `other_links` 的次要参考链接需加 `--verbose` 二次查看。 |
| **P1** | **批量打包 `pack` 与子代理扇出粒度重调** | 1. 在 `scripts/intel_cli.py` 新增 `pack <CVE...>` 子命令，一次性输出该批 CVE 的 DB 字段 + 必要 `raw_fields`，替代逐条 `show`。<br>2. 允许 `fetch_evidence.py fetch`（精简回显后）一次传入整批 5–8 个 URL，压缩单批对话轮次。<br>3. 在 `AGENTS.md` 中解耦“纯翻译批次”（12–15 条/批，不加载复杂研判规范）与“Tier 1 深度取证批次”（保持 5–8 条/批）。 | **中**<br>（~80 行代码 + 调整 SOP） | **输入侧 Token 降 15%–25%**<br>（显著削减高峰日 15+ 子代理的冷启动重复开销与 $O(N^2)$ 多轮重放） | **持平**<br>只要纯翻译批控制在 `<= 15` 条、取证批维持 `5–8` 条，可规避长输出的注意力衰减与跨 CVE 串行风险。 | **无损失**<br>不删减任何目标字段，仅压缩工具交互轮次与重复上下文。 |
| **P2** | **Tier 2 纯翻译剥离 Agent，改由轻量模型脚本批处理（选配）** | 1. 新增零第三方依赖脚本（基于 Python 标准库 `urllib`），将 Tier 2 待翻译条目以 JSONL 批量提交给低价/快速模型 API，落盘至 `data/staging/YYYY-MM-DD/` 后统一走 `ingest_intel.py`。<br>2. **护栏**：Prompt 锁死“仅翻译、严禁改动版本号与技术标识符”，并加确定性后置校验（正则核对翻译前后所有 CVE 号、版本号、`<`/`<=` 与反引号标识 100% 一致，失败条目自动回流主 Agent）。 | **中**<br>（~50 行新脚本 + 校验器 + API Key 配置） | **Tier 2 翻译费用再降 90%+**<br>（消除全部 Agent 工具 Schema 开销 + 5x–10x 模型单价差，整体费用再降 30%+） | **略降（靠护栏兜底）**<br>轻量模型易误译函数/路径名、写反 `<`/`<=` 或脑补修复版本，需依赖后置正则校验拦截回流。 | **无损失**<br>输出字段与 Tier 2 规范完全一致。 |

## 二、刚性消耗项（不建议压缩）

以下环节直接决定 `vuln-tracker` 的核心情报价值，强行削减会导致漏报或严重失真，应保留当前深度：

1. **主动全网检索补盲（子任务 A：0-Day / 在野利用链 / 订阅组件通告）**：弥补 NVD/CVEListV5 延迟，每天固定仅 1 个子任务（约占高峰日 5%–10%）。
2. **Tier 1 重点漏洞的一手多分支版本核实与三段式排查指引**：Cisco、Fortinet、VMware、Palo Alto 等多分支公告的版本边界与实战排查步骤本身是核心交付物。
3. **WAF / JS 强渲染厂商页面的回退检索**：受目标站点反爬机制限制，`blocked_or_js_required` 回退搜索/浏览器属于外部刚性成本。
4. **边缘消费级噪音语义复核**：`noise` 队列占比 `< 2%`，继续保留轻量化复核即可。

## 三、推荐分阶段落地顺序

- [ ] **Phase 1（零失真速赢）**：落地 P0「`timeline.detail` 自动同步」+ P1「`fetch_evidence.py` 回显瘦身与 GHSA API 路由」+ P1「`intel_cli.py pack` 批量打包」。零信息完整度损失，先回收 ~30%–40% Token。
- [ ] **Phase 2（核心降本）**：补全 `config/watchlist.json` 企业重点软件清单，落地 P0「Tier 1 / Tier 2 分层 + 条件式版本补盲」与 SOP 批次重调。综合后高峰日总 Token 降至当前的 **25%–40%**。
- [ ] **Phase 3（选配深度降费）**：若每日全量运行仍有明显成本压力，再接入 P2「Tier 2 纯翻译轻量模型批处理脚本 + 正则一致性回流护栏」。
