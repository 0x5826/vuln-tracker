# AGENTS.md — Vuln Tracker 每日漏洞情报巡检规范（渐进式入口）

本仓库为**零第三方依赖（Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的漏洞情报追踪库。详细字段规范与 JSON/JSONL 样例见 [docs/field_specs.md](file:///Users/dante/Gitea/vuln-tracker/docs/field_specs.md)，仅在编写补丁或核对边界时按需查阅。

## 1. 核心脚本与上下文约束

- `config/watchlist.json`：订阅清单与阈值（`always_include_kev` / `always_include_itw` / `always_include_critical_cvss`）。
- `scripts/fetch_feeds.py`：多源增量抓取写入 `data/vulns.db`、`data/raw/feeds_YYYY-MM-DD.json` 与 `data/raw/news_clues_YYYY-MM-DD.json`。
- `scripts/fetch_evidence.py`：**无损网页净化与本地证据缓存**（`fetch` 完整存盘至 `data/evidence/YYYY-MM-DD/` 并仅返回瘦身元数据与精简硬事实，`--verbose` 展开 `headings`/`other_links`；`read <id> --lines / --grep / --section / --meta` 按需无损提取）。
- `scripts/intel_cli.py`：**渐进式调度与运维工具**（`summary` / `queue` / `clues` / `search` / `show` / `pack` / `validate-staging` / `qa` / `patch-timeline` / `delete-cves`；默认紧凑 JSON 输出，支持 `--pretty`、`--format jsonl|tsv`、`--exclude-updated` 与 `--raw-field`）。
- `scripts/ingest_intel.py`：支持 `.json`、`.jsonl` 或暂存目录（`data/staging/YYYY-MM-DD/`）合并入库（含时间线补丁与 `summary`/`remediation` 中文化自动同步衍生 `timeline.detail`），支持 `--no-build` 延迟重建与 `--export-daily` 自动去重合并生成归档版 `data/daily_YYYY-MM-DD.json`。
- `scripts/build_dashboard.py` / `scripts/deploy_cloudflare.py` / `scripts/publish_daily_data.py`：生成静态产物、发布 `https://vuln-tracker.seckv.com/` 并按路径白名单自动提交推送每日数据至 GitHub。

> **上下文防爆铁律**：
> 1. **禁止**整份读取 `data/raw/feeds_*.json` 或全表导出 `data/vulns.db`；一律通过 `intel_cli.py` 按 **L0 总览 → L1 分页队列 → L2 单条下钻** 渐进加载。
> 2. **禁止**将未净化的长网页原文直接保留在主会话中；联网抓取厂商公告/PoC/THN 报道一律优先运行 `python3 scripts/fetch_evidence.py fetch <url...>` 存盘后再用 `read`（优先 `--grep` 或 `<= 120` 行/次，避免用 `&&` 拼接多篇 `read` 撞截断）按需核对细节（遇到 `blocked_or_js_required` 再回退 `search_web` 或浏览器工具）。
> 3. **子代理防浪费指引**：
>    - 批量拉取待办漏洞上下文统一用 `intel_cli.py pack <CVE...> --raw-field description`（替代逐条 `show`）；
>    - 写出 `data/staging/YYYY-MM-DD/*.jsonl` 后统一用 `intel_cli.py validate-staging <file.jsonl>` 校验（禁止手写内联 `python3 -c` 校验脚本）；
>    - `read_file` 一律传绝对路径；本机搜索用 `grep`（勿调 `rg`）；`translate` 仅处理主表与非衍生时间线，勿重复翻译已自动同步的 `PUBLISHED`/`POC_PUBLIC`/`KEV_ADDED` 摘要或套话。

## 2. 每日巡检 SOP（推荐东八区 07:00 执行）

1. **配置与多源增量采集**：确认 [watchlist.json](file:///Users/dante/Gitea/vuln-tracker/config/watchlist.json)，执行采集：
   ```bash
   python3 scripts/fetch_feeds.py
   ```
2. **L0 态势总览（仅看计数字段）**：
   ```bash
   python3 scripts/intel_cli.py summary
   ```
3. **L1/L2 分片核验与微批次落盘**：
   - **去噪**：`python3 scripts/intel_cli.py queue --type noise --scope today` → 确认消费级噪音后执行 `python3 scripts/intel_cli.py delete-cves CVE-...`。
   - **队列拆分**：
     - 中文化待办（每批 `--limit 6`，完整原文不截断）：`python3 scripts/intel_cli.py queue --type translate --limit 6`；
     - 当日既有进度更新：`python3 scripts/intel_cli.py queue --type updated --limit 15 --format jsonl`；
     - 当日缺项补盲（自动跳过已进 `updated` 队列避免重查）：`python3 scripts/intel_cli.py queue --type enrich --scope today --exclude-updated --limit 15 --format jsonl`（上下文充裕时再从 `--scope backlog --limit 5` 顺手回填存量高优缺项）；
     - 媒体线索与主动全网检索增补：`python3 scripts/intel_cli.py clues --limit 15 --format jsonl` 筛查 THN 线索（无 CVE 标题先用 `search <厂商/产品>` 查重）；同时**必须主动联网检索**近 24–48h 新披露 0-day、重大在野利用链（非默认阈值设 `"force_include": true`）、[watchlist.json](file:///Users/dante/Gitea/vuln-tracker/config/watchlist.json) 订阅组件官方安全通告，以及上游缺失关键细节的在野漏洞关联安全资讯；所有决定合入/补盲的条目均须通过 `fetch_evidence.py`（或 `search_web`/浏览器回退）核实一手版本与修复方案。
   - **执行策略（自适应扇出）**：
     - 若当日总待办 `<= 8` 条：主控直接完成主动检索、`fetch_evidence.py` 取证并写出分片 `.jsonl` 至 `data/staging/YYYY-MM-DD/`；
     - 若待办较多（`> 8` 条）：按 **子任务 A（THN clues + 主动全网检索 0-day/订阅组件通告）+ 子任务 B/C/...（每批 5–8 个 CVE）** 扇出独立子代理，各子代理仅向 `data/staging/YYYY-MM-DD/<prefix>_<batch>.jsonl`（禁止直接并发写 `data/vulns.db`）写入结果并仅向主控返回文件路径、处理条数与异常项。
4. **统一流式入库、导出归档与零异常验收**：
   ```bash
   python3 scripts/ingest_intel.py data/staging/YYYY-MM-DD/ ai-daily-intel --export-daily
   python3 scripts/intel_cli.py qa
   ```
   须确认 `BAD_VER=0`、`BAD_META=0`、`EN_VULN=0`、`EN_TL=0` 且清理所有临时 `tmp_*.json`。
5. **发布 Cloudflare 并按白名单同步 GitHub**：
   ```bash
   python3 scripts/build_dashboard.py --publish --push-github
   ```
   > `publish_daily_data.py` 严格只提交每日数据、日报与导出看板产物，自动拦截源码/配置及 `.gitignore`（`data/evidence/`、`data/staging/`）文件。日常人工代码与配置变更仍遵循确认与 `code-review-checker` 审查流程。
