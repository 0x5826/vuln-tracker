# AGENTS.md — Vuln Tracker 每日漏洞情报巡检规范（渐进式入口）

本仓库为**零第三方依赖（Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的漏洞情报追踪库。详细字段规范与 JSON 样例已拆至 [docs/field_specs.md](file:///Users/dante/Gitea/vuln-tracker/docs/field_specs.md)，仅在编写补丁或核对边界时按需查阅。

## 1. 核心脚本与上下文约束

- `config/watchlist.json`：订阅清单与阈值（`always_include_kev` / `always_include_itw` / `always_include_critical_cvss`）。
- `scripts/fetch_feeds.py`：多源增量抓取写入 `data/vulns.db`、`data/raw/feeds_YYYY-MM-DD.json` 及 `data/raw/news_clues_YYYY-MM-DD.json`。
- `scripts/intel_cli.py`：**渐进式调度与运维工具**（`summary` / `queue` / `clues` / `search` / `show` / `qa` / `patch-timeline` / `delete-cves`）。
- `scripts/ingest_intel.py`：将 `data/daily_YYYY-MM-DD.json` 合并入库（支持仅传变更字段的局部补丁），同日多次运行自动去重合并日报并重建看板。
- `scripts/build_dashboard.py` / `scripts/deploy_cloudflare.py` / `scripts/publish_daily_data.py`：生成静态产物、发布 `https://vuln-tracker.seckv.com/` 并按路径白名单自动提交推送每日数据至 GitHub。

> **上下文防爆铁律**：**禁止**整份读取 `data/raw/feeds_*.json` 或全表导出 `data/vulns.db`；一律通过 `intel_cli.py` 按 **L0 总览 → L1 分页队列 → L2 单条下钻** 渐进加载与分批处理。

## 2. 每日巡检 SOP（推荐东八区 07:00 执行）

1. **配置与多源增量采集**：确认 [watchlist.json](file:///Users/dante/Gitea/vuln-tracker/config/watchlist.json)，执行采集：
   ```bash
   python3 scripts/fetch_feeds.py
   ```
2. **L0 态势总览（仅看计数字段）**：
   ```bash
   python3 scripts/intel_cli.py summary
   ```
3. **L1 分批处理与更新既有数据**（每批 `--limit 10~20`，需要细节时再对单个 CVE 执行 `python3 scripts/intel_cli.py show CVE-...`）：
   - **去噪**：`python3 scripts/intel_cli.py queue --type noise --scope today` → 确认消费级噪音后执行 `python3 scripts/intel_cli.py delete-cves CVE-...`。
   - **中文化待办**：`python3 scripts/intel_cli.py queue --type translate --limit 20` → 主记录补译写入 `data/daily_YYYY-MM-DD.json`，纯时间线补译写入临时补丁经 `python3 scripts/intel_cli.py patch-timeline <json>` 应用后清理临时文件。
   - **既有数据进度核验**：`python3 scripts/intel_cli.py queue --type updated --limit 20` → 检查今日更新的存量漏洞（新增 PoC / KEV / 评分 / 厂商通告），按需联网补齐新缓解/检测策略。
   - **高危/在野缺项补盲**：先清理当日 `queue --type enrich --scope today --limit 15`；若当日任务上下文充裕，再从 `queue --type enrich --scope backlog --limit 5` 顺手回填最多 5 条高优先级存量缺项（`KEV > PoC > CVSS >= 9.5`）。
   - **媒体线索与外部 0-day 补盲**：`python3 scripts/intel_cli.py clues --limit 15` 筛查 The Hacker News 线索（对无 CVE 标题先用 `search <厂商/产品>` 确认是否已在库内追踪），同时联网检索近 24–48h 0-day、重大在野利用链（非默认阈值设 `"force_include": true`）及订阅组件官方通告；决定合入的条目必须联网核实一手版本与修复方案。
4. **分批入库与零异常验收**：
   ```bash
   python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel
   python3 scripts/intel_cli.py qa
   ```
   须确认 `BAD_VER=0`、`BAD_META=0`、`EN_VULN=0`、`EN_TL=0` 且清理所有临时 `tmp_*.json`。
5. **发布 Cloudflare 并按白名单同步 GitHub**：
   ```bash
   python3 scripts/build_dashboard.py --publish --push-github
   ```
   > `publish_daily_data.py` 严格只提交每日数据、日报与导出看板产物，自动拦截源码/配置改动。日常人工代码与配置变更仍遵循确认与 `code-review-checker` 审查流程。
