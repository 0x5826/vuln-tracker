# Vuln Tracker — 企业安全漏洞情报与进展追踪看板

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的漏洞采集、存量进展追踪与可视化看板。

> 若使用 AI 智能体（Claude Code / Codex / Cursor / OpenClaw / Gemini 等）接管每日巡检与数据校对，请直接阅读根目录的 [`AGENTS.md`](./AGENTS.md)。

## 目录结构

- `AGENTS.md`：AI 每日双引擎巡检、全量数据校对、分层中文化与验收规范（SOP）
- `config/watchlist.json`：自定义软件/组件订阅清单与全局收录阈值
- `data/vulns.db`：SQLite 主库（`vulnerabilities`、`timeline`、`daily_runs`）
- `data/raw/`：多源采集脚本每日拉取的原始合并 JSON
- `dashboard/index.html`：交互式静态看板（默认展示近 30 天活跃及未修复 KEV 漏洞，支持按漏洞/按资产聚合视图、浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出与历史归档按需加载）
- `dashboard/data.js`：由 `scripts/build_dashboard.py` 自动导出的近 30 天活跃热数据包
- `dashboard/vulns.json`：供外部智能体直接读取的纯 JSON 活跃热漏洞接口（发布后位于 `https://vuln-tracker.seckv.com/vulns.json`）
- `dashboard/archive/`：超过 30 天且无近期进展的漏洞按月拆分归档（`index.json` + `YYYY-MM.json`）
- `dashboard/index_standalone.html`：内联活跃数据后的单文件离线版，便于单独发送或分享
- `reports/YYYY-MM-DD.md`：每日 Markdown 日报归档
- `outbox/telegram_msg.txt`：待推送给 Telegram 的精简摘要队列
- `scripts/`：
  - `fetch_feeds.py`：多源自动化采集脚本（CISA KEV + CVE.org CVEListV5 滚动 24–48h 增量 + NVD API v2.0 分页 + GHSA + FIRST EPSS）
  - `db.py`：SQLite 存储、自动状态/评分 Diff 引擎及中文防覆盖保护
  - `ingest_intel.py`：将结构化情报 JSON 写入数据库、生成日报并触发看板重建
  - `build_dashboard.py`：同步生成 `dashboard/data.js` 与 `dashboard/index_standalone.html`（支持 `--publish` 发布）
  - `deploy_cloudflare.py`：将 `dashboard/index_standalone.html` 作为 `index.html` 发布到 Cloudflare 并绑定 `vuln-tracker.seckv.com`
  - `send_telegram.sh`：读取 `outbox/telegram_msg.txt` 并调用 Telegram Bot API 推送

## 快速使用

1. **打开看板**：直接双击 `dashboard/index.html`（或单文件分享版 `dashboard/index_standalone.html`），或在终端执行：
   ```bash
   open dashboard/index.html
   ```
2. **修改订阅**：编辑 `config/watchlist.json` 配置需要重点追踪的企业软件，随后重建看板：
   ```bash
   python3 scripts/build_dashboard.py
   ```
3. **手动执行多源采集**：
   ```bash
   python3 scripts/fetch_feeds.py
   ```
4. **导入 AI 研判或手工整理的 JSON 情报**：
   ```bash
   python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel
   ```
5. **发布独立版看板到 Cloudflare**（访问域名 `https://vuln-tracker.seckv.com/`，需先完成 `cf auth login`）：
   ```bash
   python3 scripts/deploy_cloudflare.py
   ```
   也可以在执行 `python3 scripts/build_dashboard.py --publish` 或 `python3 scripts/ingest_intel.py <json> <label> --publish` 时一步完成构建与发布。
6. **发送待推 Telegram 日报**（需配置环境变量 `TELEGRAM_TOKEN` 与 `TELEGRAM_CHAT_ID`）：
   ```bash
   bash scripts/send_telegram.sh
   ```
