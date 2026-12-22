# Vuln Tracker — 企业安全漏洞情报与进展追踪看板

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的企业漏洞情报采集、存量进展追踪与可视化看板。

- **线上实时看板**：[https://vuln-tracker.seckv.com/](https://vuln-tracker.seckv.com/)
- **活跃数据接口**：[https://vuln-tracker.seckv.com/vulns.json](https://vuln-tracker.seckv.com/vulns.json)
- **AI 巡检与校对规范**：[`AGENTS.md`](./AGENTS.md)

## 核心特性

1. **多源自动化采集与 Diff 引擎**：每日自动拉取 CISA KEV、CVE.org CVEListV5 滚动 24–48h 增量、NVD API v2.0、GHSA 与 FIRST EPSS，入库自动追踪状态变更、EPSS/CVSS 评分波动及时间线演进，并内置中文内容防覆盖保护。
2. **双引擎 AI 补盲与分层研判**：支持在野 0-Day/KEV 联网补盲、版本号边界校验、消费级噪音剔除，以及按「受影响资产排查 -> 互联网暴露面核查 -> 入侵日志与 IOC 排查」三段式生成的 SOC 中文排查指引。
3. **非 CVE 编号与公开 PoC 追踪**：原生兼容 `CVE-*`、`GHSA-*`、`ITW-*`、`CNVD-*`、`ZDI-*` 主键并细分标识；支持关联公开 PoC 与检测仓库链接，同步在抽屉、PDF、Markdown、JSON 及 Agent 排查指令中导出。
4. **双视图静态看板与冷热归档**：支持按漏洞与按资产聚合双视图、浅色/深色主题自动跟随、近 7 天进展时间线（每页 50 条分页与实质进展筛选），以及超过 30 天记录按月分片（`dashboard/archive/YYYY-MM.json`）异步加载。
5. **一键静态发布与通知**：内置 Cloudflare Workers/Pages 预构建静态部署脚本与 Telegram 摘要推送脚本。

## 目录结构

- `AGENTS.md`：AI 每日双引擎巡检、全量数据校对、分层中文化与验收规范
- `config/watchlist.json`：自定义软件/组件订阅清单与全局收录阈值
- `data/vulns.db`：SQLite 主库（`vulnerabilities`、`timeline`、`daily_runs`）
- `data/raw/`：多源采集脚本每日拉取的原始合并 JSON
- `dashboard/index.html`：交互式静态看板（默认展示近 30 天活跃及未修复 KEV 漏洞，支持浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出与历史归档按需加载）
- `dashboard/data.js`：由 `scripts/build_dashboard.py` 自动导出的近 30 天活跃热数据包
- `dashboard/vulns.json`：供外部智能体直接读取的纯 JSON 活跃热漏洞接口
- `dashboard/archive/`：超过 30 天且无近期进展的漏洞按月拆分归档（`index.json` + `YYYY-MM.json`）
- `dashboard/index_standalone.html`：内联活跃数据后的单文件离线版，便于单独发送或分享
- `reports/YYYY-MM-DD.md`：每日 Markdown 日报归档
- `outbox/telegram_msg.txt`：待推送给 Telegram 的精简摘要队列
- `scripts/`：
  - `fetch_feeds.py`：多源自动化采集脚本（CISA KEV + CVE.org CVEListV5 + NVD + GHSA + FIRST EPSS）
  - `db.py`：SQLite 存储、自动状态/评分 Diff 引擎及中文防覆盖保护
  - `ingest_intel.py`：将结构化情报 JSON 写入数据库、生成日报并触发看板重建
  - `build_dashboard.py`：导出 `dashboard/data.js`、`dashboard/vulns.json` 与 `dashboard/index_standalone.html`（支持 `--publish` 发布）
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
