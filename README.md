# Vuln Tracker — 企业安全漏洞情报与进展追踪看板

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的企业漏洞情报采集、存量进展追踪与可视化看板。

- **线上实时看板**：[https://vuln-tracker.seckv.com/](https://vuln-tracker.seckv.com/)
- **活跃数据接口**：[https://vuln-tracker.seckv.com/vulns.json](https://vuln-tracker.seckv.com/vulns.json)
- **AI 巡检与校对规范**：[`AGENTS.md`](./AGENTS.md)

## 核心特性

1. **多源自动化采集与 Diff 引擎**：每日自动拉取 CISA KEV、CVE.org CVEListV5 滚动 24–48h 增量、NVD API v2.0、GHSA、FIRST EPSS、公开 PoC（Nuclei/PoC-in-GitHub/Exploit-DB）及厂商安全通告（MSRC/Cisco/Fortinet/Palo Alto 等）线索，入库自动追踪状态变更、EPSS/CVSS 评分波动及时间线演进，并内置中文内容防覆盖保护。
2. **双引擎 AI 补盲与分层研判**：支持在野 0-Day/KEV 联网补盲、版本号边界校验、消费级噪音剔除，以及按「受影响资产排查 -> 互联网暴露面核查 -> 入侵日志与 IOC 排查」三段式生成的 SOC 中文排查指引。
3. **非 CVE 编号与公开 PoC 追踪**：原生兼容 `CVE-*`、`GHSA-*`、`ITW-*`、`CNVD-*`、`ZDI-*` 主键并细分标识；支持关联公开 PoC 与检测仓库链接，同步在抽屉、PDF、Markdown、JSON 及 Agent 排查指令中导出。
4. **双视图静态看板与冷热归档**：支持按漏洞与按资产聚合双视图、浅色/深色主题自动跟随、近 7 天进展时间线（每页 50 条分页与实质进展筛选），以及超过 30 天记录按月分片（`dashboard/archive/YYYY-MM.json`）异步加载。
5. **一键静态发布与通知**：内置 Cloudflare Workers/Pages 预构建静态部署脚本与 Telegram 摘要推送脚本。

## 架构流程

系统将**确定性 Python 脚本（0% AI）**与 **AI Agent 研判环节**清晰拆层：脚本负责采集、分片队列、网页证据缓存、SQLite Diff 合并、QA 门禁与发布；AI Agent 仅聚焦噪音甄别、高保真中文化、0-Day/线索核实与排查指引编写：

```mermaid
flowchart LR
    subgraph Script["确定性脚本层（0% AI）"]
        S1["多源采集：fetch_feeds.py"]
        S2["队列分发：intel_cli.py summary / queue"]
        S3["证据缓存与索引：fetch_evidence.py"]
        S4["流式合库与验收：ingest_intel.py + qa"]
        S5["看板发布与白名单推送：build_dashboard.py"]
    end

    subgraph AI["AI Agent 研判层（按待办规模直出或子代理并行）"]
        A1["1. 消费级噪音复核与剔除"]
        A2["2. 全文与时间线技术中文化"]
        A3["3. 既有更新 / 缺项 / THN 线索分诊"]
        A4["4. 主动全网检索增补<br/>0-Day / 订阅组件通告 / 缺项关联情报"]
        A5["5. 一手核实版本、缓解与三段排查指引"]
        A6["6. 输出 JSONL 分片（含 force_include 新增）至 data/staging/YYYY-MM-DD/*.jsonl"]
    end

    S1 --> S2 --> A1 --> A2 --> A3 --> A4
    A3 -->|"已知 URL：fetch / read 无损取证"| S3
    A4 -->|"主动搜索命中 / 阻断回退 search_web"| S3
    S3 --> A5 --> A6 --> S4 --> S5
    S4 -.->|"若 QA 非零则回修"| A2
```

### 职责分工说明

- **确定性脚本层（0% AI）**：
  1. `scripts/fetch_feeds.py`：拉取 CISA KEV、CVEListV5、NVD、GHSA、EPSS 与 THN 线索，经 Diff 引擎写入 `data/vulns.db` 与 `data/raw/`。
  2. `scripts/intel_cli.py`：按「L0 总览 (`summary`) → L1 分页队列 (`queue`/`clues`) → L2 单条 (`show`)」输出待办；对 `translate` 队列保持原文不截断，对 `enrich` 支持 `--exclude-updated` 去重，并承担 `qa` 正则验收（`BAD_VER=0`、`BAD_META=0`、`EN_VULN=0`、`EN_TL=0`）。
  3. `scripts/fetch_evidence.py`：抓取外部公告并剔除页面壳噪声，完整正文存盘于 `data/evidence/YYYY-MM-DD/`，仅向会话返回紧凑索引与硬事实摘要，支持按 `--lines`/`--grep`/`--section` 无损读取。
  4. `scripts/ingest_intel.py` 与 `scripts/build_dashboard.py`：按字段级合并 `data/staging/YYYY-MM-DD/` 微批次 `.jsonl` 并生成 `data/daily_YYYY-MM-DD.json` 与日报，随后导出静态产物发布至 Cloudflare，并经 `scripts/publish_daily_data.py` 按路径白名单推送每日数据至 GitHub。
- **AI Agent 研判层（核心人工替代环节）**：
  1. **噪音复核与剔除**：审核 `queue --type noise` 候选，确认非企业级消费组件后调用 `intel_cli.py delete-cves` 清理。
  2. **高保真技术中文化**：基于 `queue --type translate` 完整原文翻译漏洞标题、概要、修复方案与时间线进展，同时保留组件名、精确版本号、命令与 IOC 原文。
  3. **既有进展与 THN 线索分诊**：核验 `queue --type updated` 新曝光的 KEV/PoC 动向，排查 `clues`（THN）文章是否对应库内已有漏洞或需新收录。
  4. **主动全网检索增补（核心补盲）**：不局限于上游源已吐出条目，由 AI 主动联网检索近 24–48h 新披露 0-Day、重大在野利用链（以 `force_include: true` 破例增补入库）、`config/watchlist.json` 订阅组件最新官方通告，以及针对上游缺乏关键细节的在野漏洞主动搜索关联安全资讯与 PoC/IOC。
  5. **联网取证与三段式排查编写**：调用 `fetch_evidence.py`（遇到 JS/WAF 阻断时回退 `search_web` 或浏览器）核实一手厂商通告，补全精确受影响版本边界、拆分官方补丁与临时止血措施、标注利用前提条件，并编写递进式 `detection_and_hunting`（资产排查 → 暴露面核查 → 入侵日志/IOC）。
  6. **分片落盘与 QA 闭环**：按待办规模直出或扇出子代理写出分片 `.jsonl` 至 `data/staging/YYYY-MM-DD/`；若 `qa` 报出脏版本格式或未译文本，回溯修正直至全量清零。

## 目录结构

- `AGENTS.md`：AI 每日巡检 SOP 与上下文防爆规范（详尽字段规范见 [`docs/field_specs.md`](./docs/field_specs.md)）
- `config/watchlist.json`：自定义软件/组件订阅清单与全局收录阈值
- `data/vulns.db`：SQLite 主库（`vulnerabilities`、`timeline`、`daily_runs`）
- `data/raw/`：多源采集脚本每日拉取的原始合并 JSON 与新闻线索
- `data/evidence/`：本地网页无损净化正文与元数据缓存（按日分桶并默认保留 14 天；已纳入 `.gitignore`，不随白名单推送 GitHub）
- `data/staging/`：AI 单线程或子代理扇出生成的微批次 `.jsonl` 暂存目录（默认保留 14 天；已纳入 `.gitignore`，不随白名单推送 GitHub）
- `dashboard/index.html`：交互式静态看板（默认展示近 30 天活跃及未修复 KEV 漏洞，支持浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出与历史归档按需加载）
- `dashboard/data.js`：由 `scripts/build_dashboard.py` 自动导出的近 30 天活跃热数据包
- `dashboard/vulns.json` / `dashboard/recent.json`：供外部智能体读取的纯 JSON 活跃漏洞与近 7 天进展接口
- `dashboard/archive/`：超过 30 天且无近期进展的漏洞按月拆分归档（`index.json` + `YYYY-MM.json`）
- `dashboard/index_standalone.html`：内联活跃数据后的单文件离线版，便于单独发送或分享
- `reports/YYYY-MM-DD.md`：每日 Markdown 日报归档
- `outbox/telegram_msg.txt`：待推送给 Telegram 的精简摘要队列
- `scripts/`：
  - `fetch_feeds.py`：多源自动化采集脚本（CISA KEV + CVEListV5 + NVD + GHSA + FIRST EPSS + THN 及公开 PoC / 厂商通告源）
  - `fetch_evidence.py`：无损网页净化与本地证据缓存脚本（支持缓存命中、JS/WAF 阻断识别与 `--grep`/`--lines`/`--section` 读取）
  - `intel_cli.py`：渐进式队列调度、局部原始字段读取、`patch-timeline` 与 `qa` 验收工具
  - `db.py`：SQLite 存储、自动状态/评分 Diff 引擎及中文防覆盖保护
  - `ingest_intel.py`：支持 `.json`、`.jsonl` 与 `staging` 目录流式入库、日报合并与归档导出
  - `build_dashboard.py`：导出 `dashboard/data.js`、`vulns.json`、`recent.json` 与 `index_standalone.html`（支持 `--publish` / `--push-github`）
  - `deploy_cloudflare.py`：将静态产物发布到 Cloudflare 并绑定 `vuln-tracker.seckv.com`
  - `publish_daily_data.py`：QA 门禁核验与严格路径白名单 GitHub 自动推送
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
4. **联网抓取与按需核对证据**（存盘至 `data/evidence/YYYY-MM-DD/` 后仅返回紧凑索引，再按行或关键词无损提取）：
   ```bash
   python3 scripts/fetch_evidence.py fetch https://nvd.nist.gov/vuln/detail/CVE-2026-XXXXX
   python3 scripts/fetch_evidence.py read <evidence_id> --grep "affected|fixed" -C 2
   ```
5. **导入 AI 研判或微批次 JSONL 目录并归档**：
   ```bash
   python3 scripts/ingest_intel.py data/staging/YYYY-MM-DD/ ai-daily-intel --export-daily
   ```
6. **发布独立版看板到 Cloudflare**（访问域名 `https://vuln-tracker.seckv.com/`，需先完成 `cf auth login`）：
   ```bash
   python3 scripts/deploy_cloudflare.py
   ```
   也可以在执行 `python3 scripts/build_dashboard.py --publish --push-github` 时一步完成构建、发布与每日数据白名单推送。
7. **发送待推 Telegram 日报**（需配置环境变量 `TELEGRAM_TOKEN` 与 `TELEGRAM_CHAT_ID`）：
   ```bash
   bash scripts/send_telegram.sh
   ```
