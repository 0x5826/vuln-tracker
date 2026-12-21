# AGENTS.md — Vuln Tracker 每日漏洞情报巡检与校对规范

本仓库是一个**零第三方依赖（纯 Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的企业漏洞情报追踪与进展分析库。任何加载本目录的 AI 智能体在执行每日更新、手工补充或数据修复时，必须严格遵循以下标准作业程序（SOP）。

## 1. 目录与核心文件

- `config/watchlist.json`：自定义软件订阅清单与全局收录阈值（`always_include_kev`、`always_include_itw`、`always_include_critical_cvss`）。
- `data/vulns.db`：SQLite 主库，包含 `vulnerabilities`、`timeline`、`daily_runs` 三张表。
- `data/raw/feeds_YYYY-MM-DD.json`：多源采集脚本输出的原始合并数据。
- `data/raw/news_clues_YYYY-MM-DD.json`：安全媒体 RSS（如 The Hacker News）近 72 小时情报线索，仅作 Step 3 AI 研判输入，不直接自动入库。
- `scripts/fetch_feeds.py`：多源自动化采集脚本（CISA KEV + CVE.org CVEListV5 滚动 24–48h 增量 + NVD API v2.0 公开与修订增量 + GHSA + Nuclei Templates / PoC-in-GitHub / Exploit-DB + Microsoft MSRC / Palo Alto / Fortinet / Cisco PSIRT + FIRST EPSS 阈值晋升 + The Hacker News RSS 线索抽取），仅依赖 Python 3.9+ 标准库。
- `scripts/db.py`：数据库 Schema、状态/评分 Diff 引擎及中文防覆盖逻辑（`_keep_zh_or_new`：自动英文源更新不会覆盖已有中文文本，但新的中文内容会覆盖旧中文）。
- `scripts/ingest_intel.py`：将结构化 JSON 写入 `data/vulns.db`、生成 `reports/YYYY-MM-DD.md` 与 `outbox/telegram_msg.txt`，并自动触发看板重建。
- `scripts/build_dashboard.py`：从 `data/vulns.db` 导出近 30 天披露/更新及未修复 KEV 活跃数据至 `dashboard/data.js`、`dashboard/vulns.json`、`dashboard/recent.json` 与 `dashboard/index_standalone.html`，并将 30 天前无近期进展的历史记录按月（`YYYY-MM`）拆分输出到 `dashboard/archive/`（支持 `--publish` 与 `--push-github` 参数）。
- `scripts/deploy_cloudflare.py`：使用 `cf deploy --prebuilt` 将 `dashboard/index_standalone.html`、`dashboard/vulns.json`、`dashboard/recent.json`（及 `dashboard/archive/` 按月归档目录）发布到 Cloudflare（Workers & Pages 静态站点托管），并绑定域名 `vuln-tracker.seckv.com`。
- `scripts/publish_daily_data.py`：在零异常验收（`BAD_VER=0`、`BAD_META=0`、`EN_VULN=0`、`EN_TL=0`）与 JSON/HTML 完整性门禁通过后，仅按严格白名单暂存每日数据、日报与导出看板产物并安全提交推送至 GitHub（严禁混入代码或配置变更）。
- `dashboard/index.html` + `dashboard/data.js`：日常双文件静态看板（默认展示全部攻击方式活跃漏洞并支持按 `REMOTE` / `NON_REMOTE` 筛选，支持浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出）。
- `dashboard/index_standalone.html`：将 `data.js` 内联后的单文件离线版，用于外部分享。

## 2. 每日「脚本 + AI 全量校对与检索」双引擎 SOP

每次执行每日巡检（推荐频率：每日约东八区 07:00）时，按顺序完成以下 5 步：

### Step 1：读取订阅配置
读取 `config/watchlist.json`，确认自定义软件订阅清单（`subscriptions`）与全局收录阈值（默认 `always_include_kev: true`、`always_include_itw: true`、`always_include_critical_cvss: 9.0`）。

### Step 2：运行多源结构化采集脚本
在项目根目录执行（需联网）：
```bash
python3 scripts/fetch_feeds.py
```
脚本会自动拉取 CISA KEV、CVEListV5 增量、NVD 新增与修订增量（含 `Exploit` 标签识别）、GHSA、Nuclei Templates / PoC-in-GitHub / Exploit-DB、MSRC / Palo Alto / Fortinet / Cisco 厂商 PSIRT 及 FIRST EPSS 阈值晋升，并写入 `data/vulns.db` 与 `data/raw/feeds_YYYY-MM-DD.json`；同时会抓取 The Hacker News 近 72 小时 RSS 文章摘要至 `data/raw/news_clues_YYYY-MM-DD.json`（仅作线索暂存，由 Step 3 AI 自主裁决是否合入，不自动入库）。

### Step 3：AI 线索研判、联网补盲与存量进展核验
审阅脚本线索并结合搜索引擎补充滞后或遗漏的情报（过去 24–48 小时）：
1. **安全媒体线索人工/AI 甄别（The Hacker News 等）**：读取 `data/raw/news_clues_YYYY-MM-DD.json`，逐条研判是否涉及值得追踪的企业级 0-day、重大在野利用（即使未列 CVE 编号或 CVSS < 9.0）、重要供应链/RCE 漏洞或已有漏洞的新增利用态势；
   - 由 AI 决定是否合入 `data/daily_YYYY-MM-DD.json`（纯恶意软件投毒事件、普通数据泄露或消费级无关新闻直接忽略）；
   - 决定合入的条目**必须**进一步联网追溯厂商官方通告、NVD 或 CVE.org 核实精确版本号与修复方案，不得仅凭媒体摘要编造字段；
2. **0-day / 刚披露严重漏洞**：尚未进入 NVD/GHSA 富化的最新 0-day、CNA 刚签发的严重漏洞（CVSS ≥ 9.0）、新增在野利用/CISA KEV、公开 PoC；
3. **高影响在野利用链**：CVSS 虽低于 9.0，但具备公开利用链或重大企业影响的高危漏洞（入库 JSON 中必须设置 `"force_include": true`）；
4. **存量漏洞进展追踪**：核查 `data/vulns.db` 中已有高危/在野漏洞的新进展（新增勒索/在野利用态势、PoC 公开、厂商发布补丁或新的临时缓解方案）；
5. **在野 / 高危缺项强制联网补盲**：凡 `is_kev = true`、公开 PoC 或 `CVSS ≥ 9.0` 但仍缺少 `affected_versions`、`exploit_conditions`、`detection_and_hunting` 或 `mitigation` 的记录，**必须**联网检索厂商官方安全通告、NVD、CISA 警报及权威分析报告补齐；若官方确未公开精确版本或 IOC，须留空或标注待厂商披露，严禁编造；
6. **自定义订阅组件**：若 `config/watchlist.json` 中配置了企业软件清单，同步检索对应厂商安全通告。

### Step 4：全量数据 AI 校对与分层中文化（必做）
**不得跳过校对直接交付脚本原始输出。** 对本次所有新增及更新的记录逐条执行：

1. **真实性红线**：所有版本号、修复版本、URL、日志特征与 IOC 必须来自官方安全通告、NVD、CVE.org 或权威安全团队一手报告，**严禁编造**；未知字段明确标注待补充/待追踪。
2. **版本号格式校对**：
   - 严禁出现 `0 < 1.7.5`、`* < 2.0`、`unspecified`、`n/a` 等脏格式，统一规范为 `Product < 1.7.5`、`Product <= 1.7.5` 或 `Product >= 1.22.0, < 1.26.3`；
   - **严禁以偏概全的模糊缩写**：遇到多产品或多分支枚举型通告（如 Cisco、VMware、Fortinet、Apache 等），不得仅凭前几条草稿缩写为 `9.16.x 等受影响版本`，必须核实完整 CVEListV5 / 官方通告全部受影响大分支与范围（多构建分支可折叠为 `9.16.x（9.16.1–9.16.4.92 共 37 个版本）` 等精确区间；单版本分支须标明 `10.0.0（仅 1 个受影响版本）`；分支 > 3 个时按行分条列出并注明各分支修复或迁移方案）；
   - 严格核对 `<` 与 `<=` 边界（尤其注意 CVEListV5 的 `lessThan` vs `lessThanOrEqual`）。
3. **元数据与噪音校对**：
   - 补全缺失或为 `n/a` / `unknown` 的 `vendor`、`product`、`attack_vector`（取值限定：`NETWORK` / `ADJACENT` / `LOCAL` / `PHYSICAL`）；
   - 剔除非企业级消费噪音（如普通 WordPress 插件/主题、家用路由/行车记录仪等，除非列入 KEV 或命中自定义订阅）。
4. **分层中文化规范**：
   - **保留原文**：CVE/GHSA 编号、厂商名、产品/包名、精确版本号、CPE/PURL、函数/文件/路径/参数名、命令与 IOC 必须原样保留；
   - **重点漏洞**（CISA KEV、命中订阅、公开 PoC、CVSS ≥ 9.5、新增进展）：补全全部中文研判字段，并严格拆分「官方修复建议（`remediation`，升级/根治）」与「临时缓解措施（`mitigation`，无需升级的止血/Workaround）」；其中 `detection_and_hunting` 必须严格按 **「1. 受影响资产排查 → 2. 互联网暴露面核查 → 3. 入侵日志与 IOC 排查」** 三段递进格式编写；
   - **列表换行与利用条件规范**：`exploit_conditions`、`detection_and_hunting`、`remediation`、`mitigation` 中的多条要点统一使用换行分隔的 `1. ...\n2. ...` 格式（避免 `①②③`、`1)` 或同行分号串写；`scripts/db.py` 入库时亦会自动执行幂等归一化）；其中多项 `exploit_conditions` 默认按“需同时满足”解释，若实际为“满足其一即可”的并列触发路径，必须在开头显式写明 `满足以下任一条件：`；
   - **其余全球高危漏洞**：确保 `title`、`summary`、`remediation` 及对应 `timeline.detail` 全部翻译为精炼 SOC 中文，不得残留英文段落。

### Step 5：入库、重建看板、零异常验收与发布
1. 将本次 AI 补盲、进展更新与深度研判结果写入 `data/daily_YYYY-MM-DD.json` 并入库：
   ```bash
   python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel
   ```
2. 若对 `data/vulns.db` 做了批量汉化或清洗，重新生成双版本看板：
   ```bash
   python3 scripts/build_dashboard.py
   ```
3. **交付前必须执行全库验收**，确认以下 5 项异常均为 `0`（同时清理所有临时 `tmp_*.json` 文件）：
   ```bash
   python3 - << 'EOF'
   import re, sqlite3
   conn = sqlite3.connect("data/vulns.db")
   conn.row_factory = sqlite3.Row
   has_zh = lambda s: any("\u4e00" <= ch <= "\u9fff" for ch in (s or ""))
   rows = conn.execute("SELECT * FROM vulnerabilities").fetchall()
   tl = conn.execute("SELECT id, cve_id, title, detail FROM timeline").fetchall()
   bad_ver = [r["cve_id"] for r in rows if re.search(r"(?:^|\s)0[ \t]*<|(?<![>=,\s])[ \t]+\d+\.\d+[^\s；;,]*[ \t]*<[ \t]*\S+|n/a\s*n/a", r["affected_versions"] or "", re.I)]
   bad_meta = [r["cve_id"] for r in rows if not (r["vendor"] or "").strip() or not (r["product"] or "").strip() or (r["vendor"] or "").lower() == "n/a" or (r["product"] or "").lower() == "n/a"]
   en_v = [(r["cve_id"], f) for r in rows for f in ("title", "summary", "remediation") if (r[f] or "").strip() and not has_zh(r[f])]
   en_tl = [r["id"] for r in tl if ((r["title"] or "").strip() and not has_zh(r["title"])) or ((r["detail"] or "").strip() and not has_zh(r["detail"]))]
   print(f"TOTAL={len(rows)} TIMELINE={len(tl)} BAD_VER={len(bad_ver)} BAD_META={len(bad_meta)} EN_VULN={len(en_v)} EN_TL={len(en_tl)}")
   EOF
   ```
4. **发布最新独立版看板到 Cloudflare 并按白名单自动同步数据到 GitHub（零异常验收通过后必做）**：
   将最新的 `dashboard/index_standalone.html`、`dashboard/vulns.json`、`dashboard/recent.json` 与归档分片发布至 Cloudflare（`https://vuln-tracker.seckv.com/`），并通过白名单门禁同步每日数据产物至 GitHub：
   ```bash
   python3 scripts/build_dashboard.py --publish --push-github
   ```
   > 若已在入库时直接联动发布，也可运行 `python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel --publish --push-github`，或仅同步数据时单独运行 `python3 scripts/publish_daily_data.py`（支持 `--dry-run` 预检）。该机制严格排除 `scripts/`、`config/`、`AGENTS.md`、`dashboard/index.html` 等代码与配置变更；若暂存区已存在非白名单文件会自动中止。日常人工代码与配置改动继续遵循确认与 `code-review-checker` 审查流程。

## 3. 入库 JSON 结构示例（`data/daily_YYYY-MM-DD.json`）

```json
{
  "vulnerabilities": [
    {
      "cve_id": "CVE-2026-XXXXX",
      "title": "Vendor Product (< X.Y.Z) 未认证远程代码执行漏洞",
      "vendor": "Vendor",
      "product": "Product",
      "severity": "CRITICAL",
      "cvss": 9.8,
      "epss": 0.42,
      "attack_vector": "NETWORK",
      "status": "EXPLOITED",
      "is_kev": true,
      "kev_date": "2026-12-15",
      "poc_available": true,
      "force_include": false,
      "affected_versions": "Product >= 1.0.0, < 1.2.3（修复于 1.2.3）",
      "cpe_purl": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
      "exploit_conditions": "1. 公网暴露管理端口；2. 启用了默认组件。",
      "detection_and_hunting": "1. 检查版本号；2. 回溯 WAF/访问日志中异常请求路径。",
      "summary": "简明 SOC 中文技术概要。",
      "remediation": "升级至官方安全版本 1.2.3 或更高版本。",
      "mitigation": "暂无法升级时：1. 限制管理口访问来源 IP；2. 临时关闭受影响功能。",
      "official_url": "<官方安全通告 URL>",
      "agent_prompt": "",
      "references": ["<官方安全通告或 NVD/CVE.org URL>"],
      "published_date": "2026-12-15",
      "timeline": [
        {
          "event_date": "2026-12-15",
          "event_type": "PATCH_RELEASED",
          "title": "厂商发布安全补丁 1.2.3",
          "detail": "修复未认证远程代码执行漏洞并给出临时缓解方案。",
          "source_url": "<来源通告 URL>"
        }
      ]
    }
  ]
}
```

> 说明：`status` 常用值为 `NEW` / `POC_PUBLIC` / `EXPLOITED` / `PATCHED` / `IGNORED`；`timeline.event_type` 常用值为 `DISCOVERED` / `PUBLISHED` / `PATCH_RELEASED` / `POC_PUBLIC` / `KEV_ADDED` / `STATUS_CHANGE` / `SCORE_CHANGE` / `UPDATE`。`timeline` **仅记录真实世界的漏洞安全进展**（新披露、新补丁、公开 PoC、列入 KEV、在野利用升级或实质评分变化）；若仅补齐存量漏洞缺失元数据、修正版本号或补充排查基线，`scripts/db.py` 会静默完善主记录（`enriched`），**严禁伪造** `AI 巡检补盲`、`补齐元数据`、`THN 线索复核`、`状态更新为 NEW` 等内部工作流水账写入 `timeline`。
