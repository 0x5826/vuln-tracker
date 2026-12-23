# 字段校对、中文化与入库格式规范（按需参考）

本文件从 [AGENTS.md](file:///Users/dante/Gitea/vuln-tracker/AGENTS.md) 拆出，仅在执行版本号校验、深度研判编写或整理 `daily_YYYY-MM-DD.json` 时按需读取。

---

## 1. 版本号格式与多分支规则

1. **禁止脏格式**：严禁 `0 < 1.7.5`、`* < 2.0`、`unspecified`、`n/a`；统一规范为 `Product < 1.7.5`、`Product <= 1.7.5` 或 `Product >= 1.22.0, < 1.26.3`。
2. **禁止模糊缩写**：遇到多分支/多产品枚举通告（如 Cisco、VMware、Fortinet、Apache 等），不得简写为 `9.16.x 等受影响版本`，必须核实官方通告与 CVEListV5 全量分支：
   - 多构建分支折叠区间：`9.16.x（9.16.1–9.16.4.92 共 37 个版本）`
   - 单版本分支标明：`10.0.0（仅 1 个受影响版本）`
   - 分支 > 3 个时按行分条列出并注明各分支修复/迁移方案
3. **边界核对**：严格区分 CVEListV5 `lessThan`（`<`）与 `lessThanOrEqual`（`<=`）。

---

## 2. 元数据、去噪与分层中文化

1. **元数据补全**：补全缺失或 `n/a`/`unknown` 的 `vendor`、`product`、`attack_vector`（仅限 `NETWORK` / `ADJACENT` / `LOCAL` / `PHYSICAL`）。
2. **消费噪音剔除**：普通 WordPress 插件/主题、家用路由/光猫/行车记录仪/个人移动端非企业软件直接删除（除非列入 KEV 或命中 `config/watchlist.json` 订阅）。
3. **保留原文**：CVE/GHSA 编号、厂商名、产品/包名、精确版本号、CPE/PURL、函数/文件/路径/参数名、命令与 IOC 必须保留原文。
4. **重点漏洞全字段要求**（CISA KEV、命中订阅、公开 PoC、CVSS ≥ 9.5、本日重大进展）：
   - 严格拆分 `remediation`（官方升级/补丁根治）与 `mitigation`（无需升级的临时止血/Workaround）；
   - `detection_and_hunting` 必须按三段递进编写：
     1. `1. 受影响资产排查：...`
     2. `2. 互联网暴露面核查：...`
     3. `3. 入侵日志与 IOC 排查：...`
   - 多条要点（`exploit_conditions`、`detection_and_hunting`、`remediation`、`mitigation`）统一使用换行 `1. ...\n2. ...`，禁止 `①②③`、`1)` 或同行分号串写；
   - 多项 `exploit_conditions` 默认按「需同时满足」解释；若实际为并列可触发路径（OR），必须在开头显式写明 `满足以下任一条件：`。
5. **其余全球高危漏洞**：确保 `title`、`summary`、`remediation` 与 `timeline` 均为精炼 SOC 中文。

---

## 3. 入库与增量补丁 JSON 示例

### 3.1 `data/daily_YYYY-MM-DD.json`（新增或增量 Patch 均可只传需更新字段）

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
      "exploit_conditions": "1. 公网暴露管理端口；\n2. 启用了默认组件。",
      "detection_and_hunting": "1. 受影响资产排查：检查组件运行版本；\n2. 互联网暴露面核查：核查公网端口映射与管理口暴露；\n3. 入侵日志与 IOC 排查：回溯 WAF/访问日志异常请求。",
      "summary": "简明 SOC 中文技术概要。",
      "remediation": "升级至官方安全版本 1.2.3 或更高版本。",
      "mitigation": "暂无法升级时：\n1. 限制管理口访问来源 IP；\n2. 临时关闭受影响功能。",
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

- 常用 `status`：`NEW` / `POC_PUBLIC` / `EXPLOITED` / `PATCHED` / `IGNORED`
- 常用 `timeline.event_type`：`DISCOVERED` / `PUBLISHED` / `PATCH_RELEASED` / `POC_PUBLIC` / `KEV_ADDED` / `STATUS_CHANGE` / `SCORE_CHANGE` / `UPDATE`
- **增量更新既有漏洞**：调用 `ingest_intel.py` 更新库内已有记录时，仅需传 `cve_id` 与要补充/更新的字段（以及需要新加的真实世界 `timeline` 事件）；`scripts/db.py` 会自动保留既有中文与 `references`。**严禁**伪造 `AI 巡检补盲`、`补齐元数据`、`THN 线索复核` 等内部工作流水账写入 `timeline`。

### 3.2 `data/staging/YYYY-MM-DD/*.jsonl` 微批次流式补丁与时间线补丁

- 支持每行一条 JSON 漏洞对象（局部更新或完整新增均可），同一 `cve_id` 跨文件时由 `ingest_intel.py` 按文件名排序并在导出 `--export-daily` 时按字段级无损合并。
- `timeline_patches` 既可单独使用 `python3 scripts/intel_cli.py patch-timeline <path>`，也可直接放入 `data/staging/YYYY-MM-DD/` 目录（行内含 `id` + `title`/`detail` 或 `{"timeline_patches": [...]}`），由 `ingest_intel.py` 一并入库。

### 3.3 `intel_cli.py patch-timeline` 批量汉化时间线补丁

```json
{
  "timeline_patches": [
    {
      "id": 1234,
      "title": "NVD 公开披露（CVSS 9.8）",
      "detail": "厂商已在最新版本修复该越权访问缺陷。"
    }
  ]
}
```
