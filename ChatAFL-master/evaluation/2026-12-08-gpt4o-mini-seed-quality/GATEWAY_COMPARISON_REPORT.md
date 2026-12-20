# 真实网关 gpt-4o-mini 与 Qwen3-4B 的 seed 问题对照

日期：2026-12-08。数据源为 `Key_Experiment/ablation_20261125` 的 bftpd、exim、live555 三个目标，每个目标的 `native512` 组 3 个运行，共 9 个归档。归档的 `run-config.jsonl` 标明模型为 `gpt-4o-mini`、网关为 `ai-apigateway.must.edu.mo/openhub/v1/chat/completions`、最大输出 4096 token；成功调用的 `llm-calls.jsonl` 实际报告 `gpt-4o-mini-2024-07-18`。这批归档只有 LoopFuzz，没有 ChatAFL 基线运行，因此不能据此断言 ChatAFL 接入真实网关时是否出现 Qwen 测试中的 0/3 语法提取失败。

## 原始数据表

| 目标 / 协议 | 三次运行中的 enriched seed 数 | 模型原始补全含代码围栏 | 最终 seed 含围栏或字面 `\r\n` | 与 Qwen 问题对应的最终字节检查 | 归档中可回放的新状态路径 |
| --- | ---: | ---: | ---: | --- | ---: |
| bftpd / FTP | 180 / 180 / 180，共 540 | 0 / 540 | 0 / 540 | 540/540 均以 `USER ubuntu`、`PASS ubuntu` 开头；0/540 有命令间空行 | 434 |
| exim / SMTP | 90 / 90 / 90，共 270 | 133 / 270 | 0 / 270 | 237/270 含 `DATA`，均有精确的单独 `.` 行；0/270 是 `.  ` 等带空格的点号行；9/270 含未替换的 `{{BASE64_ENCODED_...}}` 占位符 | 165 |
| live555 / RTSP | 315 / 161 / 315，共 791 | 791 / 791 | 0 / 791 | 最终 seed 共 10,470 个 RTSP region，空 region 为 0；没有 Qwen 样本的重复 CRLF 空请求 | 702 |

以上 `enriched seed` 是归档 `queue/id:...,orig:enriched_...` 中的实际输入文件。原始补全来自 `llm-archive/*.resp`，以 `llm-calls.jsonl` 的 `channel=enrichment` 和 `request_id` 配对。`native_runs.json` 保存每次运行的计数、模型版本、原始回答示例和 seed 结构；`sample_*.raw` 是直接从原归档提取的最终 seed。

## 与 Qwen3-4B 已发现问题逐项对照

1. **Markdown 与说明文字：原始回答中也会出现，但这批最终 seed 已清洗。** gpt-4o-mini 的 SMTP 补全有 133/270 次、RTSP 补全有 791/791 次包含代码围栏；最终 1,601 个 seed 均无围栏。示例：exim 运行 1 的 `263-11.resp` 从代码围栏开始，最终队列 seed 保留纯 SMTP 报文。不能把原始回答的 Markdown 直接算成已写入的坏 seed。
2. **语法模板能提取数组，但存在重复与内容错误。** 9 次运行的语法调用均有可提取数组、均以 `stop` 结束；每个运行的 5 个已保存语法输出也都有数组。合计 15 个输出/目标：FTP 提取 740 个数组，逐输出去重后合计 672；SMTP 为 375 和 332；RTSP 为 279 和 203。SMTP 中 67 个数组包含 `<<<VALUE>>>` 这样的错误占位写法；RTSP 中 255/279 个数组的请求首行缺少 `RTSP/1.0`。这与 Qwen 的模板重复、语义不可靠问题同类。提取数量不等于有效线缆模板数量，也不等于最终被接纳的 pattern 数。
3. **FTP 匿名登录受阻：这批归档没有相同现象。** 540 个最终 FTP seed 全部继承 `USER ubuntu`、`PASS ubuntu`。434 条已保存的新 IPSM 路径中，432 条含相邻的 `331→230`，即认证成功的响应状态。剩余 2 条路径不能据此判为登录失败。
4. **SMTP 点号行失效：这批归档没有相同字节问题，但仍有内容错误。** 237 个含 `DATA` 的最终 seed 均有精确 `.` 结束行，无尾随空格。另有 33 个不含 `DATA`、使用 `BDAT` 的 seed 也含 `.` 行；这个点号不能当作 BDAT 的结束标志。全部 270 个 seed 中有 9 个保留 `{{BASE64_ENCODED_USERNAME}}` 等未替换占位符。这说明清洗没有保证 SMTP 内容全部可用。165 条已保存的新 IPSM 路径中，95 条含相邻的 `354→250`，说明至少这些会话完成了 DATA。其余路径可能针对 BDAT、错误状态或尚未到达 DATA，不能直接计为模型失败。
5. **RTSP 空 region：这批归档没有相同后处理问题。** 虽然原始回答普遍有代码围栏，最终 791 个 seed 的 10,470 个 region 均非空。702 条已保存的新 IPSM 路径中，185 条含连续的 `201→202→203` 2xx 状态序列；436 条含 `454`，525 条含 `404`。部分无效流或会话可能是刻意的错误状态探索，仅凭状态码不能把所有这类 seed 判为质量失败。Qwen 测试中 11 个空 region 全部收到 `400`，而本批路径记录中仅 1/702 条含 `400`。

## 解释边界

这是归档中的真实网关运行证据，覆盖三个目标和每个目标三个 native 运行；它不是相同提示词、相同初始 seed、相同代码版本的模型随机对照。Qwen 验证使用当前代码和少量新请求；历史归档使用当时的 `fuzzer_commit=72050c994`，并有目标特定初始 corpus。尤其 FTP 的可用账号、RTSP 的真实流路径，以及后处理清洗，都会影响最终质量。因此可以回答“这些历史最终 seed 是否重现了同类问题”，不能把全部差异归因于模型本身。

`replayable-new-ipsm-paths` 仅保存新状态路径，表中的路径数和相邻状态计数不代表全部 seed 的成功率，也不能独立证明安全漏洞或覆盖率提升。live555 第二次运行只保存 161 个 enriched seed，已经按实际归档数量计入，没有补齐或外推。

## 可复核材料与下一步

- `analyze_gateway_archives.py` 流式读取 9 个原始 `.tar.gz`，按请求 ID 关联原始回答与调用日志，并统计最终 seed、语法输出和归档状态路径。
- `native_runs.json` 保存逐运行原始计数、少量原始回答、seed 示例和归档路径；`sample_sources.json` 给出 3 个 `.raw` 样本对应的精确 tar 成员名。
- Qwen 对照见 `../2026-12-08-qwen-seed-quality/SEED_QUALITY_REPORT.md`；该报告保留了远端回答、当前后处理的最终字节和服务端回放。

若要把差异归因于模型，下一步应固定同一 LoopFuzz 提示词、初始 seed、后处理版本和目标容器，对 Qwen3-4B 与 gpt-4o-mini 各生成多次，再按相同服务端响应状态配对比较。历史归档已经足以说明：gpt-4o-mini 也会输出 Markdown 和有缺陷的语法模板；本批最终 seed 没有重现 Qwen 样本的 FTP 登录失败、SMTP 点号尾随空格和 RTSP 空 region，但 SMTP 仍有未替换占位符，不能判为全部有效。
