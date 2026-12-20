# Qwen3-4B 生成 seed 质量验证（2026-12-08）

## 范围与判定

远端模型为 `Qwen3-4B`，通过远端本机的 OpenAI 兼容接口 `/v1/chat/completions` 调用。测试取自 ChatAFL 与 LoopFuzz 当前代码中的语法模板、seed 补全提示词，温度 0.5。LoopFuzz 默认 `max_tokens=4096`；先前 1024 token 的探针仅用于发现截断风险，本文的主判定使用 4096。单次调用、少量协议和本地容器回放只能说明这些样本的质量，不能推断总体覆盖率或漏洞发现率。

判定分三层：①回答能否被程序的数组提取逻辑读取；②经 LoopFuzz 的 `clean_llm_response → unescape_string → format_string → format_request_message → write_new_seeds` 后，seed 是否保留协议结构；③按目标协议分帧并发送到服务端，是否进入预期状态。各层分开计数。

## 结果

| 路径 | 样本 | 观察结果 |
| --- | --- | --- |
| ChatAFL 语法模板 | FTP、SMTP、RTSP 各 1 次 | 3 次均正常结束，但程序可提取的 JSON 数组为 0；返回说明文字和代码块。不能形成这三次请求所需的语法模板。 |
| ChatAFL seed 补全 | FTP、SMTP 各 2 次 | 4 次回答均含 Markdown 前后文，不能作为整段线缆报文直接写入。SMTP 示例还缺少 DATA 的单独点号结束行。 |
| LoopFuzz 语法模板，4096 token | FTP 首轮加第二轮 | 首轮 41 个可提取数组，35 个不同数组；第二轮 0 个，另有 3 处不能解析的方括号片段。首轮含重复模板。两轮均以 `stop` 结束。 |
| LoopFuzz 语法模板，4096 token | SMTP 首轮加第二轮 | 合计 34 个可提取数组，仅 13 个不同数组；首轮从解释文字误提取 `"<command> <<VALUE>>\r\n"`，并有 `MAIL FROM:<<<VALUE>>>`、`RCPT TO:<<<VALUE>>>` 等格式错误。两轮均以 `stop` 结束。 |
| LoopFuzz 补全 | FTP 匿名登录 | 回答为纯报文；bftpd 对 `PASS ubuntu` 返回 `530 Anonymous login disabled`，后续 `PWD`、`TYPE I` 均返回 `503 USER expected`。模型生成的字节可解析，但没有进入认证后状态。 |
| LoopFuzz 补全，对照 | FTP 已知可登录的初始 seed | 保留 `USER oracle / PASS oraclepass` 后，模型补全的 `PWD` 返回 `257`、`TYPE I` 返回 `200`。说明初始 seed 提供可用凭据时，这条生成路径能达到更深状态。 |
| LoopFuzz 补全 | SMTP 原始收件人 | 生成了完整点号行，但 Exim 对 `RCPT TO:<victim@localhost>` 返回 `550 relay not permitted`，因此 `DATA` 返回 `503`，正文未进入 DATA 状态。 |
| LoopFuzz 补全，对照 | SMTP 已知可接受的收件人 | 新回答的 `EHLO`、`MAIL`、`RCPT`、`DATA` 分别得到 `250`、`250`、`250`、`354`，但模型给每行加两个尾随空格，点号行成为 `.  `。原样回放后服务端等待正文直至超时；只修正该点号行，同一会话得到 `250 OK`。 |
| LoopFuzz 补全 | RTSP，12 条请求 | 回答同时包含真实 CRLF 和字面 `\r\n`。经程序实际清洗、反转义和写入后，C 分帧器得到 23 个 region：12 条非空请求、11 个空 region。Live555 对空 region 全部返回 `400`；非空请求中 2 条 OPTIONS 为 `210`，1 条 DESCRIBE 为 `404`，9 条会话命令为 `454`。未进入有效播放会话。 |

此前 1024 token 下 LoopFuzz 的 FTP、SMTP、RTSP 语法回答都以 `length` 结束；三者虽分别能提取 24、16、14 个数组，但这不是默认 4096 token 配置的完整回答。4096 token 的 FTP、SMTP 首轮和第二轮均正常结束，上表据此判定。RTSP 4096 token 语法模板未重测，不能据 1024 token 的截断结果判定默认配置。

## 机制与结论

LoopFuzz 的同协议示例和补全格式约束明显改善了这组样本的可提取性：FTP/SMTP 语法首轮有数组，FTP/SMTP 补全常能直接输出报文。然而语法数组数量不是有效模板数量；重复、占位模板和错误命令格式仍会进入后续一致性处理。本文只测了一轮，尚未运行完整三轮一致性构建，因此不把数组数称为最终 grammar 数。

seed 的主要瓶颈是目标状态与输出字节。FTP 和 SMTP 的原始补全保持了协议表面格式，但默认身份或地址被服务端拒绝。提供有效初始信息后，FTP 可深入状态；SMTP 则又被点号行的尾随空格阻断。RTSP 的混合换行经过当前后处理形成额外空请求，实际增加了 11 个 `400` 响应。`format_request_message` 会无条件追加两次 CRLF；先前的 `format_string` 则删去末尾换行。这组 FTP/SMTP 输出的最终文件比模型回答多 2 字节。上述发现说明当前远端模型可用于候选 seed 生成，但直接投入模糊测试前应按目标协议验证生成后的字节和服务端状态。

## 证据与复核

- `grammar.json`、`seed.json`：ChatAFL 原始提示词/回答及首轮计数。
- `loopfuzz.json`：LoopFuzz 最初 1024 token 语法与 FTP/SMTP 补全原始回答。
- `loopfuzz_extended.json`：4096 token 语法首轮、第二轮，以及 RTSP、有效收件人 SMTP 补全；含模型报告的 `finish_reason` 和 token 用量。
- `*_raw.txt`、`*_written.raw`：模型回答与程序后处理的最终字节。后处理由 `seed_postprocess_harness.c` 直接链接当前 `LoopFuzz/chat-llm.c` 执行。
- `rtsp_regions.txt`、`smtp_valid_regions.txt`：`region_count_harness.c` 直接链接当前 `LoopFuzz/aflnet.c` 的分帧结果。
- `ftp_replay.json`、`ftp_oracle_replay.json`、`smtp_replay.json`、`smtp_valid_replay.json`、`rtsp_replay.json`：本地 bftpd、Exim、Live555 的回放响应；RTSP 回放严格按 C 分帧器的 23 个 region 发送。
- `assessment.json`：数组与 RTSP 响应汇总。语法数组计数复现 `extract_message_grammars` 的首个 `[` 至首个 `]` 切片规则，按 JSON 数组判定。

回放目标为本地实验容器。Live555 是为此次验证临时启动并在验证后停止的。FTP 的对照使用实验容器中已知可用的 `oracle/oraclepass`；SMTP 的对照使用从 Exim 回显确认可接受的本地收件人。两项对照检验的是目标上下文对 seed 的影响，不代表无上下文生成成功率。
