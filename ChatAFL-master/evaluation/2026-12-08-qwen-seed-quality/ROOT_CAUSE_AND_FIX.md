# Qwen3-4B seed 质量问题：根因与修复

日期：2026-12-08。不能从现有证据推断 Qwen3-4B 经过了蒸馏，也不能把这些故障归因于蒸馏训练质量。真实网关的 gpt-4o-mini 归档同样存在 Markdown 回答和错误语法占位符。Qwen 与网关历史运行的提示词、初始 seed 和代码版本不同。

## 故障定位

| 现象 | 可观察的直接原因 | 本次处理 |
| --- | --- | --- |
| ChatAFL 的 FTP/SMTP/RTSP 模板请求 0/3 可提取 | 原提示词混用 RTSP、HTTP 示例，格式要求不明确；续问直接拼接多行文本，可能构造非法 JSON | 改为同协议示例、明确 JSON 数组格式、用 json-c 构造两轮消息；拒绝明显未替换占位符 |
| ChatAFL 补全包含 Markdown | 旧提示词只要求“modified sequence”，原始回答直接交给 seed 路径 | 明确只返回原始报文，提取代码围栏内内容后再交给后续处理 |
| LoopFuzz SMTP 的 `.  ` 不能结束 DATA | 模型在点号后加空格；清洗器保留空格；`format_string` 还会删除末尾的 `.` | 只在 DATA 正文中将带空格的点号规整为 `.`；两套代码的 `format_string` 均保留末尾点号 |
| LoopFuzz RTSP 出现 11 个空 region | 回答同时有字面 `\r\n\r\n` 和真实空行；反转义后产生重复分隔符 | 对独立一行的字面 RTSP 分隔符只保留一个边界 |
| FTP 登录收到 `530` | 输入 seed 为 `USER anonymous / PASS ubuntu`，实验 bftpd 禁止匿名登录 | 提示词要求保留输入凭据，移除暗示匿名账户可用的示例；进入认证状态仍需提供目标可用账户 |

## 验证

- 同一 Qwen3-4B 服务 `http://127.0.0.1:8000/v1/chat/completions`，用新 ChatAFL 第一轮提示词重测 FTP/SMTP/RTSP，分别得到 27、8、7 个可解析数组；旧提示词的三次测试均为 0。原始回答保存在 `chatafl_prompt_probe_after_fix.json`。这证明输出格式改善，不证明语法内容全部正确：新回答仍有 FTP 可疑命令和 SMTP `<<<VALUE>>>`，后者现已在语法提取阶段拒绝。
- 用修订后的 ChatAFL 补全提示词单次重测 FTP、SMTP，两个回答均不再带 Markdown，但 FTP 返回无参数的 `TYPE`，SMTP 返回 `<QUIET>` 正文且缺少 DATA 终止点号。见 `chatafl_seed_prompt_probe_after_fix.json`。这说明格式约束和去围栏不能替代目标语义检查；这两个新回答不能称作可执行的有效 seed。
- 因此又在 ChatAFL 的补全提示词加入协议约束并用同一服务重测。FTP 的 `TYPE I` 有参数，SMTP 的 DATA 有具体正文和精确点号；两次均无 Markdown。见 `chatafl_seed_prompt_probe_with_protocol_hint.json`。FTP 仍继承输入中的无效匿名账号，SMTP 仍需目标服务确认收件人；这组单次回答不能推断总体成功率。
- 对原 Qwen RTSP 回答重新执行实际 C 后处理和 C 分帧器，23 个 region 降为 12 个，等于 12 条非空请求；结果见 `rtsp_fixed_written.raw`、`rtsp_fixed_regions.txt`。
- 对原 Qwen SMTP 有效收件人回答重新后处理，点号行由 `.  ` 变为 `.`。本地 Exim 回放中 `DATA` 返回 `354`，点号返回 `250 OK`；见 `smtp_fixed_written.raw`、`smtp_fixed_replay.json`。
- `test_postprocess_regression.py` 覆盖实际 C writer/splitter 的上述样本、DATA 在末尾、混合转义和 BDAT 正文保留；`chatafl_format_harness.c` 覆盖模板请求 JSON、非法占位符过滤、代码围栏提取和末尾点号保留；`grammar_filter_harness.c` 直接验证 LoopFuzz 的占位符过滤。

## 仍需区分的质量问题

“数组可提取”和“seed 字节可分帧”都只是接口条件。FTP 是否登录成功、SMTP 收件人是否被接受、RTSP 是否取得有效 Session，需要目标服务的响应确认。fuzzing 也可能有意探索错误状态，因此不能把所有 4xx/5xx 当作模型错误。若要判断模型训练是否是剩余瓶颈，应固定同一提示词、初始 seed、后处理和目标服务，对 Qwen3-4B 与 gpt-4o-mini 做配对多次采样，并分别统计可解析模板、最终字节、服务端状态与新覆盖。
