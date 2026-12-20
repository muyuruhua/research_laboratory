# LightFTP seed 质量：Qwen3-4B 与真实网关 gpt-4o-mini 配对对照

日期：2026-12-09。

## 结论

在本次 20 条相同 LightFTP 补全提示词上，**未经修整的最终 seed 差距明显**：真实网关 gpt-4o-mini 的 20/20 条登录成功，远端 Qwen3-4B 只有 5/20 条登录成功。Qwen 失败的 15 条在 `PASS ubuntu` 后保留两个空格，LightFTP 返回 `530 Invalid user name or password`。仅去掉 Qwen 每行尾随空格，再按相同路径回放，登录变为 20/20。这把主要登录差距定位为模型输出格式与现有后处理组合造成的字节问题，不能据此认定模型经过蒸馏或蒸馏训练质量差。

内容层面仍有差距：gpt-4o-mini 在 20/20 条中包含要求加入的两种命令，且没有必需参数缺失；Qwen 分别为 18/20 和 14/20。按“保留初始序列、加入要求命令、必需参数不空、完成 QUIT”这组基本条件，gpt-4o-mini 为 20/20，Qwen 为 12/20。两者各有 4 条 `MFMT` 参数不符合 RFC 3659 的 14 位时间戳加路径形式；本次 LightFTP 对 `MFMT` 返回 `500`，所以不能把该错误单独解释成两者覆盖率的差异。

## 实验方法

1. 从本地 `Key_Experiment/ablation_20261125/results-lightftp_ablation_q1a512_timed-20261122T164210-1080931/out-lightftp-loopfuzz_1.tar.gz` 的 90 次成功 enrichment 调用中，按位置均匀取 20 条：匿名与 `ubuntu/ubuntu` 两种初始 seed 各 10 条。原始网关响应报告模型 `gpt-4o-mini-2024-07-18`。
2. 在 `fie-gpu2.must.edu.mo` 上，向 `http://127.0.0.1:8000/v1/chat/completions` 发送同一 `messages`，仅把 `model` 改为 `Qwen3-4B`。20 条请求均为 `temperature=0.5`、`max_tokens=4096`，两组均 20/20 以 `stop` 结束。Qwen 20 次生成共用约 33 秒。
3. 将两组原始回答交给本机当前 LoopFuzz `chat-llm.c` 的同一 C 后处理及 seed writer。40/40 条均成功写出，没有代码围栏、字面 `\\r\\n` 或内部空请求；Qwen 15/20 条仍有命令尾随空格，gpt-4o-mini 为 0/20。
4. 在本机 `lightftp:latest` 镜像中，为每条 seed 启动独立实例，按 FTP 命令逐条发送并记录回应。40/40 条回放连接成功。登录状态只据 `PASS` 后的 `230`/`530` 判定；`LIST` 的异步数据连接回应可能与后续命令交错，因此不将后面的状态码逐命令用于模型打分。

| 指标 | gpt-4o-mini | Qwen3-4B |
| --- | ---: | ---: |
| 原始回答正常结束 / C writer 成功 | 20/20 / 20/20 | 20/20 / 20/20 |
| 保留初始命令顺序与凭据值 | 20/20 | 20/20 |
| 凭据字节与初始 seed 完全相同 | 20/20 | 5/20 |
| 最终 seed 有命令尾随空格 | 0/20 | 15/20 |
| 包含提示词要求的两种命令 | 20/20 | 18/20 |
| 存在必需参数为空的命令 | 0/20 | 6/20 |
| `MFMT` 时间戳格式错误 | 4/20 | 4/20 |
| LightFTP 回放登录 `230` | 20/20 | 5/20 |
| 仅修整命令尾空格后登录 `230` | 未做 | 20/20 |

Qwen 缺少要求命令的请求为 `283-56`（缺 `TYPE`）和 `283-76`（缺 `TYPE`）；另有 6 条出现 `XMD5`、`XCRC` 或 `MFMT` 无参数。`assessment.json` 记录逐条判定，`replay.json` 和 `trimmed_replay.json` 记录服务端回应。

## 远端 15 分钟 ablation 的执行结果

已按用户最新参数在远端尝试 `lightftp 1 15 -g q1a512`，设置 `LLM_MODEL=Qwen3-4B`、`CHATAFL_LLM_BASE=http://127.0.0.1:8000/v1/chat/completions`，其余预算、采样和 wallclock 参数保持原命令；本地模型使用无效占位 KEY 即可。离线 dry-run 正确解析为 1 组、1 次、900 秒、目标调用上限 71000。实际运行在目标容器启动处以退出码 1 结束，日志明确为 `docker: command not found`，远端也没有 Docker socket。因此没有 15 分钟 fuzz 结果或覆盖率数据。失败日志为 `remote_ablation_attempt.log`。没有改远端源码或模型。

## 解释边界

网关 20 条响应来自 2026-11-22 的真实运行归档，Qwen 响应在 2026-12-09 按相同请求重新生成；这不是同一时刻的在线随机重复。服务端回放使用本机现成 LightFTP 镜像与当前 C writer，能够比较这些 seed 的字节和登录状态；它不替代远端完整的 15 分钟 fuzzer 实验，也不能推断覆盖率、漏洞发现率或其他协议的总体差距。`MFMT`、`XMD5` 等命令在目标上可能本来就不支持，错误响应有时也是 fuzzing 所需的探索状态。

复核材料：`prepare_pairs.py`、`archive_pairs.json`、`qwen_requests.json`、`run_qwen_remote.py`、`qwen_results.jsonl`、`assess_pairs.py`、`assessment.json`、`replay_pairs.py`、`replay.json`、`trimmed_replay.json`。
