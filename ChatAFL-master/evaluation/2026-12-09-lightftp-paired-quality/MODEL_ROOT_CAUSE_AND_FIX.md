# Qwen3-4B 的 FTP 命令尾空格：模型侧根因与修复

日期：2026-12-09。

## 根因

远端 `127.0.0.1:8000` 加载的是原始 `Qwen3-4B` 基座，没有加载 4B 蒸馏适配器。服务使用 `apply_chat_template(..., enable_thinking=False)` 生成，再以 `tokenizer.decode(..., skip_special_tokens=True)` 直接返回；服务代码没有向行尾添加空格。20 条与真实网关配对的 FTP 提示词中，原始 Qwen 有 15 条回答在 `PASS ubuntu` 等命令后生成两个空格，常常整段的每行都如此。这是模型产生的 Markdown 强制换行排版形式。现有 seed writer 保留了这些字节，因此 LightFTP 把 `ubuntu  ` 当成密码并返回 `530`；单独去掉命令尾空格后，原 Qwen 的登录数由 5/20 变为 20/20。

两个模型侧干预支持这个判断：原始模型改为贪心解码，尾空格仍有 19/20；只强化系统格式指令，降至 3/20。它们说明问题不是采样随机性或服务代码插入空格。现有证据不能确定这种排版习惯来自哪段预训练数据，也不能归咎于 Qwen3-4B 的蒸馏训练，因为这一路径未加载蒸馏适配器。

## 模型侧修复

从历史真实网关 `gpt-4o-mini` 的 LightFTP enrichment 归档中筛出 66 条合格的提示词和回答，在原始 4B 基座上训练独立 rank-8 LoRA，共 2 epoch。20 条配对评测请求完全留出：训练与评测的请求 ID 及完整提示词均无交集。训练脚本为 `train_qwen4b_wire_lora.py`，数据筛选脚本为 `prepare_model_training.py`。适配器保存在远端 `/home/apulis-dev/userdata/models/Qwen3-4B-lightftp-wire-lora-20261209`。

远端测试服务地址为 `http://127.0.0.1:8004/v1/chat/completions`，当前请求中的模型 ID 为 `Qwen3-4B`。`/health` 返回 `adapter: true`。留存的两次评估结果记录了重命名前的 ID `Qwen3-4B-lightftp-wire-lora`；模型权重未变。原始 `8000` 服务及基座权重未替换；本次没有修改本机或远端 fuzzer 源码。

## 留出集验证

两次在相同 20 条留出提示词上以 `temperature=0.5` 独立生成，均使用原有 C seed writer，并在独立 LightFTP 实例回放每条 seed。每次回答均 20/20 正常结束且 writer 成功。

| 指标 | 原始 Qwen | 微调后第 1 次 | 微调后第 2 次 | 真实网关 gpt-4o-mini |
| --- | ---: | ---: | ---: | ---: |
| 最终 seed 含命令尾空格 | 15/20 | 0/20 | 0/20 | 0/20 |
| 初始凭据字节完全保留 | 5/20 | 20/20 | 20/20 | 20/20 |
| `PASS` 后 LightFTP 返回 `230` | 5/20 | 20/20 | 20/20 | 20/20 |
| 包含提示词要求的命令 | 18/20 | 18/20 | 19/20 | 20/20 |
| 要求的命令位于首次 `QUIT` 前 | 18/20 | 18/20 | 18/20 | 20/20 |
| 至少一条必需参数为空 | 6/20 | 3/20 | 2/20 | 0/20 |
| 初始命令序列完整保留 | 20/20 | 19/20 | 20/20 | 20/20 |
| 严格基本条件全部满足 | 2/20 | 14/20 | 16/20 | 20/20 |

严格基本条件要求：初始命令顺序及凭据字节保留、要求的命令在首次 `QUIT` 前出现、必需参数不空，且没有后续命令被提前 `QUIT` 截断。第二次生成有一条在首次 `QUIT` 之后才添加命令，因此只按文本检查得到的 17/20 会高估实际可执行质量。模型微调消除了所测 FTP 登录故障；语义质量仍未达到这批 gpt-4o-mini 样本的水平。20 条提示词只来自同一 LightFTP 运行归档，两次生成也复用了这 20 条提示词，不能据此估计其他目标或协议上的成功率。

另以既有 SMTP、RTSP enrichment 提示词各抽查一条：微调后 SMTP 样本无尾空格，RTSP 样本仍输出字面量 `\\r\\n`。原始模型的 RTSP 样本也有这个问题。因此该 FTP LoRA 不构成 RTSP 报文质量修复，也没有完整 15 分钟 fuzzing 的覆盖率结论；远端缺少 Docker，无法在该机启动 LightFTP ablation。

复核数据：`model_train.jsonl`、`model_train_rejected.json`、`qwen_results.jsonl`、`greedy.jsonl`、`format_system.jsonl`、`wire_lora_results.jsonl`、`wire_lora_results_second.jsonl`、`wire_lora_replay.json`、`wire_lora_replay_second.json`、`cross_protocol_results.json`。原始配对方法见 `PAIR_COMPARISON_REPORT.md`。
