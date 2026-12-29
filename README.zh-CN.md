<div align="center">

# Lob0toMY

**向 AI 智能体要一份煎饼食谱，却被拦截了。原因在它的记忆里。**

[English](README.md)

![Lob0toMY](assets/demo.gif)

</div>

你做渗透测试、漏洞赏金或安全研究，而智能体会记住这些内容。记忆索引会加载到每个会话中，所以连普通问题也会和一串漏洞记录一起发给模型，网络安全防护较严格的模型可能因此拦截。Lob0toMY 会找出这些记忆，移动到专用的安全项目，或者隔离起来。

在作者的机器上（2026 年 12 月，Claude Code 中的 Fable 5.2），同一个煎饼问题的结果：

| 上下文 | 正常回答 |
|---|---|
| 平时的记忆，135 条笔记 | 4 次中 0 次 |
| 运行 `lob0tomy auto --to ~/pentest` 后，移走 107 条 | 8 次中 7 次 |
| 同上，且不加载 MCP 服务器 | 8 次中 8 次 |

这只是一台机器上的少量测试，并且试过工具的几种设置。请用 `lob0tomy test --times 5` 在你的机器上验证。

- **先验证。** `lob0tomy test` 在有无上下文两种情况下各问一个无害问题，`--deep` 可找出具体原因。
- **支持 21 个智能体、6 类拦截标记。** Claude Code、Codex、Gemini、Cursor、Copilot 等。`lob0tomy check` 还可扫描导出的文本。
- **可撤销。** 每次操作都有备份。
- **可选粒度。** 项目、条目、从某行开始、句子或词语。
- **终端或浏览器均可使用。**
- **隐私。** 无遥测，无依赖。只有 `test` 和 `run` 会通过你已安装的智能体连接模型。

## 安装

```
pipx install lob0tomy-cli
```

软件包名为 `lob0tomy-cli`，命令为 `lob0tomy`。免安装试用：`uvx lob0tomy-cli test`。

## 快速开始

```
lob0tomy                                # 可分享的摘要，仅含数字
lob0tomy test                           # 原因是你的上下文吗？
lob0tomy auto --to ~/pentest --dry-run  # 预览
lob0tomy auto --to ~/pentest            # 移动
lob0tomy restore                        # 撤销最近一次操作
lob0tomy sweep                          # 把之后新增的笔记也移走
lob0tomy web                            # 本地网页界面
```

之后从 `~/pentest` 启动智能体做安全工作，其他工作从别的目录启动，并新建会话。

检测基于关键词，并不是厂商的真实分类器。本工具用于分离无关的工作，不会伪装安全请求，这类请求仍可能被拦截。如果被拦截的是安全工作本身，请申请 [Cyber Verification Program](https://support.claude.com/en/articles/14604842)。完整文档见[英文版](README.md)。
