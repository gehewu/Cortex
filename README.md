# LLM-CTF-Solver

> 基于 [BUUCTF_Agent](https://github.com/MuWinds/BUUCTF_Agent) 二次开发，Apache 2.0 协议继续开源。
> [gehewu](https://github.com/gehewu) / LLM-CTF-Solver

基于 LLM 的双模式安全自动化 Agent：**CTF 自动解题** + **授权渗透测试**。

## 核心功能

| 特性 | 说明 |
|------|------|
| **双模式** | CTF 模式（提取 Flag） / 渗透测试模式（漏洞发现 + 报告） |
| **工具系统** | 18 个内置工具，自动发现注册；支持 MCP 协议扩展；命令安全黑名单 |
| **RAG 知识库** | ChromaDB 混合检索（向量 + BM25 + LLM Reranker），42 个安全技能库，首次运行自动导入 |
| **交互** | 全自动模式 / 手动审批模式（可反馈引导方向） |
| **防幻觉** | ≤4096 字节工具输出原文直传；多维度僵局检测，自动切换攻击策略 |
| **记忆压缩** | 步数达阈值时 LLM 压缩历史为结构化摘要，120s 超时保护 |
| **Prompt 版本管理** | `prompts/v1/` 目录存储，可快速回滚 |

## 快速开始

### 1. 安装

```bash
git clone https://github.com/gehewu/LLM-CTF-Solver.git
cd LLM-CTF-Solver
pip install -r requirements.txt
```

环境要求：Python 3.10+，Linux / Kali / WSL。（windows也可以，但是可能会遇到各种小问题）

### 2. 配置

复制 `config.example.json` 为 `config.json`，填入 API Key：

```json
{
    "llm": {
        "solve_agent":  { "model": "deepseek-v4-flash", "api_key": "sk-xxx", "api_base": "https://api.deepseek.com" },
        "analyzer":     { "model": "deepseek-v4-flash", "api_key": "sk-xxx", "api_base": "https://api.deepseek.com" },
        "pre_processor":{ "model": "deepseek-v4-flash", "api_key": "sk-xxx", "api_base": "https://api.deepseek.com" },
        "embedding":    { "model": "BAAI/bge-m3",        "api_key": "sk-xxx", "api_base": "https://api.siliconflow.cn/v1" }
    },
    "prompt_version": "v1",
    "max_history_steps": 50,
    "compression_threshold": 7,
    "max_stuck_steps": 5,
    "tool_config": { "python": {} },
    "mcp_server": {}
}
```

LLM 基于 litellm 调用，支持 DeepSeek、SiliconFlow、Groq、Together 等兼容 OpenAI API 的厂商。

**测试连接**：

```bash
python test_llm.py
```

### 3. 工具执行方式（可选）

**本地 subprocess**（默认）：

```json
"tool_config": { "python": {} }
```

**Docker 沙箱**：

```json
"tool_config": { "python": { "sandbox_mode": "docker" } }
```

**SSH 远程执行**（连接 Kali 等安全机器）：

```json
"tool_config": {
    "ssh_shell": { "host": "127.0.0.1", "port": 22, "username": "kali", "password": "kali" }
}
```

### 4. MCP 服务，可选

```json
"mcp_server": {
    "burp": {
        "type": "stdio",
        "command": "java",
        "args": ["-jar", "mcp-proxy.jar", "--sse-url", "http://127.0.0.1:9876"],
        "lazy": true
    }
}
```

`"lazy": true` 延迟到首次使用时才连接，服务不可用时静默跳过。

## 使用

### CTF 模式

```bash
echo "你的CTF题目描述" > question.txt
python main.py --mode ctf
python main.py --mode ctf --export-writeup   # 自动生成 Writeup
```

### 渗透测试模式

```bash
# 编写 scope.txt 授权范围文档
python main.py --mode pentest
```

报告自动输出至 `reports/`，含漏洞清单、CVSS、OWASP 分类。

### Docker 部署

```bash
docker compose build
docker compose run --rm ctf-agent --mode ctf
```

挂载说明：`config.json` 只读注入，`rag_db`/`logs` 命名卷持久化，`writeups`/`reports` 目录挂载输出。

> **注意**：容器内 Docker 沙箱不可用（默认 subprocess）；镜像基于 slim，未预装 Kali 工具，可通过 `ssh_shell` 连接外部 Kali 机器；Windows 下的 MCP 路径需调整为 Linux 路径。

## 内置工具

| 类别 | 工具 |
|------|------|
| **执行引擎** | `python`（subprocess/Docker/SSH）、`ssh_shell` |
| **Web/网络** | `network`、`web_tools`、`jwt_tools`、`exploit_templates` |
| **隐写/密码** | `stego_tools`、`crypto_tools`、`crypto_attacks`、`codec` |
| **逆向/文件** | `reverse_tools`、`binary_analysis`、`file_analyzer`、`forensics_tools` |
| **其他** | `android_tools`、`powershell_tools`、`challenge_classifier`、`mcp_adapter` |

所有工具在 `ctf_tool/` 目录下，Agent 启动时自动扫描注册，无需手动配置。

## 安全技能库

`skills/` 下预置 42 个渗透技能（SQLi、XSS、SSRF、SSTI、XXE、JWT、命令注入等），**渗透测试模式下自动加载**：

- **Prompt 索引注入**：启动时生成轻量技能索引 + 现象→漏洞路由表，注入每次思考 Prompt
- **RAG 检索**：技能完整正文导入 ChromaDB，Agent 按需搜索对应方法论

新增技能：在 `skills/` 下创建 `SKILL.md`（YAML frontmatter + Markdown），执行 `python cli.py kb reset -f`。

## 知识库 CLI

```bash
python cli.py kb stats                  # 统计
python cli.py kb search "RSA攻击"        # 混合检索
python cli.py kb add                    # 交互式添加
python cli.py kb list                   # 分页列表
python cli.py kb export backup.json     # 备份
python cli.py kb import backup.json     # 恢复
python cli.py kb reset -f               # 重置并重新种子导入
```

包含两个 ChromaDB 集合：`ctf_knowledge`（通用知识 + 安全技能）、`agent_memory`（跨会话长期记忆）。

## 项目结构

```
LLM-CTF-Solver/
├── main.py                    # 入口
├── cli.py                     # 知识库管理 CLI
├── test_llm.py                # LLM 连接测试
├── config.json                # 主配置（不入库）
├── config.example.json        # 配置模板
├── Dockerfile                 # Docker 部署
├── docker-compose.yml
├── agent/                     # 推理引擎（SolveAgent / Analyzer / Memory / Workflow）
├── ctf_tool/                  # 18 个内置工具
├── utils/                     # 工具加载 / LLM 封装 / 安全黑名单 / 技能加载
├── rag/                       # ChromaDB 知识库 + 种子数据
├── prompts/v1/                # Prompt 模板（CTF + 渗透）
├── skills/                    # 42 个安全技能
├── logs/                      # 运行日志（30 天清理）
├── writeups/                  # CTF Writeup 输出
├── reports/                   # 渗透测试报告输出
└── requirements.txt
```

## 安全提示

- **权限隔离**：避免 root 运行，默认拦截 21 类高危命令
- **Docker 沙箱**：Python 工具支持容器隔离
- **日志审计**：所有操作记录在 `logs/`
- **API Key 保护**：`config.json` 在 `.gitignore` 中，通过环境变量 `LLM_API_KEY_<NAME>` 覆盖
