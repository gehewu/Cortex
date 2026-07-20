# Cortex — LLM 驱动的 CTF 自动化解题与渗透测试平台

<p align="center">
  <img src="webui/frontend/public/logo.png" alt="Cortex Logo" width="120"/>
</p>

Cortex 是一个基于大语言模型（LLM）的自动化 CTF 解题与渗透测试系统。它采用 **Commander + Blackboard + MessageBus** 多 Agent 架构，集成 20+ CTF 专用工具、RAG 知识库、ToT/MCTS 推理增强、交互式调试等能力，通过 Web UI 提供实时可视化的解题过程。

---

## 目录

- [核心特性](#核心特性)
- [系统架构](#系统架构)
- [项目结构](#项目结构)
- [快速开始](#快速开始)
- [配置说明](#配置说明)
- [Agent 系统](#agent-系统)
- [CTF 工具集](#ctf-工具集)
- [知识库系统](#知识库系统)
- [推理增强](#推理增强)
- [Web UI](#web-ui)
- [API 参考](#api-参考)
- [安全机制](#安全机制)
- [交互式调试](#交互式调试)
- [技能体系](#技能体系)
- [数据库](#数据库)
- [开发指南](#开发指南)

---

## 核心特性

| 特性 | 说明 |
|---|---|
| **多 Agent 协作** | Commander + ReconAgent + ExploitAgent + AnalysisAgent，通过 Blackboard 共享状态 |
| **20+ CTF 工具** | 覆盖 Web/Crypto/Pwn/Reverse/Forensics/Stego/Misc 全题型，自动发现注册 |
| **ToT + MCTS 推理** | 思维树 + 蒙特卡洛树搜索双引擎，动态切换，突破线性推理局限 |
| **RAG 知识库** | ChromaDB 向量检索 + BM25 混合搜索，目录扫描自动同步，Markdown 文件即知识 |
| **7 大 Specialist** | Crypto/Web/Pwn/Reverse/Forensics/Network/Misc，自动注入领域知识和 Prompt |
| **51 个 Skills** | 从 SQL 注入到堆利用，每个 Skill 提供攻击方法论、工具链、检测清单 |
| **交互式调试** | 断点拦截工具调用、运行时状态探查、表达式求值、失败重试 |
| **实时可视化** | 攻击链图谱 + 知识图谱 + 运行时状态面板，WebSocket 实时推送 |
| **沙箱信任机制** | CTF 模式高权限（允许 os/subprocess/socket），渗透模式严格限制 |
| **多模态能力** | OCR + 二维码识别 + 视觉大模型分析，支持图片类 CTF 题目 |
| **自学习闭环** | Few-Shot 经验记忆 + Prompt 弱点检测 + 工具反馈统计，解题越做越好 |
| **动态工具生成** | Agent 运行时自主编写 Python 工具，AST 安全审计，自动注册复用 |

---

## 系统架构

```
┌─────────────────────────────────────────────────────────────────┐
│                        Web UI (Vue 3)                           │
│  SessionView · AttackChainGraph · FactGraph · DebugPanel · ...  │
└────────────────────────────┬────────────────────────────────────┘
                             │ WebSocket + REST API
┌────────────────────────────▼────────────────────────────────────┐
│                     FastAPI Backend                              │
│  Session CRUD · WS Streaming · Debug API · KB API · ...         │
└────────────────────────────┬────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────┐
│                  Multi-Agent Workflow                            │
│                                                                  │
│  ┌──────────┐  MessageBus  ┌───────────┐  MessageBus  ┌──────┐ │
│  │ ReconAgent│◄──────────►│ Commander  │◄──────────►│Exploit│ │ │
│  └─────┬────┘             │   Agent    │             │ Agent │ │
│        │                  └─────┬──────┘             └──┬───┘ │ │
│        │                        │                       │      │ │
│        ▼                        ▼                       ▼      │ │
│  ┌──────────────────────────────────────────────────────┐     │ │
│  │                    Blackboard                        │     │ │
│  │   事实(Fact) · 假设(Hypothesis) · 发现(Finding)     │     │ │
│  └──────────────────────────────────────────────────────┘     │ │
│                             │                                   │ │
│                    ┌────────▼────────┐                          │ │
│                    │   ToolAgent      │                          │ │
│                    │  20+ CTF Tools   │                          │ │
│                    └─────────────────┘                          │ │
│                                                                  │
│  ┌──────────┐  ┌───────────┐  ┌──────────┐  ┌──────────────┐  │ │
│  │ToTSolver │  │MCTSSolver │  │Specialist│  │DynamicToolGen│  │ │
│  └──────────┘  └───────────┘  └──────────┘  └──────────────┘  │ │
└─────────────────────────────────────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────────┐
│                     支撑系统                                     │
│  RAG KnowledgeBase · MemorySystem · SemanticCache · SQLite DB   │
│  LLM (litellm) · ChromaDB · Few-Shot · PromptOptimizer         │
└─────────────────────────────────────────────────────────────────┘
```

---

## 项目结构

```
Cortex/
├── agent/                          # Agent 核心模块
│   ├── base_agent.py               # 基础 Agent（LLM 调用、工具执行循环）
│   ├── tool_agent.py               # 工具 Agent（工具执行、断点拦截）
│   ├── solve_agent.py              # 解题 Agent（CTF/渗透模式入口）
│   ├── commander.py                # 指挥官 Agent（多 Agent 编排核心）
│   ├── multi_agent_workflow.py     # 多 Agent 工作流（顶层入口）
│   ├── workflow.py                 # 传统工作流（单 Agent 入口）
│   ├── blackboard.py               # 共享状态板（事实/假设/发现）
│   ├── message_bus.py              # 消息总线（Agent 间任务分发）
│   ├── attack_surface.py           # 攻击面管理（目标/服务/漏洞）
│   ├── attack_chain.py             # 攻击链图谱构建器
│   ├── fact_graph.py               # 知识图谱构建器
│   ├── tot_solver.py               # Tree of Thoughts + Beam Search
│   ├── mcts_solver.py              # Monte Carlo Tree Search
│   ├── debugger.py                 # 交互式调试控制器
│   ├── dynamic_tool_generator.py   # LLM 动态工具生成
│   ├── few_shot.py                 # Few-Shot 经验记忆检索
│   ├── tool_chain_matcher.py       # 工具链自动匹配与推荐
│   ├── prompt_optimizer.py         # Prompt 弱点检测与优化
│   ├── skill_retriever.py          # 技能检索器
│   ├── context_window.py           # 上下文窗口管理
│   ├── checkpoint.py               # 检查点保存与恢复
│   ├── memory.py                   # Agent 记忆管理
│   ├── analyzer.py                 # 分析 Agent
│   ├── hypothesis_task_bridge.py   # 假设-任务桥接
│   ├── task_agent.py               # 任务执行 Agent
│   ├── tot_thinker.py              # ToT 思考生成器
│   ├── user_interface.py           # 用户界面抽象（CLI/WebSocket）
│   └── specialists/                # 领域专家
│       ├── base.py                 # 专家基类
│       ├── crypto.py               # 密码学专家
│       ├── web.py                  # Web 安全专家
│       ├── pwn.py                  # Pwn 专家
│       ├── reverse.py              # 逆向专家
│       ├── forensics.py            # 取证专家
│       ├── network.py              # 网络专家
│       └── misc.py                 # Misc 专家
│
├── ctf_tool/                       # CTF 工具集（自动发现注册）
│   ├── base_tool.py                # 工具基类 BaseTool
│   ├── web_tools.py                # Web 安全工具（HTTP/爬虫/目录扫描）
│   ├── network.py                  # 网络工具（端口扫描/代理/whois）
│   ├── crypto_tools.py             # 密码学工具（RSA/AES/哈希/编码）
│   ├── crypto_attacks.py           # 密码学攻击（频率分析/Vigenere/替换密码）
│   ├── binary_analysis.py          # 二进制分析（checksec/ROPgadget/one_gadget）
│   ├── reverse_tools.py            # 逆向工具（strings/objdump/反编译）
│   ├── reverse_automated.py        # 逆向自动化（Ghidra/angr/r2pipe）
│   ├── pwn_exploit.py              # Pwn 利用（pwntools 远程连接/exploit）
│   ├── forensics_tools.py          # 取证工具（文件类型/EXIF/PCAP）
│   ├── stego_tools.py              # 隐写工具（LSB/Zsteg/频谱分析）
│   ├── vision_tool.py              # 视觉工具（OCR/二维码/视觉大模型）
│   ├── python.py                   # Python 沙箱执行（信任模式感知）
│   ├── file_analyzer.py            # 文件分析（类型检测/哈希/编码识别）
│   ├── jwt_tools.py                # JWT 工具（解码/伪造/暴力破解）
│   ├── codec.py                    # 编码/解码工具（Base64/Hex/URL/Morse）
│   ├── ssh_shell.py                # SSH 远程 Shell
│   ├── powershell_tools.py         # PowerShell 工具
│   ├── android_tools.py            # Android 工具（APK 分析）
│   ├── exploit_templates.py        # Exploit 模板生成
│   ├── mcp_adapter.py              # MCP 协议适配器
│   ├── challenge_classifier.py     # 题目分类器
│   └── flag_detector.py            # Flag 自动检测
│
├── rag/                            # RAG 知识检索系统
│   ├── rag_service.py              # 向量存储基类（ChromaDB + BM25 混合搜索）
│   ├── knowledge_base.py           # 知识库（通用知识/工具用法/文件同步）
│   ├── memory_base.py              # 经验记忆（Few-Shot/解题记忆/Prompt 弱点）
│   ├── kb_sync.py                  # 知识库目录扫描同步器（增量/全量）
│   ├── seed_knowledge.py           # 旧种子数据导入（兼容）
│   ├── convert_seed_to_md.py       # JSON 种子 → Markdown 转换工具
│   └── seed_data/                  # 旧格式种子数据（JSON）
│       ├── web.json
│       ├── crypto.json
│       ├── pwn.json
│       ├── reverse.json
│       ├── forensics.json
│       └── stego.json
│
├── knowledge/                      # 知识库文件（Markdown，自动同步到 ChromaDB）
│   ├── web/                        # 10 个 Web 安全知识
│   ├── crypto/                     # 6 个密码学知识
│   ├── pwn/                        # 5 个 Pwn 知识
│   ├── reverse/                    # 4 个逆向知识
│   ├── forensics/                  # 5 个取证知识
│   └── stego/                      # 5 个隐写知识
│
├── skills/                         # 技能库（51 个 SKILL.md）
│   ├── sqli-sql-injection/
│   ├── xss-cross-site-scripting/
│   ├── pwn-rop-chain/
│   ├── pwn-heap-exploit/
│   ├── reverse-decompile/
│   └── ...                         # 共 51 个技能目录
│
├── prompts/                        # Prompt 模板
│   └── v1/
│       ├── prompt.yaml             # CTF 模式 Prompt
│       └── pentest_prompt.yaml     # 渗透测试模式 Prompt
│
├── scripts/                        # 辅助脚本
│   └── ghidra/                     # Ghidra Headless 脚本
│       ├── DecompileAllFunctions.py
│       └── FindStringXrefs.py
│
├── utils/                          # 通用工具库
│   ├── database.py                 # SQLite 数据库管理器（WAL 模式，单例）
│   ├── security.py                 # 安全策略（沙箱信任模式 CTF/渗透）
│   ├── semantic_cache.py           # 语义缓存（L1 内存 + L2 DB 双层）
│   ├── tool_cache.py               # 工具结果缓存
│   ├── tools.py                    # 工具自动发现与注册
│   ├── llm_request.py              # LLM 请求封装（litellm）
│   ├── token_tracker.py            # Token 用量追踪
│   ├── text.py                     # 文本处理（压缩/摘要）
│   ├── output_parser.py            # LLM 输出解析
│   ├── tool_composer.py            # 工具组合器
│   ├── tool_result.py              # 工具结果封装
│   ├── tool_result_builder.py      # 工具结果构建器
│   ├── tool_feedback.py            # 工具反馈收集
│   ├── skill_loader.py             # 技能加载器
│   ├── skill_seeder.py             # 技能种子数据
│   ├── self_consistency.py         # 自一致性验证
│   └── diagnostics.py              # 诊断工具
│
├── webui/                          # Web UI
│   ├── app.py                      # FastAPI 主应用
│   ├── api_routes.py               # REST API 路由（KB/Checkpoint/Writeup/Stats）
│   ├── web_interface.py            # WebSocket 用户界面
│   ├── ws_manager.py               # WebSocket 连接管理器
│   ├── log_handler.py              # 日志 WebSocket 推送
│   ├── schemas.py                  # 数据模型
│   └── frontend/                   # Vue 3 前端
│       └── src/
│           ├── components/
│           │   ├── ChatPanel.vue           # 对话日志面板
│           │   ├── AttackChainGraph.vue     # 攻击链图谱可视化
│           │   ├── FactGraph.vue            # 知识图谱可视化
│           │   ├── DebugPanel.vue           # 交互式调试面板
│           │   ├── RuntimeStatus.vue        # 运行时状态面板
│           │   ├── FlagAlert.vue            # Flag 发现通知
│           │   ├── DecisionDialog.vue       # 决策确认对话框
│           │   └── TextInputDialog.vue      # 文本输入对话框
│           ├── views/
│           │   ├── HomeView.vue             # 首页（会话列表）
│           │   ├── SessionView.vue          # 会话详情（4 标签页）
│           │   ├── KnowledgeBaseView.vue    # 知识库管理
│           │   ├── CheckpointsView.vue      # 检查点管理
│           │   ├── WriteupView.vue          # Writeup 查看
│           │   ├── AttachmentsView.vue      # 附件管理
│           │   └── DiagnosticsView.vue      # 诊断信息
│           └── stores/
│               ├── websocket.ts             # WebSocket 状态管理
│               ├── session.ts               # 会话状态
│               ├── attackChain.ts           # 攻击链状态
│               └── factGraph.ts             # 知识图谱状态
│
├── data/                           # 数据目录（SQLite + ChromaDB）
│   └── cortex.db                   # 主数据库
│
├── config.py                       # 配置管理（单例模式，环境变量覆盖）
├── config.json                     # 运行时配置（含 API Key）
├── config.example.json             # 配置模板
├── requirements.txt                # Python 依赖
└── .gitignore
```

---

## 快速开始

### 1. 环境要求

- Python 3.10+
- Node.js 18+（前端构建）
- 推荐使用 Conda/venv 隔离环境

### 2. 安装依赖

```bash
# Python 依赖
pip install -r requirements.txt

# 可选依赖（按需安装）
pip install pytesseract easyocr pyzbar opencv-python Pillow  # 视觉工具
pip install pwntools                                             # Pwn 工具
pip install angr r2pipe                                          # 逆向工具
```

### 3. 配置

```bash
# 复制配置模板并填写 API Key
cp config.example.json config.json
```

编辑 `config.json`，至少填写以下字段：

```json
{
    "llm": {
        "analyzer": {
            "model": "openai/deepseek-v4-flash",
            "api_key": "your-api-key",
            "api_base": "https://api.deepseek.com"
        },
        "solve_agent": { "..." : "..." },
        "pre_processor": { "..." : "..." },
        "embedding": { "..." : "..." }
    }
}
```

> 支持 litellm 兼容的任何模型（OpenAI / DeepSeek / Qwen / Claude 等）。

### 4. 启动

```bash
# 方式 1：直接启动后端（含前端静态文件）
python -m uvicorn webui.app:app --host 0.0.0.0 --port 8001

# 方式 2：开发模式（前后端分离）
# 终端 1 — 后端
python -m uvicorn webui.app:app --host 0.0.0.0 --port 8001 --reload

# 终端 2 — 前端开发服务器
cd webui/frontend
npm install
npm run dev
```

打开浏览器访问 `http://localhost:8001`。

### 5. CLI 模式

```bash
# 命令行交互式解题
python -m agent.solve_agent
```

---

## 配置说明

`config.json` 完整结构：

```json
{
    "llm": {
        "analyzer":       { "model": "", "api_key": "", "api_base": "" },
        "solve_agent":    { "model": "", "api_key": "", "api_base": "" },
        "pre_processor":  { "model": "", "api_key": "", "api_base": "" },
        "embedding":      { "model": "", "api_key": "", "api_base": "" },
        "voter":          { "model": "", "api_key": "", "api_base": "" },
        "deep_voter":     { "model": "", "api_key": "", "api_base": "" }
    },
    "multi_agent": {
        "enabled": true,
        "max_rounds": 8,
        "commander_llm": "solve_agent"
    },
    "tot": {
        "enabled": true,
        "beam_width": 2,
        "candidate_count": 5
    },
    "mcts": {
        "enabled": false,
        "iterations": 15,
        "exploration_constant": 1.0
    },
    "vision": {
        "enabled": false,
        "model": "",
        "api_key": "",
        "api_base": ""
    },
    "knowledge": {
        "base_path": "./knowledge",
        "auto_sync_on_startup": true
    },
    "sandbox_trust": "ctf",
    "max_solve_cost_usd": 5.0,
    "strategy_search": {
        "enabled": true,
        "num_candidates": 3,
        "trigger_on_stuck": true,
        "trigger_every_n": 6
    },
    "prompt_version": "v1",
    "persist_directory": "./data/chroma_db"
}
```

### 环境变量覆盖

| 变量 | 说明 |
|---|---|
| `LLM_API_KEY` | 覆盖所有 LLM 入口的 api_key |
| `LLM_API_KEY_<NAME>` | 覆盖指定 LLM 入口（如 `LLM_API_KEY_ANALYZER`） |
| `SILICONFLOW_API_KEY` | 同 `LLM_API_KEY`（兼容旧称） |
| `WEBUI_API_KEY` | Web UI 认证密钥（未设置则无认证） |
| `WEBUI_WATCHDOG_TIMEOUT` | 会话看门狗超时（秒），默认 180 |
| `WEBUI_PORT` | Web UI 端口，默认 8001 |
| `CORS_ORIGINS` | CORS 允许源（逗号分隔） |

---

## Agent 系统

### 架构层次

| 层次 | 组件 | 职责 |
|---|---|---|
| **Layer 1** | CommanderAgent | 全局编排、假设管理、策略决策 |
| **Layer 2** | ReconAgent / ExploitAgent / AnalysisAgent | 侦察、利用、分析 |
| **Layer 3** | ToolAgent | 工具执行、沙箱、结果处理 |
| **Layer 4** | Blackboard | 事实/假设/发现共享存储 |

### CommanderAgent

核心编排器，负责：

- **任务分解**：将 CTF 题目分解为侦察→分析→利用步骤
- **策略选择**：选择 ToT 或 MCTS 推理模式
- **假设管理**：在 Blackboard 上创建/确认/否定假设
- **多轮编排**：最多 8 轮，每轮分配任务给子 Agent

### Blackboard

多 Agent 间的共享状态板，核心数据结构：

| 类型 | 说明 | 示例 |
|---|---|---|
| **Fact** | 确认的事实，带置信度 | `service:http:80:nginx/1.18` |
| **Hypothesis** | 可验证的假设，状态机 active→confirmed/falsified | `可能存在 SQL 注入` |
| **Finding** | 发现的漏洞或凭据 | `sqli_injection:login_form` |

支持**订阅机制**：Agent 订阅特定事件类型，变更时自动通知。

### Specialist（领域专家）

7 大 Specialist 在解题前自动注入领域知识：

| Specialist | Skill 数量 | 关键技能 |
|---|---|---|
| **Crypto** | 8 | RSA 攻击、AES 分析、哈希扩展、古典密码 |
| **Web** | 23 | SQL 注入、XSS、SSTI、SSRF、JWT、文件上传、反序列化 |
| **Pwn** | 5 | ROP 链、格式化字符串、堆利用、ret2libc、seccomp 绕过 |
| **Reverse** | 3 | 反编译、符号执行、反调试绕过 |
| **Forensics** | 6 | PCAP 分析、内存取证、文件雕刻、日志分析 |
| **Network** | 3 | 端口扫描、代理、服务枚举 |
| **Misc** | 5 | 编码解码、OCR、二维码、隐写 |

### 工具链自动匹配

`ToolChainMatcher` 根据工具名、文件类型、输出类型自动推荐工具链：

```python
# 示例：发现 .pcap 文件 → 自动推荐
file_analyzer → forensics_tools.pcap_analysis → flag_detector
```

- 17 条静态链规则覆盖常见工具组合
- 类型兼容性检查确保工具间输出→输入匹配
- 支持视觉文件类型→vision_tool 推荐

### 动态工具生成

当 Agent 需要的工具不存在时，`DynamicToolGenerator` 可以：

1. LLM 根据需求描述生成 Python 函数
2. AST 安全审计（禁止危险 import/调用）
3. 受限 exec 沙箱执行
4. 自动注册到工具系统，后续直接调用
5. 持久化缓存，跨会话复用

---

## CTF 工具集

所有工具继承 `BaseTool`，通过 `utils/tools.py` 自动扫描 `ctf_tool/*.py` 注册，**无需手动配置**。

### 工具清单（20 个工具，100+ action）

| 工具 | Actions | 说明 |
|---|---|---|
| **web_tools** | http_get, http_post, crawl, dir_brute, cookie_jar | HTTP 请求、爬虫、目录爆破 |
| **network** | port_scan, proxy, whois, dns_lookup, check_alive | 端口扫描、代理、DNS |
| **crypto_tools** | rsa, aes, hash, encode_decode, frequency_analysis | RSA/AES/哈希/编码操作 |
| **crypto_attacks** | caesar_brute, vigenere, substitution, xor_analysis | 密码学攻击方法 |
| **binary_analysis** | checksec, ropgadget, one_gadget, pwntools_check | 二进制安全检查 |
| **reverse_tools** | strings, objdump, decompile, symbol_analysis | 逆向基础工具 |
| **reverse_automated** | ghidra_decompile, angr_execute, r2_analyze, r2_decompile, find_crypto, string_xrefs | Ghidra/angr/r2 自动化 |
| **pwn_exploit** | connect, send, recv, interactive, run_exploit, session_manager | pwntools 远程利用 |
| **forensics_tools** | identify, exif, pcap_analysis, mem_analysis, file_carve, log_analysis | 取证分析 |
| **stego_tools** | lsb_extract, zsteg, spectral_analysis, metadata_check, bin_walk | 隐写提取 |
| **vision_tool** | ocr, qr_decode, vlm_analyze, image_info | OCR/二维码/视觉大模型 |
| **python** | execute | Python 代码沙箱执行（信任模式感知） |
| **file_analyzer** | identify, hash, encoding_detect, extract_strings | 文件类型/编码分析 |
| **jwt_tools** | decode, forge, brute, algorithm_confusion | JWT 解码/伪造/攻击 |
| **codec** | encode, decode, auto_detect | Base64/Hex/URL/Morse 编解码 |
| **ssh_shell** | connect, execute, upload, download | SSH 远程操作 |
| **powershell_tools** | execute, script, download_craddle | PowerShell 命令 |
| **android_tools** | apk_info, decompile, manifest_analysis | APK 逆向分析 |
| **exploit_templates** | generate, customize | Exploit 脚本模板 |
| **flag_detector** | detect | Flag 自动检测与格式匹配 |

### 工具自动发现机制

```python
# utils/tools.py — 自动扫描 ctf_tool/*.py 中的 BaseTool 子类
class BaseTool:
    name: str           # 工具名称
    description: str    # 工具描述
    actions: dict       # action 名称 → 参数 schema

# 无需手动注册，放入 ctf_tool/ 目录即可
```

---

## 知识库系统

Cortex 的知识库采用 **「Markdown 文件 + 目录扫描同步」** 模式，借鉴 CyberStrikeAI 的设计但更轻量：

### 目录结构

```
knowledge/               ← 配置项 knowledge.base_path
├── web/                 ← 分类 = 文件夹名
│   ├── SQL注入.md       ← 标题 = 文件名
│   └── XSS.md
├── crypto/
│   └── RSA攻击.md
└── ...
```

### Markdown 格式

支持 YAML Front Matter：

```markdown
---
tags: web,sqli,database
tools: sqlmap,network_tool
---
# SQL 注入检测与利用

正文内容...
```

### 知识添加方式

| 方式 | 说明 |
|---|---|
| **拖入 .md 文件** | 放入 `knowledge/对应分类/`，启动时自动同步 |
| **API 同步** | `POST /api/kb/sync` — 增量同步，`POST /api/kb/rebuild` — 全量重建 |
| **Web UI** | 知识库页面手动添加/编辑/删除 |
| **代码调用** | `kb.add_general_knowledge()` / `kb.add_tool_knowledge()` / `kb.add_entry()` |
| **自动学习** | 解题成功后自动沉淀解题经验 |

### 增量同步机制

`KnowledgeSync` 对比文件系统与 ChromaDB：

- **新增文件** → 自动嵌入入库
- **内容变更** → 重新嵌入更新（MD5 哈希比对）
- **文件删除** → 自动从 ChromaDB 移除
- **未变更** → 跳过，零开销

### 检索方式

- **混合检索**：ChromaDB 向量检索（HNSW）+ BM25 关键词匹配（权重 0.3/0.7）
- **可选 LLM Rerank**：逐条打分精排
- **元数据过滤**：按 category/tags/tools 筛选

### 知识类型

| 类型 | 存储位置 | 说明 |
|---|---|---|
| 通用知识 | `ctf_knowledge` | 攻击手法、工具用法、最佳实践 |
| 工具知识 | `ctf_knowledge` | 工具使用示例和最佳实践 |
| 文件同步 | `ctf_knowledge` | Markdown 文件自动导入的知识 |
| Few-Shot 示例 | `agent_memory` | 成功解题轨迹，19 个种子 |
| 解题记忆 | `agent_memory` | 问题→解决方案映射 |
| 步骤记忆 | `agent_memory` | 单步操作记录 |
| Prompt 弱点 | `agent_memory` | Prompt 优化建议（自学习） |
| 工具反馈 | `agent_memory` | 工具使用统计和成功率 |

---

## 推理增强

### Tree of Thoughts (ToT)

默认推理模式，在决策点展开多条推理路径：

1. **候选生成**：每个决策点生成 5 个候选策略（高 temperature）
2. **LLM 评估**：批量评估候选质量（1-10 分）
3. **Beam Search**：保留 top-2 执行
4. **全局评审**：每 3 轮全局路径评审，决定继续/回溯/终止
5. **智能回溯**：保留已收集信息，只改变攻击方向

### Monte Carlo Tree Search (MCTS)

可选推理模式，通过 Web UI 或配置开启：

1. **Selection**：UCB1 平衡探索与利用
2. **Expansion**：在叶节点展开 3-5 个候选策略
3. **Execution**：执行最高分候选
4. **Backpropagation**：价值信号沿路径回传

**ToT 与 MCTS 互斥**：切换 MCTS 时自动关闭 ToT，反之亦然。

### 动态切换

```bash
# API 切换
curl -X PATCH http://localhost:8001/api/config \
  -H "Content-Type: application/json" \
  -d '{"mcts": {"enabled": true}}'

# Web UI — 运行时状态面板的「推理模式」按钮
```

---

## Web UI

基于 Vue 3 + TypeScript 构建的单页应用，通过 WebSocket 与后端实时通信。

### 页面结构

| 页面 | 功能 |
|---|---|
| **HomeView** | 会话列表、创建新会话 |
| **SessionView** | 会话详情，4 个标签页 |
| **KnowledgeBaseView** | 知识库管理（搜索/添加/编辑/删除/同步） |
| **CheckpointsView** | 检查点列表（恢复/删除） |
| **WriteupView** | 解题报告查看 |
| **AttachmentsView** | 上传文件管理 |
| **DiagnosticsView** | LLM/MCP 健康诊断 |

### SessionView 标签页

| 标签 | 组件 | 功能 |
|---|---|---|
| **对话日志** | ChatPanel | 实时展示 Agent 思考/工具调用/结果/日志流 |
| **攻击链** | AttackChainGraph | 可视化攻击路径（目标→服务→操作→发现） |
| **知识图谱** | FactGraph | 可视化 Blackboard 事实和假设关系 |
| **调试** | DebugPanel | 交互式调试（断点/探查/求值/历史） |

### RuntimeStatus 面板

实时展示运行时状态，包含：

- **推理模式切换**：ToT ↔ MCTS
- **沙箱模式**：CTF（高权限）/ 渗透（严格）
- **LLM 熔断器**：调用频率监控
- **成本熔断器**：Token 消耗预算
- **僵局检测**：6 维僵局识别
- **凭据清单**：已发现的凭据列表

---

## API 参考

### 会话管理

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/sessions` | POST | 创建会话 |
| `/api/sessions` | GET | 列出所有会话 |
| `/api/sessions/{id}` | GET | 获取会话详情 |
| `/api/sessions/{id}` | DELETE | 删除会话 |
| `/api/sessions/{id}/logs` | GET | 获取会话日志 |
| `/api/sessions/{id}/runtime` | GET | 获取运行时状态 |

### 运行时配置

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/config` | GET | 获取 MCTS/沙箱配置 |
| `/api/config` | PATCH | 更新 MCTS/沙箱配置 |

### 知识库

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/kb/entries` | GET | 分页浏览知识条目 |
| `/api/kb/entries` | POST | 添加知识条目 |
| `/api/kb/entries/{id}` | PUT | 更新知识条目 |
| `/api/kb/entries/{id}` | DELETE | 删除知识条目 |
| `/api/kb/search` | GET | 搜索知识 |
| `/api/kb/sync` | POST | 增量同步 knowledge/ 目录 |
| `/api/kb/rebuild` | POST | 全量重建知识库 |
| `/api/kb/sync-status` | GET | 获取同步状态 |

### 交互式调试

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/sessions/{id}/debug/status` | GET | 调试状态总览 |
| `/api/sessions/{id}/debug/enabled` | PATCH | 开启/关闭调试 |
| `/api/sessions/{id}/debug/breakpoints` | GET | 列出断点 |
| `/api/sessions/{id}/debug/breakpoints` | POST | 添加断点 |
| `/api/sessions/{id}/debug/breakpoints/{bid}` | DELETE | 删除断点 |
| `/api/sessions/{id}/debug/inspect` | GET | 探查 Agent/Blackboard 状态 |
| `/api/sessions/{id}/debug/eval` | POST | 执行诊断表达式 |
| `/api/sessions/{id}/debug/history` | GET | 工具调用历史 |
| `/api/sessions/{id}/debug/last-failed` | GET | 最近失败的工具调用 |
| `/api/sessions/{id}/debug/resume` | POST | 断点恢复（continue/modify/skip） |

### 其他

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/checkpoints` | GET/POST | 检查点管理 |
| `/api/writeup` | GET | Writeup 文件列表 |
| `/api/attachments` | GET/POST/DELETE | 附件管理 |
| `/api/stats/tokens` | GET | Token 使用统计 |
| `/api/diagnostics` | GET | LLM/MCP 健康诊断 |
| `/api/chain/{sid}` | GET | 攻击链数据 |
| `/api/fact-graph/{sid}` | GET | 知识图谱数据 |

---

## 安全机制

### 沙箱信任模式

| 模式 | 权限 | 适用场景 |
|---|---|---|
| **CTF** | 高权限 — 允许 `os`, `subprocess`, `socket`, `eval`, `exec`, `pickle` | CTF 解题，需要完整系统访问 |
| **渗透** | 严格 — 禁止 21 个危险模块 + 9 个危险函数 | 渗透测试，需要严格隔离 |

**CTF 模式仍禁止**：`ctypes`（任意机器码执行）、`marshal`（序列化攻击）

**执行策略**：
- CTF 模式 → subprocess 本地执行（可访问文件系统/网络）
- 渗透模式 → Docker 沙箱优先（网络隔离、资源限制）

### Python 沙箱

`_audit_ast` 在执行前对 Python 代码做 AST 级审计：

- 动态获取信任模式对应的禁止列表
- 拦截 `import` 危险模块、调用危险函数
- CTF 模式跳过魔法属性链检查（解题需要 `__class__.__subclasses__`）
- 执行超时保护（60s run_exploit，30min session timeout）

### API 认证

- 设置 `WEBUI_API_KEY` 环境变量启用认证
- 所有 `/api/*` 请求需携带 `X-API-Key` 头
- 静态文件和 WebSocket 连接免认证

### Rate Limiting

- 每个 IP 120 次/分钟
- 仅限 REST API 端点

---

## 交互式调试

Cortex 提供完整的交互式调试能力，无需重启会话即可诊断和修正 Agent 行为。

### 核心功能

| 功能 | 说明 |
|---|---|
| **断点管理** | 按工具名或正则设置断点，命中时暂停 Agent |
| **工具拦截** | 命中断点后可继续/修改参数/跳过/重试 |
| **状态探查** | 查看 Blackboard 当前假设/事实/发现 |
| **表达式求值** | 在 Agent 上下文中执行只读诊断代码（15s 超时） |
| **调用历史** | 查看所有工具调用的输入/输出/耗时/状态 |
| **失败重试** | 最近失败的工具调用可修改参数后重试 |

### 使用方式

1. Web UI — SessionView 的「调试」标签页
2. API — `/api/sessions/{id}/debug/*` 端点

### 安全约束

- `eval` 端点仅允许只读表达式（AST 审计禁止赋值/删除/网络调用）
- 调试功能默认关闭，需手动开启
- 受 `WEBUI_API_KEY` 认证保护
- 表达式执行 15s 超时

---

## 技能体系

51 个 Skill 分布在 7 大领域，每个 Skill 提供：

- **攻击方法论**：从侦察到利用的完整流程
- **工具链推荐**：该技能对应的工具组合
- **检测清单**：逐步检查项
- **常见绕过**：防护绕过技巧

### 按领域分布

| 领域 | 数量 | 示例 |
|---|---|---|
| Web 安全 | 23 | sqli, xss, ssti, ssrf, jwt, deserialization, race-condition |
| Pwn | 5 | rop-chain, heap-exploit, format-string, ret2libc, seccomp-bypass |
| Reverse | 3 | decompile, symbolic-execution, anti-debug-bypass |
| API 安全 | 6 | api-sec, bola, jwt-abuse, graphql, auth-and-jwt |
| 认证安全 | 4 | authbypass, oauth-oidc, csrf, saml-sso |
| 通用 | 10 | recon, business-logic, prototype-pollution, race-condition |

---

## 数据库

### SQLite 主数据库

路径：`data/cortex.db`，WAL 模式，线程安全单例。

| 表 | 说明 |
|---|---|
| `sessions` | 会话元数据 |
| `session_logs` | 会话日志（实时追加） |
| `checkpoints` | 检查点快照 |
| `tool_embeddings` | 工具向量缓存 |
| `schema_meta` | Schema 迁移标记和恢复点 |

### ChromaDB 向量数据库

路径：`data/chroma_db/`，HNSW 索引。

| Collection | 说明 |
|---|---|
| `ctf_knowledge` | 通用知识、工具用法、文件同步知识 |
| `agent_memory` | Few-Shot 示例、解题记忆、Prompt 弱点、工具反馈 |

---

## 开发指南

### 新增 CTF 工具

1. 在 `ctf_tool/` 下创建 Python 文件，继承 `BaseTool`
2. 定义 `name`、`description`、`actions`
3. 系统自动发现注册，无需修改其他文件

```python
from ctf_tool.base_tool import BaseTool

class MyTool(BaseTool):
    name = "my_tool"
    description = "我的自定义工具"

    actions = {
        "do_something": {
            "desc": "做某事",
            "params": {"input": "str # 输入"},
            "returns": "str # 输出"
        }
    }

    def do_something(self, input: str) -> str:
        return f"处理结果: {input}"
```

### 新增知识

1. 在 `knowledge/对应分类/` 下创建 `.md` 文件
2. 调用 `POST /api/kb/sync` 同步，或等待启动时自动同步

### 新增 Specialist

1. 在 `agent/specialists/` 下创建 Python 文件，继承 `BaseSpecialist`
2. 定义 `name`、`skill_dirs`（指向 `skills/<dir>/SKILL.md`）
3. 在 `agent/specialists/__init__.py` 中注册

### 新增 Skill

1. 在 `skills/` 下创建目录和 `SKILL.md`
2. 格式：名称、描述、方法论、工具链、检测清单
3. 对应 Specialist 的 `skill_dirs` 会自动加载

### 前端开发

```bash
cd webui/frontend
npm install
npm run dev     # 开发服务器 http://localhost:5173
npm run build   # 构建到 dist/
```

---

## 许可证

本项目仅供安全研究和学习使用。请遵守当地法律法规，在授权范围内使用。
