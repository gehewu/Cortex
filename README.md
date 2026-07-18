# Cortex

> 基于大语言模型的双模式安全自动化 Agent：CTF 自动解题 + 授权渗透测试。
> Apache 2.0 开源协议

四层多 Agent 架构 + ToT/MCTS 推理 + 经验记忆 + 多层缓存 + 10 项 LLM 鲁棒性升级 + Web UI 实时可视化（攻击链图谱 + 知识图谱 + 双主题）。

> 📌 **运行环境**：项目直接运行于 Kali Linux，通过本地 subprocess 调用系统工具（curl/sqlmap/nmap/openssl 等），无需 SSH 远程连接。

---

## 快速开始

```bash
git clone https://github.com/gehewu/Cortex.git
cd Cortex
pip install -r requirements.txt

# 配置 API Key
cp config.example.json config.json   # 从模板复制（config.json 已在 .gitignore 中忽略）
vim config.json                      # 填入你自己的 API Key（llm.solve_agent.api_key / llm.embedding.api_key 等）
python test_llm.py                   # 验证连接（含推理模型 + embedding 端点）

# 一键启动（推荐，自动构建前端 + 启动后端）
python start.py                    # Web UI 模式，打开 http://127.0.0.1:8001
python start.py --cli              # CLI 交互模式（默认 CTF）
python start.py --cli pentest      # CLI 渗透测试模式
python start.py --dev              # Web UI 开发模式（后端热重载）
python start.py -p 9000            # 指定端口

# 或手动启动 Web UI
cd webui/frontend && npm install && npm run build && cd ../../
python -m webui.app
# 打开 http://127.0.0.1:8001

# CLI — CTF 解题
echo "你的 CTF 题目描述" > question.txt
python main.py --mode ctf --export-writeup

# CLI — 渗透测试
cat > scope.txt << 'EOF'
测试目标: 192.168.1.100, app.example.com
授权时间: 2026-01-01 至 2026-01-07
EOF
python main.py --mode pentest
```

---

## 核心特性

### 双模式架构

| 模式 | 用途 | 工作流 |
|------|------|--------|
| **CTF 模式** | 自动解题 | 读题 → 信息收集 → 漏洞利用 → Flag 提取 → Writeup |
| **渗透测试** | 授权渗透测试 | 解析授权范围 → 攻击面枚举 → 漏洞验证 → 报告生成 |

两个模式共享同一套工具框架，通过 Prompt 模板、Analyzer Schema、工作流编排区分。

### 推理引擎

| 能力 | 说明 |
|------|------|
| **树搜索 (ToT)** | 每步展开 5 条路径，Beam Search 剪枝（beam_width=2），全局事实池智能回溯 |
| **蒙特卡洛树搜索 (MCTS)** | UCB1 探索/利用平衡，Blackboard 状态增量价值函数，与 ToT 互斥可选 |
| **自一致性投票 (SC)** | 关键决策点 n=7 投票，阈值 0.6+ 才采纳；分歧时升级深度分析 |
| **经验记忆 (Few-Shot)** | 成功轨迹自动采集 → LLM 摘要 → ChromaDB 向量存储 → 后续步骤检索注入 |
| **阶段感知** | 自动识别 recon/exploit/report 阶段，动态切换 Prompt |
| **工具自动组合** | L0 静态链规则 + L1 类型匹配引擎，上一步结果自动推荐下一步工具 |
| **LLM 自主生成工具** | 工具缺失时 LLM 编写 Python → AST 安全审计 → 沙箱执行 → 注册复用 |
| **MCP 协议适配** | 内置 `mcp_adapter` 接入外部 MCP 工具服务器（如 Burp） |

### 可视化（Web UI）

| 能力 | 说明 |
|------|------|
| **攻击链图谱** | 基于 Cytoscape + dagre 的有向无环图，实时确定性生成（零 LLM 成本），展示目标/服务/动作/发现/凭据节点及其依赖关系 |
| **知识图谱** | Blackboard 结构化事实图谱（节点 + 边），支持显式 API 与隐式关系自动推断，三层去重 |
| **双主题 UI** | 暗色（默认）/浅色主题切换，所有组件（含 Cytoscape 图谱）通过 CSS 变量动态适配 |
| **运行时状态面板** | WebSocket 实时推送 + 5s 轮询双通道，覆盖熔断/成本/验证/凭据/僵局 5 类状态 |
| **消息去重与分组** | 同 Agent 连续 think 合并，按 Round 分组折叠 |
| **自动重连** | 指数退避（最多 10 次，上限 30s），重连自动拉取历史日志 |

### Token 优化

- 工具输出规则压缩：零 LLM 成本，节省 ~8K-15K/步
- ≥4KB 输出原文直传（避免 LLM 摘要幻觉）
- 快速分析跳过（Flag 预检测 / <200 字符 / 枚举输出）节省 ~3K-5K/次
- 记忆结构化压缩（零 LLM）节省 ~10K-15K/会话
- 工具向量筛选（30+ → 12，基于 Embedding）节省 ~2K/步
- 静态内容首步注入（Skills 索引）节省 ~1.5K-3K/步

### 缓存与持久化体系

| 层级 | 机制 | 存储 | 作用 |
|------|------|------|------|
| **L1 精确缓存** | Prompt 归一化 MD5 | 内存 + SQLite | 相邻步骤直接命中 |
| **L2 语义缓存** | Embedding 双阈值：≥0.92 直接 / ≥0.78 + 关键词 ≥30% | 内存 + SQLite | 语义相似复用 |
| **RAG 结果缓存** | MD5 + 300s TTL | 内存 | 同方向多步探索免检索 |
| **工具结果缓存** | 参数 + TTL（默认 300s） | 内存 | 相同请求避免重复执行 |
| **工具向量缓存** | Embedding 持久化 | SQLite (`tool_embeddings` 表) | 启动时免重复计算向量 |
| **会话/日志/Checkpoint** | SQLite WAL 模式 | SQLite (`cortex.db`) | ACID 事务 + 崩溃恢复 |
| **经验记忆/Few-Shot** | ChromaDB 向量 | 磁盘 (`rag_db/`) | 跨会话成功轨迹复用 |
| **RAG 知识库** | ChromaDB 混合检索 | 磁盘 (`rag_db/`) | 安全技能知识检索 |

> 💡 **存储架构**：SQLite 作为结构化数据（会话/日志/Checkpoint/Token/语义缓存/工具向量/攻击链/知识图谱）的持久化层；ChromaDB 专用于向量检索（Few-Shot + RAG 知识库）。内存层作为热查询缓存，数据库作为持久化层。

---

## 10 项 LLM 鲁棒性升级

### P0 — 基础鲁棒性（4 项）

| # | 升级 | 说明 |
|---|------|------|
| 1 | **3 层 LLM 回退** | 原生 tool_calls → 堆栈法 JSON → XML 三层兜底，零额外 API 开销 |
| 2 | **LLM 调用熔断** | 连续失败 ≥3 次自动终止并保存 checkpoint；WebSocket 实时推送 `llm_failure` 状态（count/max/triggered） |
| 3 | **5 层 Flag 检测** | 24+ 赛事前缀（含 HackTheBox）+ 通用格式 + 4 层误报过滤 + LLM 语义验证；扫描 `findings.evidence` 与原始输出双通道 |
| 4 | **成本熔断** | 配置 `max_solve_cost_usd`（默认 $5.0），4 个 Agent 全层覆盖；**按模型分别计费**，WebSocket 实时推送 `current/budget/ratio` |

### P1 — 渗透增强（3 项）

| # | 升级 | 说明 |
|---|------|------|
| 5 | **渗透测试 V2 Prompt** | OWASP 10 项 + 6 种非 Web 服务 + 凭据感知 + 攻击链追到底 |
| 6 | **漏洞验证闭环** | LLM 标 likely 置信度时自动启动验证，最多 2 次尝试；WebSocket 推送 started/confirmed/abandoned 状态流转 |
| 7 | **凭据自动跟踪** | 8 种正则匹配 + 4 层误报过滤 + 去重存储 + WebSocket 实时通知新凭据 |

### P2 — 可观测性（3 项）

| # | 升级 | 说明 |
|---|------|------|
| 8 | **日志驱动记忆** | LLM 叙事整合替代硬截断，每 10 条 LLM 语义整合 |
| 9 | **6 维僵局检测** | D2/D3/D4/D6 独立触发，D1 需规则佐证，D5 长步骤；**记录触发维度**并通过 WebSocket 实时推送 |
| 10 | **渗透报告自动生成** | LLM 生成执行摘要 + PoC + 修复建议 + 攻击链 + CVSS 3.1 |

### 会话级鲁棒性

| 机制 | 说明 |
|------|------|
| **Watchdog 超时** | 180s 无进度自动终止（`WEBUI_WATCHDOG_TIMEOUT` 可配置）；**用户正在交互（choose/prompt_text 阻塞）时不视为卡死** |
| **取消传播** | `cancel()` 合并去重，取消信号经线程池传播到 ToT/MCTS 推理循环（`is True` 严格判定，兼容 Mock） |
| **AST 沙箱** | LLM 生成的 Python 代码经 AST 审计（拦截 DANGEROUS_ATTRS 属性链），stdout/stderr/exit_code 分离返回 |
| **本地 Shell 安全** | `execute_shell_command` 通过 `CommandBlacklist`（30+ 正则规则）拦截高危命令，60s 超时，退出码分离返回 |

---

## 配置（config.json）

> ⚠️ **安全提醒**：`config.json` 含真实 API Key，已在 `.gitignore` 中忽略，**切勿提交到版本控制**。
> 仓库提供 [config.example.json](config.example.json) 作为模板，使用前执行 `cp config.example.json config.json` 复制并填入你自己的 Key。
> 也可通过环境变量 `LLM_API_KEY` / `LLM_API_KEY_<NAME>` 覆盖配置文件中的 Key，避免敏感信息落盘。

### LLM 配置

六个独立配置入口，支持所有兼容 OpenAI API 的厂商（litellm 自动路由）：

| 入口 | 用途 | 调用频率 |
|------|------|---------|
| `solve_agent` | 核心推理 — 每步决策、工具选择、经验复用 | 最高 |
| `analyzer` | 步骤输出 JSON 分析、Flag/漏洞检测 | 高 |
| `pre_processor` | 题目/授权范围预处理 + 日志叙事 | 仅启动 |
| `embedding` | 文本向量化 — 语义缓存 L2 + Few-Shot 检索 + RAG 知识库 + 工具向量筛选 | 中 |
| `voter` | 自一致性投票 | 关键决策点 |
| `deep_voter` | 投票深度分析（分歧时） | 偶发 |

```jsonc
{
  "llm": {
    "solve_agent": {
      "model": "openai/deepseek-v4-flash",
      "api_key": "sk-你的Key",
      "api_base": "https://api.deepseek.com"
    },
    "embedding": {
      "model": "openai/Qwen/Qwen3-VL-Embedding-8B",
      "api_key": "sk-你的Key",
      "api_base": "https://api.siliconflow.cn/v1"
    }
    // analyzer / pre_processor / voter / deep_voter 同结构
  }
}
```

### 工具执行方式

项目直接运行于 Kali Linux，通过本地 subprocess 调用系统工具。

**Python 本地执行**（subprocess，默认）：
```json
"tool_config": { "python": {} }
```

**Docker 沙箱**（隔离执行环境）：
```json
"tool_config": { "python": { "sandbox_mode": "docker" } }
```

**本地 Shell 执行**（始终可用，无需配置）：
- 工具名：`execute_shell_command`（类名 `SSHShell` 保留以兼容外部引用，但内部为本地 subprocess）
- 通过 `/bin/bash` 执行，60s 超时，退出码分离返回

**MCP 外部工具服务器**（接入 Burp 等外部工具）：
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

### 关键参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `max_solve_steps` | 100 | 最大解题步数 |
| `max_solve_cost_usd` | 5.0 | 成本熔断阈值（美元） |
| `max_history_steps` | 50 | 最大保留历史步数 |
| `compression_threshold` | 8 | 规则记忆压缩触发步数 |
| `prompt_version` | `"v1"` | Prompt 模板版本 |
| `self_consistency.confidence_threshold` | 0.6 | SC 投票阈值 |
| `multi_agent.enabled` | `true` | 启用多 Agent 架构 |
| `multi_agent.max_rounds` | 8 | 最大编排轮数 |
| `tot.enabled` | `true` | 启用 Tree of Thoughts |
| `tot.beam_width` | 2 | Beam Search 宽度 |
| `mcts.enabled` | `false` | 启用 MCTS（与 ToT 互斥） |
| `strategy_search.trigger_on_stuck` | `true` | 僵局时触发策略搜索 |
| `semantic_cache.similarity_threshold` | 0.92 | 语义缓存命中阈值 |

### 命令安全黑名单

默认拦截高危命令（`rm -rf /`、`mkfs`、Fork 炸弹、`curl|sh` 等 30+ 正则规则），LLM 生成工具受限于白名单模块 + AST 审计。可在 `command_blacklist` 中追加自定义规则。

---

## 工具系统

Agent 启动时自动扫描 `ctf_tool/` 注册，共 **19 个内置工具模块**（含 MCP 适配器，可接入外部工具服务器）：

### 执行引擎
| 工具 | 功能 |
|------|------|
| `python` | Python/Shell 代码执行（subprocess/Docker）+ AST 沙箱审计 |
| `execute_shell_command` | 本地 Kali Shell 命令执行（curl/sqlmap/nmap/openssl 等系统工具，60s 超时，退出码分离） |
| `mcp_adapter` | MCP 协议适配器，接入外部工具服务器 |

### 网络与 Web
| 工具 | 功能 |
|------|------|
| `network_tool` | 端口扫描、HTTP 请求、DNS 查询、目录爆破 |
| `web_tools` | Web 渗透全流程（SQLi/XSS/CMDi/LFI/SSTI/upload/auth） |
| `jwt_tools` | JWT 解析、伪造、爆破（动态 HS256/384/512）、none 漏洞扫描 |
| `exploit_templates` | SQL注入/命令注入/LFI/RFI/XXE 攻击模板 |

### 密码与编码
| 工具 | 功能 |
|------|------|
| `crypto_tools` | 加密识别、频率分析、XOR/古典密码/哈希 |
| `crypto_attacks` | RSA/Fermat/Hastad 广播/Vigenere/XOR 破解（整数根精确计算、公模 gcd 校验、CBC block_size） |
| `codec_tool` | Base64/32/85、URL 编解码、Hex 转换 |

### 文件与取证
| 工具 | 功能 |
|------|------|
| `file_analyzer` | Magic Byte、字符串、PE/ELF 分析（ARM/SuperH 架构、大小端解析、UTF-16/32） |
| `forensics_tools` | PCAP 分析、文件雕刻、Hex 搜索（PNG IEND 精确检测） |
| `stego_tools` | LSB 检测（逐字节 msb_first 位序）、EXIF 分析、binwalk 提取 |

### 逆向与移动
| 工具 | 功能 |
|------|------|
| `reverse_tools` | 逆向全流程（recon/disassemble/strings/patch） |
| `binary_analysis` | ELF/PE 分析、shellcode 检测、Ghidra 桥接 |
| `android_tools` | APK 反编译、清单分析、资源提取 |

### 辅助
| 工具 | 功能 |
|------|------|
| `challenge_classifier` | 题目类型自动分类 |
| `powershell_tools` | Windows 渗透命令模板 |
| `flag_detector` | 5 层 Flag 检测防误报 |

---

## 知识库与技能库

### RAG 知识库

基于 ChromaDB 的混合检索（向量 70% + BM25 30% + 可选 LLM Reranker）：
- 自动从历史解题中学习并复用经验
- RAG 查询 MD5 缓存，300s TTL
- 容错降级：ChromaDB 失败不阻塞主流程

### 安全技能库 (Skills)

`skills/` 目录预置 **45 个**安全技能知识文件，覆盖 Web/API 安全攻击方法论（渗透测试模式下加载）。

双通道注入：
1. **Prompt 索引注入**（仅第 1 步）— 技能名 + 描述索引 + hack 路由表
2. **ChromaDB RAG 检索**（按需触发）— 遇到具体漏洞时检索完整攻击流程

---

## 架构：四层多 Agent 系统

```
┌─────────────────────────────────────────────────────┐
│  Layer 4: 经验记忆 (Few-Shot)                         │
│  成功轨迹存储/检索、动态 Few-Shot、Prompt 优化          │
├─────────────────────────────────────────────────────┤
│  Layer 3: 上下文窗口 (ContextWindowManager)           │
│  Hot (当前轮) / Warm (关键上下文) / Cold (完整历史)    │
├─────────────────────────────────────────────────────┤
│  Layer 2: 专业 Agent (Specialists)                   │
│  Web / Crypto / PWN / Reverse / Forensics / Misc     │
├─────────────────────────────────────────────────────┤
│  Layer 1: CommanderAgent 编排层                      │
│  ReconAgent → ExploitAgent → AnalysisAgent           │
│  Tree of Thoughts / MCTS 推理增强                     │
├─────────────────────────────────────────────────────┤
│  Layer 0: ToolAgent 执行层                           │
│  19 个内置工具 + LLM 动态生成工具                      │
└─────────────────────────────────────────────────────┘
```

- **CommanderAgent**（Layer 1）：全局规划调度，创建假设 → 分发任务 → 监控状态 → 动态调整
- **Blackboard**：共享状态存储，事实/假设/发现/任务队列 + 结构化事实图谱
- **MessageBus**：Agent 间异步任务分发
- **ToT/MCTS**：可选强推理增强，默认 ToT 开启
- **默认路径**：多 Agent 架构；`--single-agent` 回退到单 Agent 模式

---

## Web UI

基于 FastAPI + Vue 3 的浏览器界面，前后端通过 WebSocket 实时同步。

### 启动

```bash
# 一键启动（推荐）
python start.py                     # 自动构建前端 + 启动后端，默认 127.0.0.1:8001
python start.py --dev               # 开发模式（后端热重载）
python start.py -p 9000             # 指定端口
python start.py --host 0.0.0.0      # 监听所有网卡

# 或手动启动
# 生产模式（单服务）
cd webui/frontend && npm install && npm run build && cd ../../
python -m webui.app                 # 默认 127.0.0.1:8001

# 开发模式（前后端热更新，两个终端）
WEBUI_DEBUG=1 python -m webui.app   # 终端 1 — 后端
cd webui/frontend && npx vite       # 终端 2 — 前端 HMR (:5173)
```

### 环境变量

| 变量 | 默认 | 说明 |
|------|------|------|
| `WEBUI_PORT` | `8001` | 后端端口 |
| `WEBUI_HOST` | `127.0.0.1` | 绑定地址 |
| `WEBUI_API_KEY` | （空） | API 鉴权密钥（建议生产环境设置） |
| `WEBUI_DEBUG` | （空） | 设为 `1` 启用热重载 |
| `WEBUI_WATCHDOG_TIMEOUT` | `180` | Watchdog 超时秒数 |
| `CORS_ORIGINS` | （自动） | 自定义允许的前端来源（逗号分隔） |

### 功能

| 功能 | 说明 |
|------|------|
| **会话管理** | 创建/查看/删除解题会话（删除时自动停止后台线程） |
| **实时流式输出** | WebSocket 推送 Agent 思考、工具调用、日志 |
| **消息去重与分组** | 同 Agent 连续 think 合并，按 Round 分组折叠 |
| **运行时状态面板** | 实时显示熔断/成本/验证/凭据/僵局（见下） |
| **攻击链图谱** | Cytoscape 可视化目标/服务/动作/发现/凭据节点及依赖关系 |
| **知识图谱** | Blackboard 事实图谱，节点 + 边结构化展示 |
| **双主题切换** | 暗色（默认）/ 浅色主题，全组件 CSS 变量动态适配 |
| **自动重连** | 指数退避（最多 10 次，上限 30s），重连自动拉取历史日志 |
| **Python 执行选择** | 本地执行 / Docker 沙箱，根据配置自动启用 |
| **运行模式选择** | 自动模式（全自动推进）/ 手动模式（每步人工确认） |
| **结构化输入** | 支持题目类型、提示、授权范围等结构化字段输入 |
| **知识库管理** | 搜索/添加知识条目，查看统计 |
| **Checkpoint 恢复** | 从存档继续未完成的解题（SQLite 持久化） |
| **Writeup 查看** | 列表 + Markdown 渲染详情 |
| **附件管理** | 上传/查看题目附件（50MB 上限） |
| **LLM 诊断** | LLM 连接诊断（含推理模型 + embedding 端点测试） |
| **Token 统计** | 按模型分别显示 Token 消耗和费用（基线快照避免跨会话干扰） |

### 运行时状态面板（实时 WebSocket + 5s 轮询双通道）

后端通过 `/api/sessions/{id}/runtime` 端点 + 6 种 WebSocket 事件实时同步：

| 状态 | WebSocket 事件 | 视觉提示 |
|------|---------------|----------|
| **LLM 熔断** | `breaker` (kind=llm_failure) | 红色背景 + 进度条 + 失败次数 count/max |
| **成本熔断** | `cost_warning` (current/budget/ratio) | 实时显示 `$X / $Y` |
| **漏洞验证** | `verification` (started/confirmed/abandoned) | 蓝色信息条 + 尝试次数 |
| **凭据清单** | `credential` (cred_type/value_preview) | 黄色背景 + 类型标签 + 凭据预览 |
| **僵局状态** | `stuck` (dimension/counter/max) | 紫色条 + 触发维度 D1-D6 |
| **配置确认** | `config` (mode/auto_mode) | 系统消息条显示当前模式 |

### REST API

| 路由前缀 | 用途 |
|----------|------|
| `/api/sessions` | 会话创建/查询/控制（start/stop/runtime） |
| `/api/kb` | 知识库检索/增删/导入导出 |
| `/api/checkpoints` | Checkpoint 列表/恢复/删除 |
| `/api/writeups` | Writeup 列表/详情 |
| `/api/attachments` | 附件上传/下载 |
| `/api/stats` | Token 统计（按模型）/ 重置 |
| `/api/diagnostics` | LLM 连接诊断（含 embedding 端点） |

---

## CLI 详细操作

### 命令行参数

```bash
python main.py [选项]
```

| 参数 | 说明 |
|------|------|
| `--mode {ctf,pentest}` | 运行模式（不指定则交互选择） |
| `--export-writeup` | 解题/测试成功后自动导出报告 |
| `--resume` | 从上次中断的 checkpoint 继续 |
| `--auto` | 强制自动模式（Agent 自主执行所有操作） |
| `--manual` | 强制手动模式（每一步需用户批准） |
| `--interactive` | 启用交互模式选择 |
| `--single-agent` | 使用单 Agent 架构（默认多 Agent） |

### CTF 解题

```bash
echo "商城购物车存在水平越权漏洞..." > question.txt
mkdir -p attachments && cp challenge.zip attachments/
python main.py --mode ctf --export-writeup
```

`question.txt` 支持结构化字段解析（`题目类型`/`提示`/`题目链接`/`描述`），未匹配则全文回退。

**输出产物**：

| 产物 | 路径 | 说明 |
|------|------|------|
| Writeup | `writeups/` | Markdown + JSON（需 `--export-writeup`） |
| Checkpoint | SQLite `cortex.db` | 运行时存档（每 5 步 / 手动终止 / 熔断触发时） |
| 运行日志 | `logs/` | 30 天自动清理 |

### 渗透测试

```bash
cat > scope.txt << 'EOF'
测试目标: 192.168.1.100, app.example.com
授权时间: 2026-01-01 至 2026-01-07
EOF
python main.py --mode pentest
```

**渗透模式独有**：
- 启动时加载 45 个安全技能知识库
- 每步更新攻击面地图
- **凭据自动跟踪**：自动记录 password/token/key/jwt/db 等
- **漏洞验证闭环**：LLM 标 likely 时自动启动验证（最多 2 次）
- 自动生成渗透报告（执行摘要 + PoC + 修复建议 + 攻击链 + CVSS 3.1）

### 知识库管理 (cli.py)

```bash
python cli.py kb stats              # 统计
python cli.py kb search "SQL注入"   # 混合检索
python cli.py kb list               # 分页列表
python cli.py kb add                # 交互式添加
python cli.py kb delete knowledge <ID>
python cli.py kb export backup.json
python cli.py kb import backup.json
python cli.py kb reset -f           # 重建
```

### 断点续跑 (Checkpoint)

自动存档时机：每 5 步 / 手动模式终止时 / LLM 熔断触发时 / 漏洞验证完成时。

```bash
python main.py --mode ctf --resume
python main.py --mode pentest --resume
# 或在 Web UI 会话页面点击「恢复」
```

### Benchmark 评测

```bash
python benchmark_run.py                        # 运行全部
python benchmark_run.py --filter sqli          # 按名称筛选
python benchmark_run.py --list                 # 列出可用用例
python benchmark_run.py --parallel --workers 4 # 并行执行
```

用例定义在 `benchmark/cases/` 下的 YAML 文件中。

---

## 测试

```bash
pytest                              # 全量运行
pytest -v                           # 详细模式
pytest -k "tool_result"             # 按名称筛选
pytest -k "not slow"                # 跳过慢测试
pytest tests/test_security.py       # 单文件
```

覆盖缓存/解析器/安全/攻击面/工具链/经验记忆/结构化输出/Flag 检测/僵局检测/攻击链/知识图谱等模块。纯逻辑测试，不依赖 LLM/网络，秒级反馈。

---

## 项目结构

```
Cortex/
├── start.py                         # 一键启动脚本（Web UI / CLI / 开发模式）
├── main.py                          # CLI 入口（CTF + 渗透测试）
├── cli.py                           # 知识库 CLI 管理工具
├── log_viewer.py                    # 历史会话日志回放
├── benchmark_run.py                 # 基准测试评估
├── test_llm.py                      # LLM API 连接测试（含 embedding）
├── config.json                      # 主配置
├── question.txt / scope.txt         # 题干 / 授权范围
│
├── agent/                           # Agent 核心
│   ├── multi_agent_workflow.py      # 多 Agent 协作编排（默认入口）
│   ├── workflow.py                  # 单 Agent 工作流 + 渗透报告
│   ├── commander.py                 # Commander + 取消传播
│   ├── task_agent.py                # 任务 Agent（Recon/Exploit/Analysis）
│   ├── tool_agent.py                # 工具执行 Agent
│   ├── base_agent.py                # Agent 抽象基类（LLM/成本熔断）
│   ├── solve_agent.py               # 单 Agent 推理引擎（僵局/验证/凭据）
│   ├── blackboard.py                # 共享黑板 + 结构化事实图谱
│   ├── message_bus.py               # 消息总线
│   ├── memory.py                    # 日志驱动记忆
│   ├── attack_surface.py            # 攻击面 + 凭据跟踪
│   ├── attack_chain.py              # 攻击链图谱构建（确定性，零 LLM）
│   ├── fact_graph.py                # 事实图谱构建（结构化知识图谱）
│   ├── checkpoint.py                # 断点续跑
│   ├── tot_solver.py / tot_thinker.py  # ToT 求解器
│   ├── mcts_solver.py               # MCTS 求解器
│   ├── few_shot.py                  # 动态 Few-Shot 检索
│   ├── skill_retriever.py           # 技能检索器
│   ├── dynamic_tool_generator.py    # LLM 自主生成工具（AST 沙箱）
│   ├── context_window.py            # 上下文窗口管理
│   ├── analyzer.py                  # 输出分析
│   └── specialists/                 # 专业领域 Agent（6 个方向）
│
├── ctf_tool/                        # 19 个内置工具模块
│   ├── base_tool.py                 # 工具抽象基类
│   ├── python.py                    # Python 执行引擎（subprocess/Docker + AST 沙箱）
│   ├── ssh_shell.py                 # 本地 Shell 执行（类名保留兼容，内部 subprocess）
│   ├── mcp_adapter.py               # MCP 协议适配器
│   ├── network.py / web_tools.py    # 网络与 Web
│   ├── crypto_tools.py / crypto_attacks.py / codec.py  # 密码与编码
│   ├── file_analyzer.py / forensics_tools.py / stego_tools.py
│   ├── reverse_tools.py / binary_analysis.py / android_tools.py
│   ├── jwt_tools.py / exploit_templates.py / flag_detector.py
│   └── challenge_classifier.py / powershell_tools.py
│
├── utils/                           # 工具库
│   ├── tools.py                     # 工具加载 + 向量筛选（Embedding）
│   ├── tool_result.py               # 工具响应解析
│   ├── tool_cache.py                # 工具结果缓存
│   ├── output_parser.py             # 工具输出规则解析器
│   ├── security.py                  # 命令安全黑名单 + 沙箱常量
│   ├── llm_request.py               # LLM 调用封装（text/tool/embedding）
│   ├── semantic_cache.py            # LLM 响应语义缓存（L1 MD5 + L2 Embedding）
│   ├── token_tracker.py             # Token 用量统计（按模型分别计费）
│   ├── self_consistency.py          # 自一致性投票器
│   ├── database.py                  # SQLite 数据库（WAL + 13 张表）
│   ├── diagnostics.py               # LLM/embedding 连接诊断
│   └── skill_loader.py              # 技能库扫描
│
├── rag/                             # 知识库（ChromaDB 向量检索）
│   ├── knowledge_base.py            # ChromaDB 知识库
│   ├── memory_base.py               # 跨会话长期记忆 + Few-Shot 示例
│   ├── rag_service.py               # 混合检索服务（向量 + BM25 + LLM reranker）
│   └── seed_data/                   # 种子 JSON 数据
│
├── webui/                           # Web UI
│   ├── app.py                       # FastAPI（REST + WebSocket + 运行时状态）
│   ├── api_routes.py                # 7 组 REST 路由
│   ├── web_interface.py             # WebSocketUserInterface（前后端桥接）
│   ├── ws_manager.py                # WebSocket 连接管理器
│   ├── log_handler.py               # Commander 日志流捕获
│   ├── schemas.py                   # 数据模型
│   └── frontend/                    # Vue 3 + Vite 前端
│       └── src/
│           ├── views/               # Home/Session/KnowledgeBase/Checkpoints/Writeup/Attachments/Diagnostics
│           ├── components/          # ChatPanel/RuntimeStatus/FlagAlert/DecisionDialog/
│           │                        #   AttackChainGraph/FactGraph/TextInputDialog
│           ├── stores/              # websocket.ts / session.ts / attackChain.ts / factGraph.ts
│           ├── style.css            # 全局样式（双主题 CSS 变量）
│           └── types/               # messages.ts（WS 消息契约）
│
├── prompts/v1/                      # Prompt 模板（prompt.yaml / pentest_prompt.yaml）
├── skills/                          # 45 个安全技能知识库
├── benchmark/                       # 基准测试用例与运行器
├── tests/                           # 测试套件（30+ 文件）
├── data/cortex.db                   # SQLite 数据库（WAL 模式）
├── rag_db/                          # ChromaDB 向量数据库（Few-Shot + 知识库）
├── logs/ / writeups/ / reports/ / attachments/
└── requirements.txt
```

---

## 数据库 Schema

SQLite（`data/cortex.db`）采用 WAL 模式 + foreign_keys + busy_timeout=5000ms，包含 13 张表：

| 表名 | 用途 |
|------|------|
| `sessions` | 解题会话元数据 |
| `session_logs` | 会话日志（每会话最多 500 条，CASCADE 删除） |
| `checkpoints` | 断点续跑存档 |
| `token_usage` | Token 用量记录（按模型计费） |
| `tool_executions` | 工具执行记录 |
| `tool_stats` | 工具调用统计 |
| `semantic_cache` | 语义缓存（prompt_hash + embedding + response） |
| `tool_embeddings` | 工具向量缓存（tool_name + hash + embedding） |
| `attack_chain_nodes` | 攻击链节点（session_id + node_id + type + label） |
| `attack_chain_edges` | 攻击链边（source + target + edge_type） |
| `fact_graph_nodes` | 知识图谱节点 |
| `fact_graph_edges` | 知识图谱边 |
| `schema_meta` | Schema 版本 + 恢复标记 + 迁移状态 |

后台每 300s 执行 `PRAGMA wal_checkpoint(PASSIVE)` 回收 WAL 文件。启动时自动迁移旧版 JSON 文件（重命名为 `.migrated`）。

---

## 常见问题排查

| 症状 | 可能原因 | 解决方法 |
|------|---------|---------|
| `ModuleNotFoundError` | 依赖未安装 | `pip install -r requirements.txt` |
| LLM 调用超时 | 网络问题 / API 限流 | 检查 `test_llm.py`；换 API 地址 |
| Embedding 调用失败 | SiliconFlow API 异常 | 检查 `llm.embedding.api_key`；语义缓存/Few-Shot 会自动降级 |
| `[LLM 熔断]` | LLM 服务异常 | 检查 API Key；查看 `logs/` |
| `[成本熔断]` | 超过 `max_solve_cost_usd` | 调高阈值或优化 prompt |
| 知识库无响应 | ChromaDB 数据损坏 | `python cli.py kb reset -f` |
| 工具执行失败 | 系统工具未安装 | 确认 Kali 环境（`which sqlmap nmap curl`） |
| Python 工具卡住 | 生成代码死循环 | 10s 超时自动终止 |
| Web UI 端口占用 | 8001 被占用 | `WEBUI_PORT=8080 python -m webui.app` |
| 前端无实时更新 | WebSocket 断连 | 查看浏览器控制台；自动重连最多 10 次 |
| 攻击链图谱不显示 | 数据未生成 | 确认 Agent 已执行工具调用产生节点 |

---

## 许可证

Apache