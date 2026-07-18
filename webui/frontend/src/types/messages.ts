export interface ThinkMessage {
  type: 'think'
  agent: string
  content: string
  timestamp: number
  step?: number
  extra?: Record<string, unknown>
}

// ── 阶段标记 (Commander 启动 / Round / 工具执行) ──
export interface PhaseMessage {
  type: 'phase'
  phase: 'start' | 'end' | 'info'
  title: string
  detail: string
  agent: string
  timestamp: number
}

// ── 工具调用请求 ──
export interface ToolCallMessage {
  type: 'tool_call'
  agent: string
  tool: string
  arguments: Record<string, unknown>
  step: number
  timestamp: number
}

// ── 工具执行结果 ──
export interface ToolResultMessage {
  type: 'tool_result'
  agent: string
  tool: string
  status: 'ok' | 'error' | 'timeout'
  summary: string
  raw_preview: string
  step: number
  timestamp: number
}

export interface LogMessage {
  type: 'log'
  level: string
  content: string
  logger: string
  timestamp: number
}

export interface DecisionRequest {
  type: 'decision_request'
  id: string
  question: string
  options: string[]
}

export interface TextRequest {
  type: 'text_request'
  id: string
  question: string
}

export interface FlagMessage {
  type: 'flag'
  flag: string
  /** @deprecated kept for compatibility */
  source?: string
}

export interface DoneMessage {
  type: 'done'
  result: string
  flag: string
  summary: string
}

export interface ErrorMessage {
  type: 'error'
  code: string
  message: string
}

export interface StatusMessage {
  type: 'status'
  status: string
  session_id: string
}

// ── 升级功能消息 (P0-P2 升级后与 Web UI 衔接) ──

export interface BreakerMessage {
  type: 'breaker'
  kind: 'llm_failure' | 'cost_exceeded'
  count: number
  max: number
  triggered: boolean
  timestamp: number
}

export interface VerificationMessage {
  type: 'verification'
  vuln_type: string
  target: string
  attempts: number
  status: 'started' | 'confirmed' | 'abandoned' | 'pending'
  description: string
  timestamp: number
}

export interface CredentialMessage {
  type: 'credential'
  cred_type: string
  value_preview: string
  source: string
  timestamp: number
}

export interface CostWarningMessage {
  type: 'cost_warning'
  current: number
  budget: number
  ratio: number
  timestamp: number
}

export interface StuckMessage {
  type: 'stuck'
  dimension: number
  counter: number
  max: number
  timestamp: number
}

export interface ConfigMessage {
  type: 'config'
  mode: string
  auto_mode: boolean
}

export interface AttackChainNodeMessage {
  type: 'attack_chain_node'
  node_id: string
  node_type: 'target' | 'service' | 'action' | 'finding' | 'credential'
  label: string
  metadata: Record<string, any>
  risk_score: number
}

export interface AttackChainEdgeMessage {
  type: 'attack_chain_edge'
  source: string
  target: string
  edge_type: 'has_service' | 'targets' | 'leads_to' | 'discovers' | 'enables'
  weight: number
}

export interface FactGraphNodeMessage {
  type: 'fact_graph_node'
  node_id: string
  node_type: 'fact' | 'hypothesis'
  category: string
  label: string
  metadata: Record<string, any>
}

export interface FactGraphEdgeMessage {
  type: 'fact_graph_edge'
  source: string
  target: string
  edge_type: 'supports' | 'contradicts' | 'depends_on' | 'leads_to' | 'enables' | 'derives_from'
  weight: number
}

export type ServerMessage =
  | ThinkMessage
  | LogMessage
  | PhaseMessage
  | ToolCallMessage
  | ToolResultMessage
  | DecisionRequest
  | TextRequest
  | FlagMessage
  | DoneMessage
  | ErrorMessage
  | StatusMessage
  | BreakerMessage
  | VerificationMessage
  | CredentialMessage
  | CostWarningMessage
  | StuckMessage
  | ConfigMessage
  | AttackChainNodeMessage
  | AttackChainEdgeMessage
  | FactGraphNodeMessage
  | FactGraphEdgeMessage

/** A user-visible chat entry derived from server messages. */
export interface ChatEntry {
  id: string
  kind:
    | 'think'
    | 'phase_start'
    | 'phase_end'
    | 'phase_info'
    | 'tool_call'
    | 'tool_result'
    | 'log'
    | 'flag'
    | 'done'
    | 'error'
    | 'system'
    | 'breaker'
    | 'verification'
    | 'credential'
    | 'cost'
    | 'stuck'
  content: string
  timestamp: number
  step?: number
  agent?: string
  raw?: ServerMessage
  /** For tool_call entries */
  toolName?: string
  toolArgs?: Record<string, unknown>
  /** For tool_result entries */
  toolStatus?: 'ok' | 'error' | 'timeout'
  rawPreview?: string
}

// ── /api/sessions/{id}/runtime 端点返回结构 ──

export interface RuntimeState {
  status: string
  llm_breaker: { count: number; max: number; triggered: boolean }
  cost_breaker: { current: number; budget: number; triggered: boolean; ratio: number }
  verification: { vuln_type: string; target: string; attempts: number; description: string } | null
  credentials: Array<{ source: string; type: string; value: string; target: string }>
  stuck: { counter: number; max: number; triggered: boolean; dimension: number }
  multi_agent: { enabled: boolean; rounds_completed: number; active: string[] }
}
