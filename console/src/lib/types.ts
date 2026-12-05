/**
 * Response shapes the console reads. Field names follow the control schema
 * (migrations/0001_control.sql) and docs/ARCHITECTURE.md. Optional fields are ones the console
 * shows when present and leaves out when the server does not send them.
 */
import type { StreamUsage } from './stream.ts';

export interface Me {
  principal: { id: string; display_name?: string | null; issuer?: string; subject?: string };
  is_operator: boolean;
  publisher_apps: string[];
  csrf_token: string;
}

export interface App {
  id: string;
  display_name: string;
  enabled: boolean;
  asset_visibility: 'public' | 'protected';
  store_threads?: boolean;
  active_release: string | null;
  release_version: number;
  public_url?: string;
}

/** Upload states. The live release is `apps.active_release`, not a state: it stays `validated`. */
export type ReleaseState = 'staged' | 'validated' | 'retired' | 'rejected';

/** `POST /admin/apps/{app}/releases` answers 201 with this; a rejected archive is an error instead. */
export interface StagedRelease {
  app: string;
  release: string;
  state: 'validated';
  file_count: number;
  unpacked_bytes: number;
  archive_sha256: string;
}

/** One upload as `GET /admin/apps/{app}/releases` lists it. Times are Unix seconds. */
export interface Release {
  upload_id: string;
  /** Null only when a rejected archive named no readable release id. */
  release: string | null;
  state: ReleaseState;
  /** True for the app's active release. */
  active?: boolean;
  created_at?: number | null;
  validated_at?: number | null;
  retired_at?: number | null;
  /** When the active release was last made active, rollbacks included. Null on other items. */
  active_since?: number | null;
  reason?: string | null;
  file_count?: number | null;
  unpacked_bytes?: number | null;
  uploaded_by?: string | null;
}

export type ResourceKind = 'sql' | 'vector' | 'model';
export type Operation = 'sql.query' | 'vector.search' | 'search.query' | 'model.generate' | 'model.embed' | 'model.decide';

/** A decision resource's output contract (`decide.output` in a model resource's config). */
export type DecideOutput = { kind: 'label'; labels: string[] } | { kind: 'score' } | { kind: 'json'; schema: unknown };

/** What an app sees of that contract: the kind, and the labels for a label decision. */
export type AppDecideOutput = { kind: 'label'; labels: string[] } | { kind: 'score' } | { kind: 'json' };

/** A credential as the server shows it: the reference and whether it resolves. Never a value. */
export interface CredentialView {
  ref: string;
  set: boolean;
}

export interface Resource {
  id: string;
  kind: ResourceKind;
  display_name: string;
  enabled: boolean;
  current_revision: number;
  /** Derived by the server from the config. */
  capabilities: string[];
  /** Redacted: a `database_url` reference comes back as `{ref, set}`, never its value. */
  config?: Record<string, unknown>;
}

/** Credential references inside a redacted config, with whether each resolves on the server. */
export function credentialsOf(r: Resource): [string, CredentialView][] {
  return Object.entries(r.config ?? {}).flatMap(([k, v]) =>
    v && typeof v === 'object' && 'ref' in v && 'set' in v ? [[k, v as CredentialView]] : [],
  );
}

/** Search stores, reached by search resources (`search.query`), never by model resources. */
export type StoreProtocol =
  | 'qdrant'
  | 'opensearch'
  | 'elasticsearch'
  | 'chroma'
  | 'weaviate'
  | 'milvus'
  | 'pinecone'
  | 'redis'
  | 'azure_ai_search'
  | 'bedrock_kb'
  | 'vertex_ai_search';
export type ConnectionProtocol = 'openai_compatible' | 'bedrock' | 'anthropic' | 'gemini' | 'cohere' | StoreProtocol;
export type ConnectionPreset =
  | 'openai'
  | 'azure_openai'
  | 'ollama'
  | 'vllm'
  | 'hf_tgi'
  | 'hf_tei'
  | 'anthropic'
  | 'gemini_api'
  | 'vertex_ai'
  | 'cohere'
  | StoreProtocol;
/** `basic` and `api_key` (Elasticsearch's `Authorization: ApiKey`) apply to search stores only;
 * Redis sends `basic` as `AUTH user password`. */
export type AuthKind = 'none' | 'bearer' | 'api_key_header' | 'basic' | 'api_key';

/** How a model resource reaches a provider. The secret is a reference shown as `{ref, set}`. */
export interface Connection {
  id: string;
  display_name: string;
  protocol: ConnectionProtocol;
  preset: ConnectionPreset | null;
  base_url: string | null;
  region: string | null;
  api_version: string | null;
  auth: { kind: AuthKind; header?: string | null; secret?: CredentialView | null };
  allow_private_network: boolean;
  enabled: boolean;
}

export interface Corpus {
  id: string;
  title?: string;
  /** The model resource that embeds this corpus's queries; search needs `model.embed` on it. */
  embedding_resource: string;
  embedding_model: string;
  model_version: string;
  dimension: number;
  documents?: number;
  chunks?: number;
  /** A store corpus: the collection or index it maps onto (the store holds the documents). */
  collection?: string;
}

export interface CorpusDocument {
  id: string;
  corpus: string;
  title: string;
  source_ref: string;
  visibility: 'corpus' | 'restricted';
  chunks: number;
}

export interface Principal {
  id: string;
  issuer: string;
  subject: string;
  display_name?: string | null;
  is_operator: boolean;
  last_login_at?: string | null;
  /** Set while an operator has disabled this person: no sign-in, sessions or API keys. */
  disabled_at?: string | null;
}

export type GrantType =
  | 'user_app'
  | 'group_app'
  | 'app_resource'
  | 'user_resource'
  | 'group_resource'
  | 'publisher';

export interface Grant {
  type: GrantType;
  principal_id?: string;
  group_id?: string;
  app_id?: string;
  resource_id?: string;
  operation?: Operation;
  granted_at?: string;
}

export interface Group {
  id: string;
  display_name: string;
  member_count?: number;
  created_at?: string;
}

export interface GroupMember {
  group_id: string;
  principal_id: string;
  issuer: string;
  subject: string;
  display_name?: string | null;
  source: 'manual' | 'oidc';
  added_at: string;
}

export interface ApiKey {
  id: string;
  name: string;
  key_prefix: string;
  principal_id: string;
  principal_subject?: string;
  principal_display_name?: string | null;
  app_id: string;
  scopes: string[];
  rpm_limit?: number | null;
  tpm_limit?: number | null;
  monthly_budget_micros?: number | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
}

export interface CreatedApiKey extends ApiKey {
  token: string;
}

/** One request's metadata. `outcome` is `ok` or an error code such as `forbidden`. */
export interface RequestRecord {
  id: string;
  started_at: string;
  app_id?: string | null;
  release?: string | null;
  principal_id?: string | null;
  resource_id?: string | null;
  resource_revision?: number | null;
  operation?: string | null;
  outcome: string;
  duration_ms?: number | null;
  billing_state?: string | null;
  api_key_id?: string | null;
  api_key_prefix?: string | null;
}

/** One app's budget period: its limits beside what is settled, open and unresolved. */
export interface UsageRow {
  app_id: string;
  period: string;
  token_limit: number | null;
  cost_limit_micros: number | null;
  max_concurrent: number | null;
  settled_tokens: number;
  settled_cost_micros: number;
  open_tokens: number;
  unresolved_tokens: number;
  unresolved_count: number;
  /** Cost held by reserved, dispatched and unresolved rows of any period, as admission counts it. */
  held_cost_micros: number;
}

export interface Budget {
  app_id: string;
  token_limit: number;
  cost_limit_micros: number | null;
  max_concurrent: number;
  period?: string;
  updated_at?: string;
}

export interface PrincipalBudgetRow {
  app_id: string;
  principal_id: string;
  principal_subject?: string;
  principal_display_name?: string | null;
  token_limit: number;
  cost_limit_micros: number | null;
  period: string;
  settled_tokens: number;
  settled_cost_micros: number;
  open_tokens: number;
  unresolved_tokens: number;
  updated_at?: string;
}

/** A paid operation, keyed by its request ID. Estimates are what admission reserved. */
export interface PaidOperation {
  request_id: string;
  app_id: string;
  resource_id: string;
  /** The revision recorded at admission. A blank reconcile cost is priced from it. */
  resource_revision?: number | null;
  operation: string;
  state: string;
  principal_id?: string | null;
  /** The budget period the hold counts against: a UTC date. */
  period?: string | null;
  finished_at?: string | null;
  est_tokens?: number | null;
  est_cost_micros?: number | null;
  reserved_at?: string | null;
  dispatched_at?: string | null;
  unresolved_reason?: string | null;
}

export interface AuditEvent {
  id: number;
  at: string;
  actor: string | null;
  action: string;
  target_kind: string;
  target_id: string;
  outcome: 'success' | 'refused';
  request_id: string | null;
  /** Free-form JSON metadata. Its keys depend on the action. */
  detail?: unknown;
}

export interface Preview {
  url: string;
  /** Seconds until the one-time link expires. */
  expires_in: number;
}

/* App mode. */

export interface SqlParam {
  name: string;
  type: 'text' | 'int' | 'bool' | 'date';
  required?: boolean;
}

export interface SqlOperation {
  name: string;
  description?: string;
  params: SqlParam[];
}

export interface AppResource {
  id: string;
  kind: ResourceKind;
  display_name: string;
  operations: Operation[];
  sql_operations?: SqlOperation[];
  corpora?: AppCorpus[];
  /** The output kind of a decision model (labels too), sent with `model.decide`. */
  decide_output?: AppDecideOutput;
}

/** A filter field a corpus declares: its type and the ops it takes. */
export interface FilterField {
  type: 'string' | 'number' | 'integer' | 'bool';
  ops: string[];
}

export interface AppCorpus {
  id: string;
  name?: string;
  filters?: Record<string, FilterField>;
}

export interface AppInfo {
  app: { id: string; display_name: string; store_threads?: boolean };
  release: string | null;
  principal: { id: string; display_name?: string | null } | null;
  csrf_token?: string;
  stored_thread_count?: number;
  resources: AppResource[];
}

export interface ThreadSummary {
  id: string;
  title: string;
  default_model: string | null;
  has_system_prompt?: boolean;
  message_count: number;
  active_turn?: boolean;
  created_at: string;
  updated_at: string;
}

export interface ThreadMessage {
  id: string;
  parent_id: string | null;
  seq: number;
  role: 'user' | 'assistant';
  content: string;
  request_id: string | null;
  resource_id: string | null;
  finish_reason: string | null;
  input_tokens: number | null;
  output_tokens: number | null;
  created_at: string;
}

export interface ThreadDetail {
  id: string;
  title: string;
  system_prompt: string | null;
  default_model: string | null;
  active_turn?: boolean;
  created_at: string;
  updated_at: string;
  messages: ThreadMessage[];
}

export interface SqlResult {
  columns: string[];
  rows: unknown[][];
  truncated: boolean;
  request_id?: string;
}

/** One matching chunk with its source document. Stores keep no chunk number. */
export interface VectorMatch {
  document_id: string;
  title: string;
  source_ref: string;
  chunk: number | null;
  text: string;
  score: number;
}

/** How the matches were ranked: the store and which way its scores point. */
export interface SearchTrace {
  tier: string;
  adapter: string;
  score_order: 'higher_is_better' | 'lower_is_better' | 'unknown';
}

export interface VectorResult {
  matches: VectorMatch[];
  request_id?: string;
  trace?: SearchTrace;
}

/** One `search.query` result (docs/SEARCH.md). */
export interface SearchResultItem {
  text: string;
  source: { document_id: string; title: string | null; uri: string | null; chunk: number | null };
  score: number;
  metadata: Record<string, string | number | boolean>;
}

export interface SearchQueryResult {
  request_id?: string;
  results: SearchResultItem[];
  trace: SearchTrace;
}

/** A decision: a label (string), a score (number in [0, 1]) or JSON matching the resource's schema. */
export interface DecideResult {
  request_id: string;
  result: unknown;
  usage: StreamUsage;
}

export type GuardrailStage = 'input' | 'output' | 'both';
export type GuardrailAction = 'block' | 'redact' | 'audit';
export type PiiKind = 'ssn' | 'credit_card' | 'email' | 'phone' | 'secret_key';

export type GuardrailRule =
  | { kind: 'pii'; kinds: PiiKind[] }
  | { kind: 'regex'; name: string; pattern: string; replacement?: string | null }
  | { kind: 'prompt_injection' };

export interface GuardrailHitLimit {
  max_hits: number;
  window_minutes: number;
  lock_minutes: number;
  message?: string | null;
}

export interface GuardrailPolicy {
  id: string;
  display_name: string;
  app_id: string | null;
  stage: GuardrailStage;
  action: GuardrailAction;
  priority: number;
  enabled: boolean;
  rules: GuardrailRule[];
  hit_limit?: GuardrailHitLimit | null;
  created_at: string;
  updated_at: string;
}

export interface GuardrailHit {
  id: string;
  policy_id: string;
  request_id: string | null;
  app_id: string;
  principal_id: string;
  principal_subject?: string | null;
  api_key_id?: string | null;
  stage: 'input' | 'output';
  rule_kind: string;
  action: GuardrailAction;
  match_count: number;
  created_at: string;
}

export interface GuardrailLock {
  id: string;
  policy_id: string;
  app_id: string;
  principal_id: string;
  principal_subject?: string | null;
  reason: string;
  locked_until: string;
  cleared_at?: string | null;
  created_at: string;
}

export interface GuardrailEvalResult {
  text: string;
  blocked: boolean;
  block_message: string | null;
  redacted: boolean;
  hits: Array<{ policy_id: string; rule_kind: string; action: GuardrailAction; match_count: number }>;
}

export interface PromptVariable {
  name: string;
  required: boolean;
  default?: string | null;
  description?: string | null;
}

export interface PromptSummary {
  id: string;
  display_name: string;
  description: string;
  app_id: string | null;
  tags: string[];
  current_version: number;
  enabled: boolean;
  default_model?: string | null;
  default_max_tokens?: number | null;
  variables: PromptVariable[];
  created_at: string;
  updated_at: string;
}

export interface PromptRevision {
  version: number;
  system_template: string;
  user_template: string;
  variables: PromptVariable[];
  default_model?: string | null;
  default_max_tokens?: number | null;
  created_at: string;
}

export interface PromptDetail extends PromptSummary {
  revisions: PromptRevision[];
}

export interface PromptRenderResult {
  prompt_id: string;
  version: number;
  system: string | null;
  user: string | null;
  default_model: string | null;
  default_max_tokens: number | null;
}

export type RouteStrategy = 'failover' | 'weighted';

export interface RouteTarget {
  resource_id: string;
  weight: number;
}

export interface ModelRoute {
  id: string;
  display_name: string;
  app_id: string | null;
  strategy: RouteStrategy;
  targets: RouteTarget[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ModelUsageRow {
  resource_id: string;
  operation: string;
  requests: number;
  ok_requests?: number;
  errors: number;
  settled_tokens: number;
  cost_micros: number;
  p50_ms?: number | null;
  p95_ms?: number | null;
}

export interface KeyUsageRow {
  key_id: string;
  name: string;
  key_prefix: string;
  app_id: string;
  requests: number;
  errors: number;
  settled_tokens: number;
  cost_micros: number;
  p50_ms?: number | null;
  p95_ms?: number | null;
}

export interface DailyUsageRow {
  day: string;
  requests: number;
  errors: number;
  settled_tokens: number;
  cost_micros: number;
}

export interface UsageSummary {
  requests: number;
  ok_requests: number;
  errors: number;
  settled_tokens: number;
  cost_micros: number;
  p50_ms: number | null;
  p95_ms: number | null;
}

export interface GuardrailHitRow {
  policy_id: string;
  stage: string;
  action: string;
  events: number;
  matches: number;
}

export interface UsageBreakdown {
  window_days: number;
  summary?: UsageSummary;
  by_model: ModelUsageRow[];
  by_key: KeyUsageRow[];
  by_day?: DailyUsageRow[];
  guardrail_hits: GuardrailHitRow[];
}
