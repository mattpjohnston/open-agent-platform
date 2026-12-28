import type {
  CommandId,
  HarnessKind,
  PtyOpenParams,
  PtyOpenResult,
  ThreadCreateParams,
  ThreadCreateResult,
  ThreadId,
  ThreadSendParams,
  ThreadSendResult,
  TrustMode,
  TurnDeltaChannel,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";

/**
 * Local Stage 1 contracts mirroring `w3b-backend` before `web/src/generated/protocol.ts`
 * is regenerated. Keep all references funneled through `OapConnection.rpcStage1` so
 * swapping onto generated types later is a small mechanical edit.
 */
export interface HarnessDescriptorCapabilities {
  readonly supports_steer: boolean;
  readonly supports_resume: boolean;
  readonly supports_fork: boolean;
  readonly supports_permission_mediation: boolean;
  readonly supports_plan_mode: boolean;
}

export interface HarnessDescriptor {
  readonly id: string;
  readonly kind: HarnessKind;
  readonly display_name: string;
  readonly binary_name: string;
  readonly available: boolean;
  readonly binary_path?: string;
  readonly version?: string;
  readonly is_custom: boolean;
  readonly default_model?: string;
  readonly models: readonly string[];
  readonly capabilities: HarnessDescriptorCapabilities;
}

export interface HarnessListResult {
  readonly harnesses: readonly HarnessDescriptor[];
}

export interface WorkspaceTrustStatusParams {
  readonly workspace_id: WorkspaceId;
}

export interface WorkspaceTrustStatusResult {
  readonly workspace_id: WorkspaceId;
  readonly trust_mode: TrustMode;
  readonly detected_configs: readonly string[];
  readonly config_digest: string;
  readonly trusted: boolean;
  readonly granted_at_ms?: number;
}

export interface WorkspaceGrantTrustParams {
  readonly command_id: CommandId;
  readonly workspace_id: WorkspaceId;
  readonly expected_digest: string;
}

export type WorkspaceGrantTrustResult = WorkspaceTrustStatusResult;

export interface PtyOpenStage1Params extends PtyOpenParams {
  readonly attach_thread_id?: ThreadId;
  readonly resume_native_session?: boolean;
}

export interface ThreadCreateStage1Params extends ThreadCreateParams {
  readonly harness_id?: string;
}

export interface ThreadSendStage1Params extends ThreadSendParams {
  readonly harness_id?: string;
}

/**
 * Ephemeral streaming frame emitted by `oap-server` without durable `seq` or `event_log_id`.
 * Handlers MUST NOT touch replay cursor contiguity when receiving this frame.
 */
export interface EphemeralTurnDeltaFrame {
  readonly type: "turn_delta";
  readonly thread_id: ThreadId;
  readonly turn_id: TurnId;
  readonly item_id: string;
  readonly channel: TurnDeltaChannel;
  readonly delta: string;
  readonly created_at_ms: number;
}

export interface AuthStatusResponse {
  readonly auth_required: boolean;
  readonly authenticated: boolean;
}

export interface Stage1RpcMethodMap {
  "harness.list": { params: Record<string, never>; result: HarnessListResult };
  "workspace.trust_status": {
    params: WorkspaceTrustStatusParams;
    result: WorkspaceTrustStatusResult;
  };
  "workspace.grant_trust": {
    params: WorkspaceGrantTrustParams;
    result: WorkspaceGrantTrustResult;
  };
  "pty.open": { params: PtyOpenStage1Params; result: PtyOpenResult };
  "thread.create": { params: ThreadCreateStage1Params; result: ThreadCreateResult };
  "thread.send": { params: ThreadSendStage1Params; result: ThreadSendResult };
}

export type Stage1RpcMethod = keyof Stage1RpcMethodMap;

export function isEphemeralTurnDeltaFrame(raw: unknown): raw is EphemeralTurnDeltaFrame {
  if (!raw || typeof raw !== "object") {
    return false;
  }
  const candidate = raw as Record<string, unknown>;
  if (candidate.type !== "turn_delta") {
    return false;
  }
  return (
    typeof candidate.thread_id === "string" &&
    typeof candidate.turn_id === "string" &&
    typeof candidate.item_id === "string" &&
    (candidate.channel === "text" || candidate.channel === "reasoning") &&
    typeof candidate.delta === "string" &&
    typeof candidate.created_at_ms === "number" &&
    Number.isFinite(candidate.created_at_ms)
  );
}
