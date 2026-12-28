import type {
  AiVerdict,
  AlertChannel,
  Category,
  ContainmentTarget,
  Coverage,
  CriterionId,
  Evidence,
  ExposureEntry,
  InvestigationTrail,
  Listener,
  LockdownAction,
  LockdownMode,
  LockdownProposal,
  PostureCheck,
  PostureSnapshot,
  ScanIntensity,
  SecurityAlert,
  SecurityEvent,
  SecurityFinding,
  SecurityScan,
  Severity,
} from "../../../src/security/types";

export type {
  AiVerdict,
  AlertChannel,
  Category,
  ContainmentTarget,
  Coverage,
  CriterionId,
  Evidence,
  ExposureEntry,
  InvestigationTrail,
  Listener,
  LockdownAction,
  LockdownMode,
  LockdownProposal,
  PostureCheck,
  PostureSnapshot,
  ScanIntensity,
  SecurityAlert,
  SecurityEvent,
  SecurityFinding,
  SecurityScan,
  Severity,
};

export type ServiceCategory = "service" | "dev";
export type ServiceUrlSource = "public" | "tailscale-serve" | "tailscale-direct" | "local";
export type SystemdUnitState =
  | "active"
  | "reloading"
  | "inactive"
  | "failed"
  | "activating"
  | "deactivating"
  | "unknown";

export interface ServiceEntryDto {
  id?: string;
  name: string;
  url: string;
  urlSource?: ServiceUrlSource;
  description: string;
  icon?: string;
  category?: ServiceCategory;
  optional?: boolean;
  port?: number;
  localUrl?: string;
  ipUrl?: string;
  publicUrl?: string;
  tailscaleServeUrl?: string;
  online?: boolean;
  probeOk?: boolean;
  systemdUnit?: string;
  systemdState?: SystemdUnitState;
  systemdSubState?: string;
  restartable?: boolean;
  demo?: boolean;
}

export type ServiceEntry = ServiceEntryDto;

export interface ServicesTailscaleDto {
  available: boolean;
  magicDnsHost: string | null;
}

export interface ServicesResponseDto {
  services: ServiceEntryDto[];
  demo: boolean;
  tailscale?: ServicesTailscaleDto;
}

export type ServicesResponse = ServicesResponseDto;

export type ServiceLifecycleAction = "start" | "stop" | "restart";

export interface ServiceRestartResponseDto {
  ok: boolean;
  id?: string;
  unit?: string;
  action?: ServiceLifecycleAction;
  message?: string;
  error?: string;
  demo?: boolean;
  csrfToken?: string | null;
}

export interface SecurityDotState {
  active: boolean;
  severity?: Severity;
  count: number;
}

export interface ChannelHealthEntry {
  status: "sent" | "failed" | "retrying";
  at: number;
}

export interface SecurityViewDto {
  hostLabel: string;
  serverNow: number;
  latestScan: SecurityScan | null;
  events: SecurityEvent[];
  hourly: { hour: number; signal: number; noise: number }[];
  proposals: LockdownProposal[];
  actions: LockdownAction[];
  alerts: SecurityAlert[];
  channelHealth: Partial<Record<AlertChannel, ChannelHealthEntry>>;
  settings: {
    mode: LockdownMode;
    criteria: Record<CriterionId, boolean>;
    scanIntervalMinutes: number;
    scheduledScansPaused: boolean;
    scanIntensity: ScanIntensity;
    aiSystemPrompt: string | null;
    defaultAiSystemPrompt: string;
  };
  aiStatus: SecurityScan["aiStatus"];
  scanRunning: boolean;
  nextScanAt: number | null;
  helperReady: boolean;
}

export type SecurityView = SecurityViewDto;

export interface SecuritySessionDto {
  authenticated: boolean;
  tokenConfigured: boolean;
  canMutate: boolean;
  csrfToken: string | null;
  expiresAt: number | null;
  demo: boolean;
  dot: SecurityDotState;
}

export type SecuritySessionResponse = SecuritySessionDto;

export interface SecurityMutationResponseDto {
  ok: boolean;
  message?: string;
  error?: string;
  view?: SecurityViewDto;
  csrfToken?: string | null;
  dot?: SecurityDotState;
}

export type SecurityMutationResponse = SecurityMutationResponseDto;

export interface SecurityLoginResponseDto {
  ok: boolean;
  authenticated?: boolean;
  csrfToken?: string | null;
  expiresAt?: number | null;
  view?: SecurityViewDto;
  dot?: SecurityDotState;
  error?: string;
}

export interface SecurityPromptResponseDto {
  ok: boolean;
  message?: string;
  error?: string;
  systemPrompt?: string | null;
  defaultSystemPrompt?: string;
  maxLength?: number;
  view?: SecurityViewDto;
  csrfToken?: string | null;
  dot?: SecurityDotState;
}
