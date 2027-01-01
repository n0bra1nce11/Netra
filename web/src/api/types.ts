// The documents of Netra's local API, as package model writes them.

export type HostState = 'reachable' | 'previously-observed' | 'unresponsive' | 'untested' | 'unknown';
export type PortState = 'open' | 'closed' | 'no-response' | 'error' | 'untested';
export type Confidence = 'observed' | 'inferred' | 'unknown' | 'user-confirmed';
export type JobState = 'queued' | 'running' | 'completed' | 'partial' | 'cancelled' | 'failed';
export type ChangeKind = 'new' | 'first-tested' | 'changed' | 'refused' | 'no-response' | 'unknown' | 'identity-uncertain';
export type Level = 'info' | 'review' | 'attention';

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface NetworkIdentity {
  interface: string;
  interface_index: number;
  interface_mac?: string;
  prefix: string;
  gateway?: string;
  gateway_mac?: string;
}

export interface NetInterface {
  name: string;
  index: number;
  kind: string;
  mac?: string;
  up: boolean;
  prefixes: string[] | null;
  has_ipv6: boolean;
  scannable: boolean;
  reason?: string;
}

export interface Budget {
  max_addresses: number;
  max_concurrent: number;
  attempts_per_second: number;
  connect_timeout_ns: number;
  probe_timeout_ns: number;
  run_timeout_ns: number;
}

export interface Profile {
  name: string;
  description?: string;
  ports: number[];
  methods: string[];
  budget?: Budget;
}

export interface HostMapping {
  name: string;
  address: string;
}

export interface Scope {
  name: string;
  interface: string;
  targets: string[];
  exclusions: string[];
  hostnames: HostMapping[];
  allow_routed: boolean;
}

export interface Plan {
  schema_version: number;
  name?: string;
  network: NetworkIdentity;
  network_id: string;
  source: string;
  routed: boolean;
  targets: { address: string; gateway?: string; local?: boolean }[];
  excluded?: { address: string; reason: string }[];
  hostnames?: HostMapping[];
  profile: string;
  ports: number[];
  methods: string[];
  budget: Budget;
  estimate: {
    connect_attempts: number;
    max_probe_attempts: number;
    retries: number;
    adapter_attempts: number;
    minimum_duration_ns: number;
    likely_truncated: boolean;
  };
  warnings?: string[];
  digest: string;
}

export interface Approval {
  id: string;
  plan: Plan;
  acknowledgement: { authorized: boolean; by?: string; reference?: string; valid_for_ns: number };
  approved_at: string;
  expires_at: string;
  digest: string;
  revoked: boolean;
}

export interface Job {
  id: string;
  kind: string;
  state: JobState;
  started_at: string;
  finished_at?: string;
  planned: number;
  attempted: number;
  found: number;
  run_id?: string;
  schedule_id?: string;
  approval_id?: string;
  network_id?: string;
  error?: string;
}

export interface Status {
  schema_version: number;
  version: string;
  pid: number;
  monitoring: boolean;
  monitoring_since?: string;
  jobs: Job[];
  storage: { used_bytes: number; limit_bytes: number; backup_bytes: number };
  open_changes: number;
  open_findings: number;
  schedules_enabled: number;
  schedules_paused: number;
}

export interface TargetCoverage {
  address: string;
  host_state: HostState;
  open?: number[];
  closed?: number[];
  no_response?: number[];
  errors?: number[];
  untested?: number[];
  unidentified?: number[];
}

export interface Run {
  id: string;
  source: 'native' | 'import';
  state: JobState;
  started_at: string;
  finished_at: string;
  network_id: string;
  network?: NetworkIdentity;
  scope_name?: string;
  profile?: string;
  approval_id?: string;
  schedule_id?: string;
  error?: string;
  observations: number;
  compared_with?: string;
  coverage: {
    interface: string;
    vantage: string;
    methods: string[] | null;
    ports: number[] | null;
    hostnames?: HostMapping[];
    planned: number;
    attempted: number;
    truncated: boolean;
    reason?: string;
    targets?: TargetCoverage[] | null;
  };
}

export interface Device {
  id: string;
  network_id: string;
  address: string;
  mac?: string;
  randomized_mac?: boolean;
  label?: string;
  reviewed: boolean;
  state: HostState;
  first_seen: string;
  last_seen: string;
  last_checked: string;
  uncertain?: boolean;
  identity_note?: string;
  possibly_device?: string;
  superseded?: boolean;
}

export interface Service {
  id: string;
  network_id: string;
  device_id: string;
  address: string;
  port: number;
  protocol: string;
  state: PortState;
  hint: { name: string; product?: string; version?: string; confidence: Confidence; basis?: string };
  reviewed: boolean;
  first_seen: string;
  last_seen: string;
  last_checked: string;
  last_run_id: string;
}

export interface Certificate {
  subject?: string;
  issuer?: string;
  names?: string[];
  not_before: string;
  not_after: string;
  self_signed: boolean;
  expired: boolean;
  trusted: boolean;
  validation_detail?: string;
  fingerprint_sha256: string;
}

export interface Endpoint {
  id: string;
  network_id: string;
  device_id?: string;
  scheme: string;
  address: string;
  hostname?: string;
  port: number;
  url: string;
  state: PortState;
  web: {
    scheme: string;
    status: number;
    title?: string;
    headers?: Record<string, string>;
    redirect_to?: string;
    technologies?: string[];
    certificate?: Certificate;
  };
  first_seen: string;
  last_seen: string;
  last_checked: string;
  last_run_id: string;
}

export interface Application {
  id: string;
  name: string;
  description?: string;
  owner?: string;
  team?: string;
  tags?: string[];
  bookmarked: boolean;
  links: { endpoint_id: string; environment?: string; confirmed_at: string; needs_confirmation?: boolean }[];
  created_at: string;
  updated_at: string;
}

export interface Suggestion {
  endpoint_ids: string[];
  reason: string;
  confidence: Confidence;
}

export interface Annotation {
  at: string;
  subject: string;
  action: string;
  detail?: string;
}

export interface Change {
  id: string;
  kind: ChangeKind;
  subject: string;
  network_id: string;
  address: string;
  port?: number;
  hostname?: string;
  before?: string;
  after?: string;
  detail: string;
  before_run_id: string;
  after_run_id: string;
  detected_at: string;
  acknowledged: boolean;
}

export interface Finding {
  id: string;
  rule: string;
  level: Level;
  title: string;
  network_id: string;
  address: string;
  port?: number;
  hostname?: string;
  run_id: string;
  evidence: string;
  confidence: Confidence;
  observed_at: string;
  applicability: string;
  limitation: string;
  recommendation: string;
  acknowledged: boolean;
  occurrences: number;
  stale?: boolean;
}

export interface Schedule {
  id: string;
  name: string;
  approval_id: string;
  interval_ns: number;
  state: 'enabled' | 'disabled' | 'paused';
  reason?: string;
  created_at: string;
  last_run_at?: string;
  last_run_id?: string;
  last_result?: string;
  next_run_at?: string;
  missed: number;
}

export interface ScheduleEvent {
  schedule_id: string;
  at: string;
  event: string;
  detail?: string;
}

export interface Network {
  id: string;
  name?: string;
  identity: NetworkIdentity;
  last_run_at: string;
}

export interface Summary {
  services: { name: string; count: number }[];
  levels: Partial<Record<Level, number>>;
  /** What the latest scan of each network found for the first time. */
  new: { devices: number; services: number; endpoints: number };
  attention: number;
  unnamed: number;
}

export interface PlaceNetwork {
  id: string;
  name?: string;
  identity: NetworkIdentity;
  last_run_at?: string;
}

/** A site with its networks, kept apart from other sites. */
export interface Place {
  id: string;
  name: string;
  networks: PlaceNetwork[];
  imports?: string[];
  devices: number;
  open_changes: number;
  open_findings: number;
  schedules_paused: number;
  last_run_at?: string;
  connected: boolean;
}

/** A network this computer is on. Without an ID it cannot be told yet. */
export interface Here {
  network_id?: string;
  place_id?: string;
  identity: NetworkIdentity;
}

export type PlaceChoice = { id: string } | { name: string };

export interface TopologyNetwork {
  id: string;
  name?: string;
  identity: NetworkIdentity;
  last_run_at: string;
  devices: Device[];
  services: Service[];
  endpoints: Endpoint[];
  total_devices: number;
  total_services?: number;
  total_endpoints?: number;
}

export interface Settings {
  version: { version: string; commit: string; go: string; platform: string };
  state_dir: string;
  port: number;
  budget: Budget;
  min_interval_ns: number;
  adapter: { tool: string; installed: boolean; reason: string };
  saved: { name: string; value: string; default: string }[];
  restart: boolean;
}

export interface Observation {
  id: string;
  kind: 'host' | 'service' | 'web';
  address: string;
  port?: number;
  hostname?: string;
  host_state?: HostState;
  service?: Service['hint'];
  web?: Endpoint['web'];
  evidence: { method: string; confidence: Confidence; observed_at: string; note?: string; redacted?: boolean };
}
