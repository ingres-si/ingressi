/**
 * The tools of the MCP server, and what each one does.
 *
 * Every tool maps to something the REST API already offers; the handler calls
 * the same models, the same tag-scope checks and the same change-approval
 * gate, so an MCP client can never do more than its user could do on the
 * dashboard. The permission named by a tool is checked against the token's
 * scopes before the handler runs (server.ts); the models enforce everything
 * else (validation, tag scope, approvals, Caddy apply).
 */
import { can, type Access, type Permission } from "../permissions";
import { scopeTagsFor } from "../permissions";
import {
  assertDomainsFreeOutsideScope,
  assertForwardAuthAccessAllowed,
  assertL4WriteAllowed,
  assertListenPortFreeOutsideScope,
  assertProxyHostWriteAllowed,
  certificateIdsInScope,
  getL4ProxyHostInScope,
  getProxyHostInScope,
  tagsForWrite,
} from "../access-scope";
import {
  createProxyHost,
  deleteProxyHost,
  listProxyHosts,
  toApiProxyHost,
  updateProxyHost,
  type ProxyHost,
  type ProxyHostInput,
} from "../models/proxy-hosts";
import {
  createL4ProxyHost,
  deleteL4ProxyHost,
  listL4ProxyHosts,
  updateL4ProxyHost,
  type L4ProxyHost,
  type L4ProxyHostInput,
} from "../models/l4-proxy-hosts";
import {
  createAccessList,
  deleteAccessList,
  getAccessList,
  listAccessLists,
  updateAccessList,
  blockedSourcesPlaceholder,
  ensureBlockedSourcesList,
  getBlockedSourcesList,
  type AccessList,
  type AccessListInput,
  type AccessListUpdate,
} from "../models/access-lists";
import { listUsers } from "../models/user";
import { addGroupMember, createGroup, listGroups, removeGroupMember, type GroupInput } from "../models/groups";
import { getForwardAuthAccessForHost, setForwardAuthAccess } from "../models/forward-auth";
import { countAuditEventsMatching, queryAuditEvents, type AuditFilter } from "../models/audit";
import { listCertificates } from "../models/certificates";
import { listCaCertificates } from "../models/ca-certificates";
import { listIssuedClientCertificates } from "../models/issued-client-certificates";
import { listMtlsRoles } from "../models/mtls-roles";
import { listConfigVariables } from "../models/config-variables";
import { assertUnscopedCertificates } from "../access-scope";
import { getProxyHostHealth } from "../upstream-health";
import { getWafSettings } from "../settings";
import {
  countWafExclusionsByScope,
  createWafExclusion,
  deleteWafExclusion,
  listWafExclusions,
  updateWafExclusion,
  WafApplyError,
} from "../models/waf-exclusions";
import { countWafEvents, listWafEvents } from "../models/waf-events";
import { explainWafEvent } from "../waf-event-explain";
import { WafExplainError } from "../waf-explain";
import { listWafHostViews, setWafHostMode } from "../waf-hosts";
import { isWafHostMode, WAF_HOST_MODES, withHostMode, type WafEffectiveMode } from "../waf-host-mode";
import { getProxyHost } from "../models/proxy-hosts";
import {
  READABLE_GLOBAL_SETTINGS_GROUPS,
  readSettingsGroup,
  SettingsApplyError,
  updateSettingsGroup,
  WRITABLE_NON_CREDENTIAL_SETTINGS_GROUPS,
  isSensitiveSettingsGroup,
} from "../settings-groups";
import { toCertificateApiResponse } from "../certificate-api";
import { buildCertificateOverview } from "../certificate-overview";
import { loadOverview } from "../overview";
import { searchDashboard } from "../search";
import { getCaddyApplyStatus } from "../caddy-apply-status";
import { getMonitorState } from "../caddy-monitor";
import { applyCaddyConfig } from "../caddy";
import { CaddyApplyError } from "../caddy-apply-error";
import { resolveRange } from "../analytics/range";
import { parseAnalyticsQuery, queryAnalytics } from "../analytics/query";
import { DIMENSIONS } from "../analytics/dimensions";
import { parseFilters } from "../analytics/filters";
import { parseDimensions, parseTopLimit, queryTopDimensions } from "../analytics/top";
import { parsePaging, queryRequestLog } from "../analytics/requests";
import { visibleProxyHostDomains } from "../analytics/service";
import { parseEventKinds, parseSecurityEventFilters, querySecurityEvents } from "../analytics/security";
import { ApiClientError } from "../api-errors";
import { gateHostChange } from "@/ee/approvals/requests";
import {
  errorResult,
  jsonText,
  McpError,
  JSON_RPC,
  structuredTextResult,
  textResult,
  type CallToolResult,
} from "./protocol";

export type McpToolContext = {
  access: Access;
  userId: number;
  /** The account's display name, for the overview. */
  userName: string;
  /** The client the request came from; used only for descriptions. */
  clientName: string;
  /** The token's raw scopes, for error messages. */
  scopes: readonly string[];
};

export const MCP_TOOL_CATEGORIES = [
  "Proxy hosts",
  "WAF & security",
  "Access control",
  "Certificates & mTLS",
  "Analytics & audit",
  "Settings & Caddy",
] as const;

export type McpToolCategory = (typeof MCP_TOOL_CATEGORIES)[number];

export type McpTool = {
  name: string;
  title: string;
  category: McpToolCategory;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    title: string;
    readOnlyHint: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
  /** The REST permission the handler needs; null for pages every signed-in user may read. */
  permission: Permission | null;
  handler: (args: Record<string, unknown>, context: McpToolContext) => Promise<CallToolResult>;
};

function idArg(args: Record<string, unknown>, field = "id"): number {
  const value = args[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 2_147_483_647) {
    throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be a positive integer`);
  }
  return value;
}

function intArg(args: Record<string, unknown>, field: string, fallback: number, min: number, max: number): number {
  const value = args[field];
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be an integer from ${min} to ${max}`);
  }
  return value;
}

function stringArg(args: Record<string, unknown>, field: string): string | undefined {
  const value = args[field];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be a string`);
  return value;
}

/** A non-empty array of strings, or a -32602 naming the argument. */
function stringArrayArg(args: Record<string, unknown>, field: string): string[] {
  const value = args[field];
  if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== "string" || item.trim() === "")) {
    throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be a non-empty array of strings`);
  }
  return value as string[];
}

/** An array of unique row ids, undefined when the argument is absent, or a -32602 naming it. */
function idArrayArg(args: Record<string, unknown>, field: string): number[] | undefined {
  const value = args[field];
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((id) => !Number.isSafeInteger(id) || id < 1 || id > 2_147_483_647)) {
    throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be an array of positive integers`);
  }
  return [...new Set(value as number[])];
}

/** An ISO 8601 timestamp argument, normalized; anything else is a -32602. */
function timestampArg(args: Record<string, unknown>, field: string): string | undefined {
  const raw = stringArg(args, field);
  if (raw === undefined) return undefined;
  const time = Date.parse(raw);
  if (!Number.isFinite(time)) throw new McpError(JSON_RPC.INVALID_PARAMS, `${field} must be an ISO 8601 timestamp`);
  return new Date(time).toISOString();
}

/** The safe summary of a proxy host used by list resources and tools. */
export function proxyHostSummary(host: ProxyHost) {
  return {
    id: host.id,
    name: host.name,
    domains: host.domains,
    upstreams: host.upstreams,
    enabled: host.enabled,
    sslForced: host.sslForced,
    certificateId: host.certificateId,
    accessListId: host.accessListId,
    tags: host.tags,
    updatedAt: host.updatedAt,
  };
}

function l4HostSummary(host: L4ProxyHost) {
  return {
    id: host.id,
    name: host.name,
    protocol: host.protocol,
    listenAddress: host.listenAddress,
    upstreams: host.upstreams,
    matcherType: host.matcherType,
    matcherValue: host.matcherValue,
    tlsTermination: host.tlsTermination,
    enabled: host.enabled,
    tags: host.tags,
    updatedAt: host.updatedAt,
  };
}

function accessListSummary(list: AccessList) {
  return {
    id: list.id,
    name: list.name,
    description: list.description,
    defaultAction: list.defaultAction,
    rules: list.rules.length,
    members: list.entries.length,
    failClosed: list.failClosed,
    system: list.system,
    updatedAt: list.updatedAt,
  };
}

async function forwardAuthGrants(hostId: number): Promise<{ userIds: number[]; groupIds: number[] }> {
  const entries = await getForwardAuthAccessForHost(hostId);
  return {
    userIds: entries.flatMap((entry) => (entry.userId === null ? [] : [entry.userId])),
    groupIds: entries.flatMap((entry) => (entry.groupId === null ? [] : [entry.groupId])),
  };
}

/** Who may pass a host's sign-in portal; names only for accounts that may read users and groups. */
async function proxyHostAccessView(host: ProxyHost, access: Access) {
  const grants = await forwardAuthGrants(host.id);
  const users = can(access, "users:read") && grants.userIds.length > 0 ? await listUsers() : [];
  const groups = can(access, "groups:read") && grants.groupIds.length > 0 ? await listGroups() : [];
  return {
    id: host.id,
    name: host.name,
    domains: host.domains,
    forwardAuthEnabled: host.ingressiForwardAuth?.enabled === true,
    ...grants,
    users: users
      .filter((user) => grants.userIds.includes(user.id))
      .map(({ id, email, name, status }) => ({ id, email, name, status })),
    groups: groups
      .filter((group) => grants.groupIds.includes(group.id))
      .map(({ id, name, members }) => ({ id, name, members: members.length })),
  };
}

const FORWARD_AUTH_OFF_NOTE =
  "Ingressi forward auth is off on this host, so these grants do not restrict it. Turn it on with update_proxy_host and ingressiForwardAuth: {\"enabled\": true}.";

const ID_SCHEMA = { type: "integer", minimum: 1, description: "The row id." } as const;
const TAGS_SCHEMA = {
  type: "array",
  items: { type: "string" },
  description:
    "Free-form tags. With a custom role limited to tagged hosts, the host must keep at least one of the role's tags.",
} as const;

function paginationProperties(defaultLimit = 50, maxLimit = 200) {
  return {
    limit: { type: "integer", minimum: 1, maximum: maxLimit, default: defaultLimit, description: "Rows to return." },
    offset: { type: "integer", minimum: 0, maximum: 100_000, default: 0, description: "Rows to skip." },
  } as const;
}

function page<T>(items: readonly T[], offset: number, limit: number): { items: T[]; total: number; offset: number; limit: number } {
  return { items: items.slice(offset, offset + limit), total: items.length, offset, limit };
}

// ── Read tools ────────────────────────────────────────────────────────

const getOverview: McpTool = {
  name: "get_overview",
  title: "Instance overview",
  category: "Settings & Caddy",
  description:
    "The dashboard overview: what needs attention, traffic of the selected range, the busiest hosts, cluster nodes, recent changes and the first-run checklist. Sections the account may not read are null.",
  inputSchema: {
    type: "object",
    properties: {
      range: {
        type: "string",
        enum: ["1h", "6h", "24h", "7d", "30d"],
        default: "24h",
        description: "Traffic range.",
      },
    },
    additionalProperties: false,
  },
  annotations: { title: "Instance overview", readOnlyHint: true, openWorldHint: false },
  permission: null,
  handler: async (args, context) => {
    const range = stringArg(args, "range");
    const overview = await loadOverview(context.access, { range, userName: context.userName });
    return textResult(jsonText(overview), overview as unknown as Record<string, unknown>);
  },
};

const listHosts: McpTool = {
  name: "list_proxy_hosts",
  title: "List proxy hosts",
  category: "Proxy hosts",
  description:
    "HTTP/HTTPS proxy hosts the account can see (a custom role's tag scope applies), with their domains, upstreams, certificate, access list and tags. Filter by text, tag or enabled state.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match name, domain or upstream, case-insensitively." },
      tag: { type: "string", description: "Only hosts carrying this tag." },
      enabled: { type: "boolean", description: "Only enabled or only disabled hosts." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List proxy hosts", readOnlyHint: true, openWorldHint: false },
  permission: "proxy_hosts:read",
  handler: async (args, context) => {
    const search = stringArg(args, "search")?.trim().toLowerCase();
    const tag = stringArg(args, "tag");
    const enabled = typeof args.enabled === "boolean" ? args.enabled : undefined;
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let hosts = await listProxyHosts(scopeTagsFor(context.access, "proxy_hosts"));
    if (search) {
      hosts = hosts.filter((host) =>
        [host.name, ...host.domains, ...host.upstreams].some((value) => value.toLowerCase().includes(search))
      );
    }
    if (tag) hosts = hosts.filter((host) => host.tags.includes(tag));
    if (enabled !== undefined) hosts = hosts.filter((host) => host.enabled === enabled);
    const result = page(hosts.map(proxyHostSummary), offset, limit);
    return structuredTextResult(
      `${result.total} proxy host${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const getHost: McpTool = {
  name: "get_proxy_host",
  title: "Get a proxy host",
  category: "Proxy hosts",
  description:
    "One proxy host in full: routing, TLS and HSTS, headers, access lists, mTLS, WAF, forward auth, rate limiting, redirects, rewrites, path rules, error pages and tags. A host outside a custom role's tag scope is not found.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Get a proxy host", readOnlyHint: true, openWorldHint: false },
  permission: "proxy_hosts:read",
  handler: async (args, context) => {
    const host = await getProxyHostInScope(context.access, idArg(args));
    const api = toApiProxyHost(host);
    return textResult(jsonText(api), api as unknown as Record<string, unknown>);
  },
};

const getHostAccess: McpTool = {
  name: "get_proxy_host_access",
  title: "Get who may access a proxy host",
  category: "Proxy hosts",
  description:
    "The users and groups granted access to a proxy host through Ingressi forward auth (the sign-in portal), and whether forward auth is on for the host. Names are included when the account may read users and groups; ids always are.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Get who may access a proxy host", readOnlyHint: true, openWorldHint: false },
  permission: "proxy_hosts:read",
  handler: async (args, context) => {
    const host = await getProxyHostInScope(context.access, idArg(args));
    const view = await proxyHostAccessView(host, context.access);
    return textResult(view.forwardAuthEnabled ? jsonText(view) : `${jsonText(view)}\n${FORWARD_AUTH_OFF_NOTE}`, view);
  },
};

const listL4Hosts: McpTool = {
  name: "list_l4_proxy_hosts",
  title: "List L4 proxy hosts",
  category: "Proxy hosts",
  description: "TCP/UDP proxy hosts the account can see, with protocol, listening address, upstreams, matcher and tags.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match name, listening address, upstream or matcher, case-insensitively." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List L4 proxy hosts", readOnlyHint: true, openWorldHint: false },
  permission: "l4_proxy_hosts:read",
  handler: async (args, context) => {
    const search = stringArg(args, "search")?.trim().toLowerCase();
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let hosts = await listL4ProxyHosts(scopeTagsFor(context.access, "l4_proxy_hosts"));
    if (search) {
      hosts = hosts.filter((host) =>
        [host.name, host.listenAddress, ...host.upstreams, ...host.matcherValue].some((value) =>
          value.toLowerCase().includes(search)
        )
      );
    }
    const result = page(hosts.map(l4HostSummary), offset, limit);
    return structuredTextResult(`${result.total} L4 proxy host${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const getL4Host: McpTool = {
  name: "get_l4_proxy_host",
  title: "Get an L4 proxy host",
  category: "Proxy hosts",
  description: "One TCP/UDP proxy host in full, including load balancing, health checks, PROXY protocol and geo blocking.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Get an L4 proxy host", readOnlyHint: true, openWorldHint: false },
  permission: "l4_proxy_hosts:read",
  handler: async (args, context) => {
    const host = await getL4ProxyHostInScope(context.access, idArg(args));
    return textResult(jsonText(host), host as unknown as Record<string, unknown>);
  },
};

const listCerts: McpTool = {
  name: "list_certificates",
  title: "List certificates",
  category: "Certificates & mTLS",
  description:
    "TLS certificates the account can see: ACME certificates Caddy obtains, imported certificates and managed entries, with issuer, validity, days left, renewal state and the hosts that use them. No private keys.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match a certificate or host name, or a domain." },
      expiringWithinDays: { type: "integer", minimum: 0, maximum: 3650, description: "Only rows with this many days left or fewer." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List certificates", readOnlyHint: true, openWorldHint: false },
  permission: "certificates:read",
  handler: async (args, context) => {
    const search = stringArg(args, "search")?.trim().toLowerCase();
    const within = typeof args.expiringWithinDays === "number" ? args.expiringWithinDays : undefined;
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const overview = await buildCertificateOverview(context.access);
    let rows = overview.certificates;
    if (search) {
      rows = rows.filter((row) =>
        [row.name, ...row.domains].some((value) => value.toLowerCase().includes(search))
      );
    }
    if (within !== undefined) {
      rows = rows.filter((row) => row.daysLeft !== null && row.daysLeft <= within);
    }
    const result = page(rows, offset, limit);
    return structuredTextResult(`${result.total} certificate row${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const listCertificatesRaw: McpTool = {
  name: "list_imported_certificates",
  title: "List imported certificates",
  category: "Certificates & mTLS",
  description:
    "The certificate rows stored by Ingressi (imported PEMs), with domains, auto-renew and whether a private key is stored. No key material.",
  inputSchema: { type: "object", properties: paginationProperties(), additionalProperties: false },
  annotations: { title: "List imported certificates", readOnlyHint: true, openWorldHint: false },
  permission: "certificates:read",
  handler: async (args, context) => {
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const inScope = await certificateIdsInScope(context.access);
    const certificates = (await listCertificates())
      .filter((cert) => inScope === null || inScope.has(cert.id))
      .map(toCertificateApiResponse);
    const result = page(certificates, offset, limit);
    return structuredTextResult(`${result.total} imported certificate${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const listLists: McpTool = {
  name: "list_access_lists",
  title: "List access lists",
  category: "Access control",
  description: "Access lists (address/country/AS rules, basic-auth members, default action) and the global Blocked sources list.",
  inputSchema: { type: "object", properties: paginationProperties(), additionalProperties: false },
  annotations: { title: "List access lists", readOnlyHint: true, openWorldHint: false },
  permission: "access_lists:read",
  handler: async (args) => {
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const lists = (await listAccessLists()).map(accessListSummary);
    const result = page(lists, offset, limit);
    return structuredTextResult(`${result.total} access list${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const getList: McpTool = {
  name: "get_access_list",
  title: "Get an access list",
  category: "Access control",
  description: "One access list in full: ordered rules, basic-auth members (usernames only) and deny settings.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Get an access list", readOnlyHint: true, openWorldHint: false },
  permission: "access_lists:read",
  handler: async (args) => {
    const list = await getAccessList(idArg(args));
    if (!list) throw new ApiClientError("Access list not found", 404);
    return textResult(jsonText(list), list as unknown as Record<string, unknown>);
  },
};

const listUsersTool: McpTool = {
  name: "list_users",
  title: "List users",
  category: "Access control",
  description:
    "Dashboard accounts with email, name, role, custom role, status and last sign-in. Never password hashes, MFA secrets or passkeys.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match email or name, case-insensitively." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List users", readOnlyHint: true, openWorldHint: false },
  permission: "users:read",
  handler: async (args) => {
    const search = stringArg(args, "search")?.trim().toLowerCase();
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let users = await listUsers();
    if (search) {
      users = users.filter((user) =>
        [user.email, user.name ?? "", user.username ?? ""].some((value) => value.toLowerCase().includes(search))
      );
    }
    const rows = users.map((user) => ({
      id: user.id,
      email: user.email,
      name: user.name,
      username: user.username,
      role: user.role,
      customRoleId: user.customRoleId,
      status: user.status,
      lastSignInAt: user.lastSignInAt,
      lastSignInMethod: user.lastSignInMethod,
      createdAt: user.createdAt,
    }));
    const result = page(rows, offset, limit);
    return structuredTextResult(`${result.total} user${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const listGroupsTool: McpTool = {
  name: "list_groups",
  title: "List groups",
  category: "Access control",
  description: "Forward-auth groups with their members and the hosts that grant access through them.",
  inputSchema: { type: "object", properties: paginationProperties(), additionalProperties: false },
  annotations: { title: "List groups", readOnlyHint: true, openWorldHint: false },
  permission: "groups:read",
  handler: async (args) => {
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const groups = await listGroups();
    const result = page(groups, offset, limit);
    return structuredTextResult(`${result.total} group${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const searchTool: McpTool = {
  name: "search",
  title: "Search the dashboard",
  category: "Settings & Caddy",
  description:
    "Search hosts, certificates, users, actions, pages, settings and documentation, with the same permission and tag filtering as the command palette.",
  inputSchema: {
    type: "object",
    properties: { query: { type: "string", description: "What to look for." } },
    required: ["query"],
    additionalProperties: false,
  },
  annotations: { title: "Search the dashboard", readOnlyHint: true, openWorldHint: false },
  permission: null,
  handler: async (args, context) => {
    const query = stringArg(args, "query")?.trim();
    if (!query) throw new McpError(JSON_RPC.INVALID_PARAMS, "query must not be empty");
    const result = await searchDashboard(context.access, query);
    return structuredTextResult(`${result.results.length} result${result.results.length === 1 ? "" : "s"} for “${query}”.`, result as unknown as Record<string, unknown>);
  },
};

const auditLogTool: McpTool = {
  name: "list_audit_events",
  title: "List audit log events",
  category: "Analytics & audit",
  description:
    "The audit log, newest first, with the actor, action, entity and summary. Filter by text, actor, action, entity type or a time window; read the hash chain through the REST API's /api/v1/audit-log/verify.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match summary or details." },
      actor: { type: "integer", minimum: 1, description: "Only events by this user id." },
      action: { type: "string", description: "Only this action, e.g. login_success." },
      entityType: { type: "string", description: "Only this entity type, e.g. proxy_host." },
      from: { type: "string", description: "ISO 8601 timestamp, inclusive." },
      to: { type: "string", description: "ISO 8601 timestamp, inclusive." },
      ...paginationProperties(100, 500),
    },
    additionalProperties: false,
  },
  annotations: { title: "List audit log events", readOnlyHint: true, openWorldHint: false },
  permission: "audit_log:read",
  handler: async (args) => {
    const from = timestampArg(args, "from");
    const to = timestampArg(args, "to");
    const filter: AuditFilter = {
      search: stringArg(args, "search"),
      actor: typeof args.actor === "number" ? args.actor : undefined,
      action: stringArg(args, "action"),
      entityType: stringArg(args, "entityType"),
      from,
      to,
    };
    const limit = intArg(args, "limit", 100, 1, 500);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const [events, total] = await Promise.all([
      queryAuditEvents(filter, { limit, offset }),
      countAuditEventsMatching(filter),
    ]);
    const result = { events, total, limit, offset };
    return structuredTextResult(`${total} audit event${total === 1 ? "" : "s"}; showing ${events.length}.`, result);
  },
};

const securityEventsTool: McpTool = {
  name: "list_security_events",
  title: "List security events",
  category: "Analytics & audit",
  description:
    "Requests Ingressi stopped (WAF, geo blocking, access lists, rate limiting, sign-in redirects) and the traffic outcomes around them. Requires ClickHouse analytics; status says \"disabled\" or \"unavailable\" when it cannot be read.",
  inputSchema: {
    type: "object",
    properties: {
      range: { type: "string", enum: ["1h", "6h", "24h", "7d", "30d"], default: "24h" },
      kinds: {
        type: "array",
        items: { type: "string", enum: ["waf", "geo", "access", "auth", "rate_limit"] },
        description: "Event kinds; all of them when omitted.",
      },
      host: { type: "string", description: "Only events for this host name." },
      path: { type: "string", description: "Only events whose path contains this text." },
      ip: { type: "string", description: "Only events from this client IP." },
      ...paginationProperties(50, 500),
    },
    additionalProperties: false,
  },
  annotations: { title: "List security events", readOnlyHint: true, openWorldHint: false },
  permission: "analytics:read",
  handler: async (args) => {
    const range = resolveRange({ range: stringArg(args, "range") });
    const kinds = parseEventKinds(Array.isArray(args.kinds) ? args.kinds.join(",") : args.kinds);
    const filters = parseSecurityEventFilters(
      [
        ...(stringArg(args, "host") ? [{ dim: "host", op: "is", value: stringArg(args, "host") }] : []),
        ...(stringArg(args, "path") ? [{ dim: "path", op: "contains", value: stringArg(args, "path") }] : []),
        ...(stringArg(args, "ip") ? [{ dim: "ip", op: "is", value: stringArg(args, "ip") }] : []),
      ]
    );
    const limit = intArg(args, "limit", 50, 1, 500);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const result = await querySecurityEvents({ range, limit, offset, kinds, filters });
    return structuredTextResult(
      result.status === "ok"
        ? `${result.events.length} security event${result.events.length === 1 ? "" : "s"} (${range.preset}).`
        : `Security events are ${result.status}.`,
      result as unknown as Record<string, unknown>
    );
  },
};

const trafficTool: McpTool = {
  name: "query_traffic",
  title: "Query traffic analytics",
  category: "Analytics & audit",
  description:
    "Requests, bytes, visitors, mitigated requests and 5xx errors over a range, grouped by total, host, outcome or status, with the previous period and the peak bucket. Requires ClickHouse; status says when it is unavailable.",
  inputSchema: {
    type: "object",
    properties: {
      range: { type: "string", enum: ["1h", "6h", "24h", "7d", "30d"], default: "24h" },
      metric: { type: "string", enum: ["requests", "bytes", "visitors", "mitigated", "errors"], default: "requests" },
      groupBy: { type: "string", enum: ["total", "host", "outcome", "status"], default: "total" },
      host: { type: "string", description: "Only this host name." },
      topHosts: { type: "integer", minimum: 1, maximum: 10, description: "Hosts shown separately when grouping by host." },
    },
    additionalProperties: false,
  },
  annotations: { title: "Query traffic analytics", readOnlyHint: true, openWorldHint: false },
  permission: "analytics:read",
  handler: async (args, context) => {
    const query = parseAnalyticsQuery({
      range: stringArg(args, "range"),
      metric: stringArg(args, "metric"),
      groupBy: stringArg(args, "groupBy"),
      topHosts: args.topHosts,
      filters: stringArg(args, "host")
        ? [{ dim: "host", op: "is", value: stringArg(args, "host") }]
        : undefined,
    });
    const visible = await visibleProxyHostDomains(context.access);
    const scope =
      scopeTagsFor(context.access, "proxy_hosts") === null
        ? null
        : visible.flatMap((host) => [...host.domains]);
    const result = await queryAnalytics(query, undefined, scope);
    const summary = {
      status: result.status,
      range: result.range,
      metric: result.metric,
      groupBy: result.groupBy,
      headline: result.headline,
      series: result.series.map((series) => ({
        key: series.key,
        label: series.label,
        total: series.total,
      })),
      peak: result.peak,
      peakMitigated: result.peakMitigated,
    };
    return structuredTextResult(
      result.status === "ok"
        ? `${result.headline.requests.value} requests in ${result.range.preset}.`
        : `Traffic analytics are ${result.status}.`,
      summary
    );
  },
};

const caddyStatusTool: McpTool = {
  name: "get_caddy_status",
  title: "Get Caddy status",
  category: "Settings & Caddy",
  description:
    "Whether Caddy is reachable, the last configuration apply (when, ok, error code) and the monitor's last check, so you can tell a stored change that is not live yet from a live one.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: { title: "Get Caddy status", readOnlyHint: true, openWorldHint: false },
  permission: "settings:read",
  handler: async () => {
    const [apply, monitor] = await Promise.all([getCaddyApplyStatus(), Promise.resolve(getMonitorState())]);
    const result = { apply, monitor };
    return textResult(jsonText(result), result as unknown as Record<string, unknown>);
  },
};

// ── Write tools ───────────────────────────────────────────────────────

const createHostTool: McpTool = {
  name: "create_proxy_host",
  title: "Create a proxy host",
  category: "Proxy hosts",
  description:
    "Create an HTTP/HTTPS reverse proxy host. Required: name, domains and at least one upstream. Advanced fields of the REST API (loadBalancer, waf, mtls, forwardAuth, redirects, rewrite, locationRules, pathAccessLists, errorPages, rateLimit, tags, …) pass through unchanged and are validated by the model. A host a change-approval policy protects becomes a change request (202) instead.",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string", description: "A display name." },
      domains: {
        type: "array",
        items: { type: "string" },
        description: "Domain names (no scheme or path). Wildcards need DNS-01 or a wildcard certificate.",
      },
      upstreams: {
        type: "array",
        items: { type: "string" },
        description: "Upstream addresses, e.g. http://app:8080 or https://10.0.0.5:8443.",
      },
      certificateId: { type: ["integer", "null"], description: "Certificate row to serve, or null for automatic HTTPS." },
      accessListId: { type: ["integer", "null"], description: "Access list to apply, or null." },
      sslForced: { type: "boolean", description: "Redirect HTTP to HTTPS (default true)." },
      hstsEnabled: { type: "boolean" },
      hstsSubdomains: { type: "boolean" },
      preserveHostHeader: { type: "boolean" },
      compression: { type: "boolean", description: "Compress responses with zstd or gzip (default false)." },
      enabled: { type: "boolean" },
      tags: TAGS_SCHEMA,
    },
    required: ["name", "domains", "upstreams"],
    additionalProperties: true,
  },
  annotations: { title: "Create a proxy host", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "proxy_hosts:write",
  handler: async (args, context) => {
    if (typeof args.name !== "string" || args.name.trim() === "") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "name must be a non-empty string");
    }
    stringArrayArg(args, "domains");
    stringArrayArg(args, "upstreams");
    const tags = tagsForWrite(context.access, "proxy_hosts", args.tags, null);
    await assertProxyHostWriteAllowed(context.access, args as Partial<ProxyHostInput>, null);
    await assertDomainsFreeOutsideScope(
      context.access,
      Array.isArray(args.domains) ? (args.domains as string[]) : undefined,
      null
    );
    const input = { ...args, ...(tags !== undefined ? { tags } : {}) } as unknown as ProxyHostInput;
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "proxy_host", kind: "create", target: null, input: { host: input } },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and is not live until it is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    const host = await createProxyHost(input, context.userId);
    const summary = proxyHostSummary(host);
    return textResult(`Created proxy host #${host.id} “${host.name}” for ${host.domains.join(", ")}.`, summary);
  },
};

const updateHostTool: McpTool = {
  name: "update_proxy_host",
  title: "Update a proxy host",
  category: "Proxy hosts",
  description:
    "Change a proxy host. Send only the fields to change (the model merges with the stored host); any field of the REST API's PUT passes through. A protected host's change becomes a change request (202).",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      name: { type: "string" },
      domains: { type: "array", items: { type: "string" } },
      upstreams: { type: "array", items: { type: "string" } },
      certificateId: { type: ["integer", "null"] },
      accessListId: { type: ["integer", "null"] },
      sslForced: { type: "boolean" },
      hstsEnabled: { type: "boolean" },
      hstsSubdomains: { type: "boolean" },
      preserveHostHeader: { type: "boolean" },
      compression: { type: "boolean", description: "Compress responses with zstd or gzip (default false)." },
      enabled: { type: "boolean" },
      tags: TAGS_SCHEMA,
    },
    required: ["id"],
    additionalProperties: true,
  },
  annotations: { title: "Update a proxy host", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "proxy_hosts:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const { id: _id, ...changes } = args;
    void _id;
    const existing = await getProxyHostInScope(context.access, id);
    const tags = tagsForWrite(context.access, "proxy_hosts", changes.tags, existing.tags);
    await assertProxyHostWriteAllowed(context.access, changes as Partial<ProxyHostInput>, existing);
    await assertDomainsFreeOutsideScope(
      context.access,
      Array.isArray(changes.domains) ? (changes.domains as string[]) : undefined,
      existing.id
    );
    const input = { ...changes, ...(tags !== undefined ? { tags } : {}) } as Partial<ProxyHostInput>;
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "proxy_host", kind: "update", target: existing, input: { host: input } },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and is not live until it is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    const host = await updateProxyHost(existing.id, input, context.userId);
    return textResult(`Updated proxy host #${host.id} “${host.name}”.`, proxyHostSummary(host));
  },
};

const setHostAccessTool: McpTool = {
  name: "set_proxy_host_access",
  title: "Set who may access a proxy host",
  category: "Proxy hosts",
  description:
    "Assign users and groups to a proxy host: who may pass its Ingressi forward auth sign-in portal. Each list you send replaces the stored one, and a list you leave out is kept; to add someone, call get_proxy_host_access first and send the existing ids plus the new one. An empty list removes every grant of that kind and ends the sessions it allowed. Find ids with list_users and list_groups. Changing users also needs users:read, changing groups groups:read. This does not turn forward auth on: use update_proxy_host with ingressiForwardAuth. A protected host's change becomes a change request (202).",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      userIds: {
        type: "array",
        items: { type: "integer", minimum: 1 },
        description: "Every user granted directly. Replaces the current list; omit to keep it.",
      },
      groupIds: {
        type: "array",
        items: { type: "integer", minimum: 1 },
        description: "Every group granted access. Replaces the current list; omit to keep it.",
      },
    },
    required: ["id"],
    additionalProperties: false,
  },
  annotations: {
    title: "Set who may access a proxy host",
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: true,
    openWorldHint: false,
  },
  permission: "proxy_hosts:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const userIds = idArrayArg(args, "userIds");
    const groupIds = idArrayArg(args, "groupIds");
    if (userIds === undefined && groupIds === undefined) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "Send userIds, groupIds or both");
    }
    const host = await getProxyHostInScope(context.access, id);
    const current = await forwardAuthGrants(host.id);
    const next = { userIds: userIds ?? current.userIds, groupIds: groupIds ?? current.groupIds };
    await assertForwardAuthAccessAllowed(context.access, next, current);

    // The model drops ids nobody has; a client should hear about them instead.
    const newUsers = next.userIds.filter((userId) => !current.userIds.includes(userId));
    const newGroups = next.groupIds.filter((groupId) => !current.groupIds.includes(groupId));
    const knownUsers = new Set(newUsers.length > 0 ? (await listUsers()).map((user) => user.id) : []);
    const knownGroups = new Set(newGroups.length > 0 ? (await listGroups()).map((group) => group.id) : []);
    const unknown = [
      ...newUsers.filter((userId) => !knownUsers.has(userId)).map((userId) => `user ${userId}`),
      ...newGroups.filter((groupId) => !knownGroups.has(groupId)).map((groupId) => `group ${groupId}`),
    ];
    if (unknown.length > 0) {
      throw new ApiClientError(`Nothing was changed; these do not exist: ${unknown.join(", ")}`, 400);
    }

    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "proxy_host", kind: "update", target: host, input: { forwardAuthAccess: next } },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and its access does not change until it is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    await setForwardAuthAccess(host.id, next, context.userId);
    const view = await proxyHostAccessView(host, context.access);
    const summary = `Proxy host #${host.id} “${host.name}” now grants access to ${view.userIds.length} user${view.userIds.length === 1 ? "" : "s"} and ${view.groupIds.length} group${view.groupIds.length === 1 ? "" : "s"}.`;
    return textResult(view.forwardAuthEnabled ? summary : `${summary} ${FORWARD_AUTH_OFF_NOTE}`, view);
  },
};

const deleteHostTool: McpTool = {
  name: "delete_proxy_host",
  title: "Delete a proxy host",
  category: "Proxy hosts",
  description: "Delete a proxy host and stop serving it. A protected host's deletion becomes a change request (202).",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Delete a proxy host", readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  permission: "proxy_hosts:write",
  handler: async (args, context) => {
    const existing = await getProxyHostInScope(context.access, idArg(args));
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "proxy_host", kind: "delete", target: existing, input: {} },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy; it stays live until the request is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    await deleteProxyHost(existing.id, context.userId);
    return textResult(`Deleted proxy host #${existing.id} “${existing.name}”.`, { id: existing.id, deleted: true });
  },
};

const createL4Tool: McpTool = {
  name: "create_l4_proxy_host",
  title: "Create an L4 proxy host",
  category: "Proxy hosts",
  description:
    "Create a TCP/UDP proxy host. Required: name, protocol, listenAddress and at least one upstream. Matcher, load balancing, health checks, PROXY protocol, geo blocking and tags of the REST API pass through. A protected host becomes a change request (202).",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string" },
      protocol: { type: "string", enum: ["tcp", "udp"] },
      listenAddress: { type: "string", description: "The port, or address:port, Caddy listens on." },
      upstreams: { type: "array", items: { type: "string" } },
      matcherType: { type: "string", enum: ["none", "tls_sni", "http_host", "proxy_protocol"] },
      matcherValue: { type: "array", items: { type: "string" } },
      tlsTermination: { type: "boolean" },
      proxyProtocolVersion: { type: ["string", "null"], enum: ["v1", "v2", null] },
      enabled: { type: "boolean" },
      tags: TAGS_SCHEMA,
    },
    required: ["name", "protocol", "listenAddress", "upstreams"],
    additionalProperties: true,
  },
  annotations: { title: "Create an L4 proxy host", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "l4_proxy_hosts:write",
  handler: async (args, context) => {
    if (typeof args.name !== "string" || args.name.trim() === "") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "name must be a non-empty string");
    }
    if (args.protocol !== "tcp" && args.protocol !== "udp") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "protocol must be tcp or udp");
    }
    if (typeof args.listenAddress !== "string" || args.listenAddress.trim() === "") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "listenAddress must be a non-empty string");
    }
    stringArrayArg(args, "upstreams");
    const tags = tagsForWrite(context.access, "l4_proxy_hosts", args.tags, null);
    assertL4WriteAllowed(context.access, args);
    await assertListenPortFreeOutsideScope(
      context.access,
      stringArg(args, "protocol"),
      stringArg(args, "listenAddress"),
      null
    );
    const input = { ...args, ...(tags !== undefined ? { tags } : {}) } as unknown as L4ProxyHostInput;
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "l4_proxy_host", kind: "create", target: null, input: { host: input } },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and is not live until it is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    const host = await createL4ProxyHost(input, context.userId);
    return textResult(`Created L4 proxy host #${host.id} “${host.name}” on ${host.listenAddress}.`, l4HostSummary(host));
  },
};

const updateL4Tool: McpTool = {
  name: "update_l4_proxy_host",
  title: "Update an L4 proxy host",
  category: "Proxy hosts",
  description: "Change a TCP/UDP proxy host; send only the fields to change. A protected host's change becomes a change request (202).",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      name: { type: "string" },
      protocol: { type: "string", enum: ["tcp", "udp"] },
      listenAddress: { type: "string" },
      upstreams: { type: "array", items: { type: "string" } },
      matcherType: { type: "string", enum: ["none", "tls_sni", "http_host", "proxy_protocol"] },
      matcherValue: { type: "array", items: { type: "string" } },
      tlsTermination: { type: "boolean" },
      proxyProtocolVersion: { type: ["string", "null"], enum: ["v1", "v2", null] },
      enabled: { type: "boolean" },
      tags: TAGS_SCHEMA,
    },
    required: ["id"],
    additionalProperties: true,
  },
  annotations: { title: "Update an L4 proxy host", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "l4_proxy_hosts:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const { id: _id, ...changes } = args;
    void _id;
    const existing = await getL4ProxyHostInScope(context.access, id);
    const tags = tagsForWrite(context.access, "l4_proxy_hosts", changes.tags, existing.tags);
    assertL4WriteAllowed(context.access, changes, existing);
    const protocol = typeof changes.protocol === "string" ? changes.protocol : undefined;
    const listenAddress = typeof changes.listenAddress === "string" ? changes.listenAddress : undefined;
    await assertListenPortFreeOutsideScope(
      context.access,
      protocol ?? existing.protocol,
      listenAddress ?? (changes.protocol !== undefined ? existing.listenAddress : undefined),
      existing.id
    );
    const input = { ...changes, ...(tags !== undefined ? { tags } : {}) } as Partial<L4ProxyHostInput>;
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "l4_proxy_host", kind: "update", target: existing, input: { host: input } },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and is not live until it is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    const host = await updateL4ProxyHost(existing.id, input, context.userId);
    return textResult(`Updated L4 proxy host #${host.id} “${host.name}”.`, l4HostSummary(host));
  },
};

const deleteL4Tool: McpTool = {
  name: "delete_l4_proxy_host",
  title: "Delete an L4 proxy host",
  category: "Proxy hosts",
  description: "Delete a TCP/UDP proxy host. A protected host's deletion becomes a change request (202).",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Delete an L4 proxy host", readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  permission: "l4_proxy_hosts:write",
  handler: async (args, context) => {
    const existing = await getL4ProxyHostInScope(context.access, idArg(args));
    const gate = await gateHostChange({
      access: context.access,
      change: { targetType: "l4_proxy_host", kind: "delete", target: existing, input: {} },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy; it stays live until the request is approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    await deleteL4ProxyHost(existing.id, context.userId);
    return textResult(`Deleted L4 proxy host #${existing.id} “${existing.name}”.`, { id: existing.id, deleted: true });
  },
};

const createGroupTool: McpTool = {
  name: "create_group",
  title: "Create a group",
  category: "Access control",
  description:
    "Create a forward-auth group, empty until members are added with add_group_member. A group opens no host by itself: grant it access with set_proxy_host_access. The name must be unique.",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string", minLength: 1, maxLength: 100 },
      description: { type: ["string", "null"], maxLength: 500 },
    },
    required: ["name"],
    additionalProperties: false,
  },
  annotations: { title: "Create a group", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "groups:write",
  handler: async (args, context) => {
    const group = await createGroup(args as unknown as GroupInput, context.userId);
    return textResult(`Created group #${group.id} “${group.name}”.`, group);
  },
};

const GROUP_MEMBER_SCHEMA = {
  type: "object",
  properties: {
    groupId: { type: "integer", minimum: 1, description: "The group's id, from list_groups." },
    userId: { type: "integer", minimum: 1, description: "The user's id, from list_users." },
  },
  required: ["groupId", "userId"],
  additionalProperties: false,
} as const;

const addMemberTool: McpTool = {
  name: "add_group_member",
  title: "Add a user to a group",
  category: "Access control",
  description:
    "Add one user to a forward-auth group. The user can then sign in to every host that grants the group access. A group SCIM manages can be changed back by the identity provider.",
  inputSchema: GROUP_MEMBER_SCHEMA,
  annotations: { title: "Add a user to a group", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "groups:write",
  handler: async (args, context) => {
    const userId = idArg(args, "userId");
    const group = await addGroupMember(idArg(args, "groupId"), userId, context.userId);
    return textResult(`Added user #${userId} to group #${group.id} “${group.name}”.`, group);
  },
};

const removeMemberTool: McpTool = {
  name: "remove_group_member",
  title: "Remove a user from a group",
  category: "Access control",
  description:
    "Remove one user from a forward-auth group. The user's next request to a host they only reached through this group is refused. A group SCIM manages can be changed back by the identity provider.",
  inputSchema: GROUP_MEMBER_SCHEMA,
  annotations: { title: "Remove a user from a group", readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  permission: "groups:write",
  handler: async (args, context) => {
    const userId = idArg(args, "userId");
    const group = await removeGroupMember(idArg(args, "groupId"), userId, context.userId);
    return textResult(`Removed user #${userId} from group #${group.id} “${group.name}”.`, group);
  },
};

const createListTool: McpTool = {
  name: "create_access_list",
  title: "Create an access list",
  category: "Access control",
  description:
    "Create an access list: name, optional basic-auth members, ordered address/country/AS rules, default action and deny settings. Rules are validated by the model.",
  inputSchema: {
    type: "object",
    properties: {
      name: { type: "string" },
      description: { type: ["string", "null"] },
      users: {
        type: "array",
        items: {
          type: "object",
          properties: { username: { type: "string" }, password: { type: "string" } },
          required: ["username", "password"],
        },
        description: "Basic-auth members.",
      },
      rules: { type: "array", items: { type: "object", additionalProperties: true }, description: "Ordered rules." },
      defaultAction: { type: "string", enum: ["allow", "deny"] },
      failClosed: { type: "boolean" },
      denyStatus: { type: "integer", minimum: 400, maximum: 599 },
      denyBody: { type: ["string", "null"] },
      denyAbort: { type: "boolean", description: "Close the connection immediately without a response." },
    },
    required: ["name"],
    additionalProperties: true,
  },
  annotations: { title: "Create an access list", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "access_lists:write",
  handler: async (args, context) => {
    if (typeof args.name !== "string" || args.name.trim() === "") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "name must be a non-empty string");
    }
    const list = await createAccessList(args as unknown as AccessListInput, context.userId);
    return textResult(`Created access list #${list.id} “${list.name}”.`, accessListSummary(list));
  },
};

const updateListTool: McpTool = {
  name: "update_access_list",
  title: "Update an access list",
  category: "Access control",
  description: "Change an access list; send only the fields to change. `rules` replaces the whole ordered rule list.",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      name: { type: "string" },
      description: { type: ["string", "null"] },
      rules: { type: "array", items: { type: "object", additionalProperties: true } },
      defaultAction: { type: "string", enum: ["allow", "deny"] },
      failClosed: { type: "boolean" },
      denyStatus: { type: "integer", minimum: 400, maximum: 599 },
      denyBody: { type: ["string", "null"] },
      denyAbort: { type: "boolean", description: "Close the connection immediately without a response." },
    },
    required: ["id"],
    additionalProperties: true,
  },
  annotations: { title: "Update an access list", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "access_lists:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const { id: _id, ...changes } = args;
    void _id;
    const list = await updateAccessList(id, changes as AccessListUpdate, context.userId);
    return textResult(`Updated access list #${list.id} “${list.name}”.`, accessListSummary(list));
  },
};

const deleteListTool: McpTool = {
  name: "delete_access_list",
  title: "Delete an access list",
  category: "Access control",
  description: "Delete an access list. Proxy hosts that use it keep working; the list no longer applies to them.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Delete an access list", readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  permission: "access_lists:write",
  handler: async (args, context) => {
    const id = idArg(args);
    await deleteAccessList(id, context.userId);
    return textResult(`Deleted access list #${id}.`, { id, deleted: true });
  },
};

const applyTool: McpTool = {
  name: "apply_caddy_config",
  title: "Apply the Caddy configuration",
  category: "Settings & Caddy",
  description:
    "Build the configuration from the database and apply it to Caddy. Every host change already applies before it answers; use this after a change was stored but not live (Caddy was unreachable) or to recover from drift.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: { title: "Apply the Caddy configuration", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  permission: "settings:write",
  handler: async () => {
    try {
      await applyCaddyConfig();
      return textResult("Caddy serves the current configuration.", { ok: true });
    } catch (error) {
      if (error instanceof CaddyApplyError) {
        return errorResult(
          `Caddy did not take the configuration: ${error.message}`,
          { ok: false, code: error.code, saved: false }
        );
      }
      throw error;
    }
  },
};

// ── Additional read & write tools ─────────────────────────────────────

function unixSecondsArg(args: Record<string, unknown>, field: string): number | undefined {
  const iso = timestampArg(args, field);
  return iso === undefined ? undefined : Math.floor(Date.parse(iso) / 1000);
}

function addExactFilter(
  filters: Array<{ dim: string; op: string; value: string }>,
  args: Record<string, unknown>,
  field: string,
  dim: string,
  op: "is" | "contains" = "is"
): void {
  const raw = stringArg(args, field)?.trim();
  if (raw) filters.push({ dim, op, value: raw });
}

const getProxyHostHealthTool: McpTool = {
  name: "get_proxy_host_health",
  title: "Get proxy host upstream health",
  category: "Proxy hosts",
  description:
    "Read the health of a proxy host's upstreams as Caddy reports it now, along with the host's active and passive health check settings. A host outside a custom role's tag scope is not found.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Get proxy host upstream health", readOnlyHint: true, openWorldHint: false },
  permission: "proxy_hosts:read",
  handler: async (args, context) => {
    const host = await getProxyHostInScope(context.access, idArg(args));
    const health = await getProxyHostHealth(host);
    return structuredTextResult(
      `Upstream health for #${host.id} “${host.name}”: ${health.status}.`,
      health as unknown as Record<string, unknown>
    );
  },
};

const getSettingsTool: McpTool = {
  name: "get_settings",
  title: "Get global settings",
  category: "Settings & Caddy",
  description:
    "Read one global settings group or all global settings groups when group is omitted. Credentials (cloudflare, dns-provider) are always redacted to non-secret status fields. Global WAF settings are read with get_waf_settings.",
  inputSchema: {
    type: "object",
    properties: {
      group: {
        type: "string",
        enum: [...READABLE_GLOBAL_SETTINGS_GROUPS],
        description: "Settings group to read; omit to read every group.",
      },
    },
    additionalProperties: false,
  },
  annotations: { title: "Get global settings", readOnlyHint: true, openWorldHint: false },
  permission: "settings:read",
  handler: async (args) => {
    const group = stringArg(args, "group");
    if (group !== undefined) {
      if (!(READABLE_GLOBAL_SETTINGS_GROUPS as readonly string[]).includes(group)) {
        throw new McpError(
          JSON_RPC.INVALID_PARAMS,
          group === "waf"
            ? "Use get_waf_settings to read global WAF settings"
            : `Unknown settings group: ${group}`
        );
      }
      const value = await readSettingsGroup(group);
      const data = { group, value };
      return structuredTextResult(`Settings group “${group}”.`, data);
    }
    const entries = await Promise.all(
      READABLE_GLOBAL_SETTINGS_GROUPS.map(async (name) => [name, await readSettingsGroup(name)] as const)
    );
    const groups = Object.fromEntries(entries);
    return structuredTextResult(
      `${READABLE_GLOBAL_SETTINGS_GROUPS.length} global settings groups (credentials redacted).`,
      { groups }
    );
  },
};

const updateSettingsTool: McpTool = {
  name: "update_settings",
  title: "Update global settings",
  category: "Settings & Caddy",
  description:
    "Update one non-credential global settings group, validate it, apply the Caddy configuration, and roll back automatically if Caddy rejects it. Credential groups (cloudflare, dns-provider) must be updated in the dashboard; global WAF settings use update_waf_settings.",
  inputSchema: {
    type: "object",
    properties: {
      group: {
        type: "string",
        enum: [...WRITABLE_NON_CREDENTIAL_SETTINGS_GROUPS],
        description: "The non-credential settings group to replace.",
      },
      value: {
        type: "object",
        additionalProperties: true,
        description: "The full settings object for this group (same schema as PUT /api/v1/settings/{group}).",
      },
    },
    required: ["group", "value"],
    additionalProperties: false,
  },
  annotations: { title: "Update global settings", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "settings:write",
  handler: async (args, context) => {
    const group = stringArg(args, "group");
    if (!group) throw new McpError(JSON_RPC.INVALID_PARAMS, "group must be a non-empty string");
    if (group === "waf") {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "Use update_waf_settings to change global WAF settings");
    }
    if (isSensitiveSettingsGroup(group)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "Credential settings cannot be updated through MCP; use the dashboard");
    }
    if (!(WRITABLE_NON_CREDENTIAL_SETTINGS_GROUPS as readonly string[]).includes(group)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, `Unknown or read-only settings group: ${group}`);
    }
    const value = args.value;
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "value must be an object");
    }
    try {
      await updateSettingsGroup(group, value as Record<string, unknown>, {
        actorUserId: context.userId,
        access: context.access,
      });
    } catch (error) {
      if (error instanceof SettingsApplyError) {
        return errorResult(error.message, { status: error.status, saved: false, rolledBack: error.status === 502 });
      }
      throw error;
    }
    const updated = await readSettingsGroup(group);
    return structuredTextResult(`Updated settings group “${group}”.`, { group, value: updated });
  },
};

const listConfigVariablesTool: McpTool = {
  name: "list_config_variables",
  title: "List config variables",
  category: "Settings & Caddy",
  description:
    "List configuration variables and how many hosts reference each one. Secret values are never returned (only hasValue: true/false).",
  inputSchema: {
    type: "object",
    properties: paginationProperties(),
    additionalProperties: false,
  },
  annotations: { title: "List config variables", readOnlyHint: true, openWorldHint: false },
  permission: "settings:read",
  handler: async (args) => {
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const variables = await listConfigVariables();
    const result = page(variables, offset, limit);
    return structuredTextResult(
      `${result.total} config variable${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const getWafSettingsTool: McpTool = {
  name: "get_waf_settings",
  title: "Get global WAF settings",
  category: "WAF & security",
  description:
    "Read the global WAF engine settings (enabled, mode, OWASP CRS, custom directives, tuning, body limits, whole-scope excluded rule IDs) and the count of global exclusions.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: { title: "Get global WAF settings", readOnlyHint: true, openWorldHint: false },
  permission: "waf:read",
  handler: async () => {
    const [settings, counts] = await Promise.all([getWafSettings(), countWafExclusionsByScope()]);
    const data = { settings, globalExclusions: counts.get("global") ?? 0 };
    return structuredTextResult("Global WAF settings.", data);
  },
};

const updateWafSettingsTool: McpTool = {
  name: "update_waf_settings",
  title: "Update global WAF settings",
  category: "WAF & security",
  description:
    "Replace the global WAF settings (same schema as PUT /api/v1/settings/waf), apply them to Caddy, and roll back both the setting and global exclusion records if Caddy rejects the configuration.",
  inputSchema: {
    type: "object",
    properties: {
      settings: {
        type: "object",
        additionalProperties: true,
        description: "The global WAF settings object.",
      },
    },
    required: ["settings"],
    additionalProperties: false,
  },
  annotations: { title: "Update global WAF settings", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "waf:write",
  handler: async (args, context) => {
    const settingsInput = args.settings;
    if (!settingsInput || typeof settingsInput !== "object" || Array.isArray(settingsInput)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "settings must be an object");
    }
    try {
      await updateSettingsGroup("waf", settingsInput as Record<string, unknown>, {
        actorUserId: context.userId,
      });
    } catch (error) {
      if (error instanceof SettingsApplyError) {
        return errorResult(error.message, { status: error.status, saved: false, rolledBack: error.status === 502 });
      }
      throw error;
    }
    const [updated, counts] = await Promise.all([getWafSettings(), countWafExclusionsByScope()]);
    return structuredTextResult("Updated global WAF settings.", {
      settings: updated,
      globalExclusions: counts.get("global") ?? 0,
    });
  },
};

const listWafHostsTool: McpTool = {
  name: "list_waf_hosts",
  title: "List WAF host modes",
  category: "WAF & security",
  description:
    "List every proxy host with its configured WAF mode (inherit, off, detection_only, block), effective mode, OWASP CRS state, differences from global settings and exclusion count.",
  inputSchema: {
    type: "object",
    properties: {
      search: { type: "string", description: "Match host name or domain, case-insensitively." },
      effectiveMode: {
        type: "string",
        enum: ["off", "detection_only", "block"],
        description: "Only hosts with this effective mode.",
      },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List WAF host modes", readOnlyHint: true, openWorldHint: false },
  permission: "waf:read",
  handler: async (args) => {
    const search = stringArg(args, "search")?.trim().toLowerCase();
    const effectiveMode = stringArg(args, "effectiveMode") as WafEffectiveMode | undefined;
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let hosts = await listWafHostViews();
    if (search) {
      hosts = hosts.filter((host) =>
        [host.name, ...host.domains].some((value) => value.toLowerCase().includes(search))
      );
    }
    if (effectiveMode) hosts = hosts.filter((host) => host.effectiveMode === effectiveMode);
    const result = page(hosts, offset, limit);
    return structuredTextResult(
      `${result.total} WAF host${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const setWafHostModeTool: McpTool = {
  name: "set_waf_host_mode",
  title: "Set a host's WAF mode",
  category: "WAF & security",
  description:
    "Set a proxy host's WAF mode (inherit, off, detection_only or block) while keeping the rest of its WAF settings (custom rules, body limits, merge/override). A host covered by a change-approval policy becomes a change request instead.",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      mode: { type: "string", enum: [...WAF_HOST_MODES], description: "The host's WAF mode." },
    },
    required: ["id", "mode"],
    additionalProperties: false,
  },
  annotations: { title: "Set a host's WAF mode", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  permission: "waf:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const mode = args.mode;
    if (!isWafHostMode(mode)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, `mode must be one of ${WAF_HOST_MODES.join(", ")}`);
    }
    const existing = await getProxyHost(id);
    if (!existing) throw new ApiClientError("Proxy host not found", 404);
    const gate = await gateHostChange({
      access: context.access,
      change: {
        targetType: "proxy_host",
        kind: "update",
        target: existing,
        input: { host: { waf: withHostMode(existing.waf, mode) } },
      },
    });
    if (gate) {
      return textResult(
        `Change request #${gate.request.id} submitted: this host is covered by an approval policy and its WAF mode stays unchanged until approved.`,
        gate.request as unknown as Record<string, unknown>
      );
    }
    const view = await setWafHostMode(id, mode, context.userId);
    return structuredTextResult(
      `Set WAF mode for #${view.id} “${view.name}” to ${view.mode} (effective: ${view.effectiveMode}).`,
      view as unknown as Record<string, unknown>
    );
  },
};

const listWafExclusionsTool: McpTool = {
  name: "list_waf_exclusions",
  title: "List WAF rule exclusions",
  category: "WAF & security",
  description:
    "List WAF rule exclusions (global and per-host), oldest first, with rule id, optional path/variable scope, reason and author.",
  inputSchema: {
    type: "object",
    properties: {
      scope: { type: "string", enum: ["global", "host"], description: "Limit to global or host-scoped exclusions." },
      proxyHostId: { type: "integer", minimum: 1, description: "Only exclusions for this proxy host id." },
      ruleId: { type: "integer", minimum: 1, description: "Only exclusions for this WAF rule id." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List WAF rule exclusions", readOnlyHint: true, openWorldHint: false },
  permission: "waf:read",
  handler: async (args) => {
    const scope = stringArg(args, "scope");
    const proxyHostId = args.proxyHostId !== undefined && args.proxyHostId !== null ? idArg(args, "proxyHostId") : undefined;
    const ruleId = args.ruleId !== undefined && args.ruleId !== null ? idArg(args, "ruleId") : undefined;
    if (scope === "global" && proxyHostId !== undefined) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "scope=global takes no proxyHostId");
    }
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let exclusions = await listWafExclusions({
      ...(scope === "global" ? { proxyHostId: null } : proxyHostId !== undefined ? { proxyHostId } : {}),
      ...(ruleId !== undefined ? { ruleId } : {}),
    });
    if (scope === "host") exclusions = exclusions.filter((item) => item.scope === "host");
    const result = page(exclusions, offset, limit);
    return structuredTextResult(
      `${result.total} WAF exclusion${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const createWafExclusionTool: McpTool = {
  name: "create_waf_exclusion",
  title: "Create a WAF rule exclusion",
  category: "WAF & security",
  description:
    "Add a WAF rule exclusion (globally or for one proxy host, optionally scoped to an exact/prefix path and/or variable) and apply to Caddy. Automatically undone if Caddy refuses the configuration.",
  inputSchema: {
    type: "object",
    properties: {
      ruleId: { type: "integer", minimum: 1, description: "Coraza/CRS rule id to exclude." },
      proxyHostId: { type: ["integer", "null"], minimum: 1, description: "Proxy host id, or null/omit for global." },
      path: { type: ["string", "null"], description: "Optional path to limit the exclusion to (starts with /)." },
      pathMatch: { type: ["string", "null"], enum: ["exact", "prefix", null], description: "Match mode for path." },
      variable: { type: ["string", "null"], description: "Optional request variable (e.g. REQUEST_HEADERS:Content-Type)." },
      reason: { type: "string", description: "One-line reason for the exclusion." },
    },
    required: ["ruleId"],
    additionalProperties: false,
  },
  annotations: { title: "Create a WAF rule exclusion", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "waf:write",
  handler: async (args, context) => {
    try {
      const exclusion = await createWafExclusion(args, context.userId, { apply: applyCaddyConfig });
      return structuredTextResult(
        `Created WAF exclusion #${exclusion.id} for rule ${exclusion.ruleId}.`,
        exclusion as unknown as Record<string, unknown>
      );
    } catch (error) {
      if (error instanceof WafApplyError) {
        return errorResult(error.message, { saved: false, rolledBack: true });
      }
      throw error;
    }
  },
};

const updateWafExclusionTool: McpTool = {
  name: "update_waf_exclusion",
  title: "Update a WAF rule exclusion",
  category: "WAF & security",
  description:
    "Change an existing WAF exclusion's path, pathMatch, variable or reason (ruleId and scope cannot change). Automatically undone if Caddy refuses the configuration.",
  inputSchema: {
    type: "object",
    properties: {
      id: ID_SCHEMA,
      path: { type: ["string", "null"] },
      pathMatch: { type: ["string", "null"], enum: ["exact", "prefix", null] },
      variable: { type: ["string", "null"] },
      reason: { type: "string" },
    },
    required: ["id"],
    additionalProperties: false,
  },
  annotations: { title: "Update a WAF rule exclusion", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "waf:write",
  handler: async (args, context) => {
    const id = idArg(args);
    const { id: _id, ...changes } = args;
    void _id;
    try {
      const exclusion = await updateWafExclusion(id, changes, context.userId, { apply: applyCaddyConfig });
      return structuredTextResult(
        `Updated WAF exclusion #${exclusion.id}.`,
        exclusion as unknown as Record<string, unknown>
      );
    } catch (error) {
      if (error instanceof WafApplyError) {
        return errorResult(error.message, { saved: false, rolledBack: true });
      }
      throw error;
    }
  },
};

const deleteWafExclusionTool: McpTool = {
  name: "delete_waf_exclusion",
  title: "Delete a WAF rule exclusion",
  category: "WAF & security",
  description:
    "Delete a WAF rule exclusion and apply to Caddy (making the WAF stricter). Automatically undone if Caddy refuses the configuration.",
  inputSchema: { type: "object", properties: { id: ID_SCHEMA }, required: ["id"], additionalProperties: false },
  annotations: { title: "Delete a WAF rule exclusion", readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  permission: "waf:write",
  handler: async (args, context) => {
    const id = idArg(args);
    try {
      await deleteWafExclusion(id, context.userId, { apply: applyCaddyConfig });
      return textResult(`Deleted WAF exclusion #${id}.`, { id, deleted: true });
    } catch (error) {
      if (error instanceof WafApplyError) {
        return errorResult(error.message, { saved: false, rolledBack: true });
      }
      throw error;
    }
  },
};

const listWafEventsTool: McpTool = {
  name: "list_waf_events",
  title: "List WAF events",
  category: "WAF & security",
  description:
    "List Coraza WAF events, newest first, with event id (for explain_waf_event), host, rule, URI, blocked flag and severity. Raw audit records are omitted.",
  inputSchema: {
    type: "object",
    properties: {
      range: { type: "string", enum: ["1h", "6h", "24h", "7d", "30d"], description: "Relative range preset (mutually exclusive with from/to)." },
      from: { type: "string", description: "ISO 8601 start timestamp, inclusive (requires to)." },
      to: { type: "string", description: "ISO 8601 end timestamp, exclusive (requires from)." },
      search: { type: "string", description: "Filter by host, URI, rule or client IP." },
      ...paginationProperties(50, 200),
    },
    additionalProperties: false,
  },
  annotations: { title: "List WAF events", readOnlyHint: true, openWorldHint: false },
  permission: "waf:read",
  handler: async (args) => {
    const rangePreset = stringArg(args, "range");
    const rawFrom = unixSecondsArg(args, "from");
    const rawTo = unixSecondsArg(args, "to");
    if (rangePreset && (rawFrom !== undefined || rawTo !== undefined)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "Pass either range or from/to, not both");
    }
    if ((rawFrom === undefined) !== (rawTo === undefined)) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "from and to go together");
    }
    let from = rawFrom;
    let to = rawTo;
    if (rangePreset) {
      const resolved = resolveRange({ range: rangePreset });
      from = resolved.start;
      to = resolved.end;
    }
    if (from !== undefined && to !== undefined && from >= to) {
      throw new McpError(JSON_RPC.INVALID_PARAMS, "from must be before to");
    }
    const search = stringArg(args, "search")?.trim().slice(0, 200) || undefined;
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const [events, total] = await Promise.all([
      listWafEvents(limit, offset, search, from, to),
      countWafEvents(search, from, to),
    ]);
    const sanitized = events.map(({ id: _row, rawData: _raw, eventId, ...event }) => {
      void _row;
      void _raw;
      return { id: eventId || null, ...event };
    });
    const result = { events: sanitized, total, limit, offset };
    return structuredTextResult(`${total} WAF event${total === 1 ? "" : "s"}; showing ${sanitized.length}.`, result);
  },
};

const explainWafEventTool: McpTool = {
  name: "explain_waf_event",
  title: "Explain a WAF event",
  category: "WAF & security",
  description:
    "Explain why a WAF event matched or blocked a request: matched rules, anomaly points, total score vs threshold and deciding rule, using Coraza's transaction id from list_waf_events.",
  inputSchema: {
    type: "object",
    properties: {
      id: { type: "string", minLength: 1, description: "Coraza transaction id from list_waf_events." },
    },
    required: ["id"],
    additionalProperties: false,
  },
  annotations: { title: "Explain a WAF event", readOnlyHint: true, openWorldHint: false },
  permission: "waf:read",
  handler: async (args) => {
    const id = stringArg(args, "id")?.trim();
    if (!id) throw new McpError(JSON_RPC.INVALID_PARAMS, "id must be a non-empty string");
    let explanation;
    try {
      explanation = await explainWafEvent(id);
    } catch (error) {
      if (error instanceof WafExplainError) {
        throw new ApiClientError(error.message, 422);
      }
      throw error;
    }
    if (!explanation) throw new ApiClientError("WAF event not found", 404);
    return structuredTextResult(`Explanation for WAF event ${id}.`, explanation as unknown as Record<string, unknown>);
  },
};

const getBlockedSourcesTool: McpTool = {
  name: "get_blocked_sources",
  title: "Get global blocked sources",
  category: "Access control",
  description: "Read the global Blocked sources access list applied across hosts.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: { title: "Get global blocked sources", readOnlyHint: true, openWorldHint: false },
  permission: "access_lists:read",
  handler: async () => {
    const list = (await getBlockedSourcesList()) ?? blockedSourcesPlaceholder();
    return structuredTextResult("Global Blocked sources list.", list as unknown as Record<string, unknown>);
  },
};

const updateBlockedSourcesTool: McpTool = {
  name: "update_blocked_sources",
  title: "Update global blocked sources",
  category: "Access control",
  description:
    "Update the global Blocked sources list's description, deny response, fail-closed setting or rules. It always denies matching traffic and keeps its system name.",
  inputSchema: {
    type: "object",
    properties: {
      description: { type: ["string", "null"] },
      rules: { type: "array", items: { type: "object", additionalProperties: true }, description: "Replaces all rules." },
      failClosed: { type: "boolean" },
      denyStatus: { type: "integer", minimum: 400, maximum: 599 },
      denyBody: { type: ["string", "null"] },
      denyAbort: { type: "boolean", description: "Close the connection immediately without a response." },
    },
    additionalProperties: false,
  },
  annotations: { title: "Update global blocked sources", readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  permission: "access_lists:write",
  handler: async (args, context) => {
    const list = await ensureBlockedSourcesList();
    const updated = await updateAccessList(list.id, args as AccessListUpdate, context.userId);
    return structuredTextResult("Updated global Blocked sources list.", accessListSummary(updated));
  },
};

const listCaCertsTool: McpTool = {
  name: "list_ca_certificates",
  title: "List CA certificates",
  category: "Certificates & mTLS",
  description:
    "List certificate authorities used for mTLS (metadata only; no PEM bodies or private keys). Requires an unscoped certificates:read role.",
  inputSchema: {
    type: "object",
    properties: paginationProperties(),
    additionalProperties: false,
  },
  annotations: { title: "List CA certificates", readOnlyHint: true, openWorldHint: false },
  permission: "certificates:read",
  handler: async (args, context) => {
    assertUnscopedCertificates(context.access);
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const certs = (await listCaCertificates()).map(({ id, name, hasPrivateKey, createdAt, updatedAt }) => ({
      id,
      name,
      hasPrivateKey,
      createdAt,
      updatedAt,
    }));
    const result = page(certs, offset, limit);
    return structuredTextResult(
      `${result.total} CA certificate${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const listClientCertsTool: McpTool = {
  name: "list_client_certificates",
  title: "List issued client certificates",
  category: "Certificates & mTLS",
  description:
    "List issued mTLS client certificates (metadata only; no PEM bodies). Requires an unscoped certificates:read role.",
  inputSchema: {
    type: "object",
    properties: {
      caCertificateId: { type: "integer", minimum: 1, description: "Only certificates issued by this CA id." },
      includeRevoked: { type: "boolean", default: true, description: "Include revoked certificates (default true)." },
      ...paginationProperties(),
    },
    additionalProperties: false,
  },
  annotations: { title: "List issued client certificates", readOnlyHint: true, openWorldHint: false },
  permission: "certificates:read",
  handler: async (args, context) => {
    assertUnscopedCertificates(context.access);
    const caCertificateId =
      args.caCertificateId !== undefined && args.caCertificateId !== null ? idArg(args, "caCertificateId") : undefined;
    const includeRevoked = typeof args.includeRevoked === "boolean" ? args.includeRevoked : true;
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    let certs = await listIssuedClientCertificates();
    if (caCertificateId !== undefined) certs = certs.filter((cert) => cert.caCertificateId === caCertificateId);
    if (!includeRevoked) certs = certs.filter((cert) => cert.revokedAt === null);
    const rows = certs.map(
      ({ id, caCertificateId: caId, commonName, serialNumber, fingerprintSha256, validFrom, validTo, revokedAt, createdAt, updatedAt }) => ({
        id,
        caCertificateId: caId,
        commonName,
        serialNumber,
        fingerprintSha256,
        validFrom,
        validTo,
        revokedAt,
        createdAt,
        updatedAt,
      })
    );
    const result = page(rows, offset, limit);
    return structuredTextResult(
      `${result.total} client certificate${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`,
      result
    );
  },
};

const listMtlsRolesTool: McpTool = {
  name: "list_mtls_roles",
  title: "List mTLS roles",
  category: "Certificates & mTLS",
  description:
    "List mTLS access roles used in per-host client certificate rules. Requires an unscoped certificates:read role.",
  inputSchema: {
    type: "object",
    properties: paginationProperties(),
    additionalProperties: false,
  },
  annotations: { title: "List mTLS roles", readOnlyHint: true, openWorldHint: false },
  permission: "certificates:read",
  handler: async (args, context) => {
    assertUnscopedCertificates(context.access);
    const limit = intArg(args, "limit", 50, 1, 200);
    const offset = intArg(args, "offset", 0, 0, 100_000);
    const roles = await listMtlsRoles();
    const result = page(roles, offset, limit);
    return structuredTextResult(`${result.total} mTLS role${result.total === 1 ? "" : "s"}; showing ${result.items.length}.`, result);
  },
};

const queryTopDimensionsTool: McpTool = {
  name: "query_top_dimensions",
  title: "Query top analytics dimensions",
  category: "Analytics & audit",
  description:
    "Top values across analytics dimensions (host, path, country, asn, status, method, protocol, ip, user_agent, outcome, waf_rule) with counts and mitigation shares. Requires ClickHouse.",
  inputSchema: {
    type: "object",
    properties: {
      range: { type: "string", enum: ["1h", "6h", "24h", "7d", "30d"], default: "24h" },
      dimensions: {
        type: "array",
        items: { type: "string", enum: [...DIMENSIONS] },
        description: "Dimensions to rank; all dimensions when omitted.",
      },
      limit: { type: "integer", minimum: 1, maximum: 100, default: 6, description: "Rows per dimension." },
      host: { type: "string", description: "Only this host name." },
      ip: { type: "string", description: "Only this client IP." },
      status: { type: "string", description: "Status code (e.g. 404) or class (e.g. 5xx)." },
      outcome: { type: "string", enum: ["served", "waf", "geo", "access", "auth", "rate_limit"] },
    },
    additionalProperties: false,
  },
  annotations: { title: "Query top analytics dimensions", readOnlyHint: true, openWorldHint: false },
  permission: "analytics:read",
  handler: async (args, context) => {
    const range = resolveRange({ range: stringArg(args, "range") });
    const dimensions = parseDimensions(args.dimensions);
    const limit = parseTopLimit(args.limit);
    const rawFilters: Array<{ dim: string; op: string; value: string }> = [];
    addExactFilter(rawFilters, args, "host", "host");
    addExactFilter(rawFilters, args, "ip", "ip");
    addExactFilter(rawFilters, args, "status", "status");
    addExactFilter(rawFilters, args, "outcome", "outcome");
    const filters = parseFilters(rawFilters);
    const visible = await visibleProxyHostDomains(context.access);
    const scope =
      scopeTagsFor(context.access, "proxy_hosts") === null
        ? null
        : visible.flatMap((host) => [...host.domains]);
    const result = await queryTopDimensions({ range, filters, dimensions, limit }, scope);
    return structuredTextResult(
      result.status === "ok"
        ? `Top ${limit} values across ${result.dimensions.length} dimension${result.dimensions.length === 1 ? "" : "s"} (${result.total} requests in ${range.preset}).`
        : `Top dimensions are ${result.status}.`,
      result as unknown as Record<string, unknown>
    );
  },
};

const queryRequestLogTool: McpTool = {
  name: "query_request_log",
  title: "Query traffic request log",
  category: "Analytics & audit",
  description:
    "Read the latest HTTP requests from ClickHouse (paths without query strings), newest first, with optional filters. Requires ClickHouse.",
  inputSchema: {
    type: "object",
    properties: {
      range: { type: "string", enum: ["1h", "6h", "24h", "7d", "30d"], default: "24h" },
      host: { type: "string", description: "Only this host name." },
      ip: { type: "string", description: "Only this client IP." },
      status: { type: "string", description: "Status code (e.g. 502) or class (e.g. 5xx)." },
      method: { type: "string", description: "HTTP method (e.g. GET, POST)." },
      outcome: { type: "string", enum: ["served", "waf", "geo", "access", "auth", "rate_limit"] },
      path: { type: "string", description: "Only requests whose path contains this text." },
      ...paginationProperties(50, 500),
    },
    additionalProperties: false,
  },
  annotations: { title: "Query traffic request log", readOnlyHint: true, openWorldHint: false },
  permission: "analytics:read",
  handler: async (args, context) => {
    const range = resolveRange({ range: stringArg(args, "range") });
    const rawFilters: Array<{ dim: string; op: string; value: string }> = [];
    addExactFilter(rawFilters, args, "host", "host");
    addExactFilter(rawFilters, args, "ip", "ip");
    addExactFilter(rawFilters, args, "status", "status");
    addExactFilter(rawFilters, args, "method", "method");
    addExactFilter(rawFilters, args, "outcome", "outcome");
    addExactFilter(rawFilters, args, "path", "path", "contains");
    const filters = parseFilters(rawFilters);
    const { limit, offset } = parsePaging({ limit: args.limit, offset: args.offset });
    const visible = await visibleProxyHostDomains(context.access);
    const scope =
      scopeTagsFor(context.access, "proxy_hosts") === null
        ? null
        : visible.flatMap((host) => [...host.domains]);
    const result = await queryRequestLog({ range, filters, limit, offset }, scope);
    return structuredTextResult(
      result.status === "ok"
        ? `${result.requests.length} request${result.requests.length === 1 ? "" : "s"} (${range.preset}).`
        : `Request log is ${result.status}.`,
      result as unknown as Record<string, unknown>
    );
  },
};

export const MCP_TOOLS: readonly McpTool[] = [
  getOverview,
  listHosts,
  getHost,
  getHostAccess,
  getProxyHostHealthTool,
  listL4Hosts,
  getL4Host,
  listCerts,
  listCertificatesRaw,
  listCaCertsTool,
  listClientCertsTool,
  listMtlsRolesTool,
  listLists,
  getList,
  getBlockedSourcesTool,
  listUsersTool,
  listGroupsTool,
  searchTool,
  auditLogTool,
  securityEventsTool,
  trafficTool,
  queryTopDimensionsTool,
  queryRequestLogTool,
  caddyStatusTool,
  getSettingsTool,
  listConfigVariablesTool,
  getWafSettingsTool,
  listWafHostsTool,
  listWafExclusionsTool,
  listWafEventsTool,
  explainWafEventTool,
  createHostTool,
  updateHostTool,
  setHostAccessTool,
  deleteHostTool,
  createL4Tool,
  updateL4Tool,
  deleteL4Tool,
  createGroupTool,
  addMemberTool,
  removeMemberTool,
  createListTool,
  updateListTool,
  deleteListTool,
  updateBlockedSourcesTool,
  updateWafSettingsTool,
  setWafHostModeTool,
  createWafExclusionTool,
  updateWafExclusionTool,
  deleteWafExclusionTool,
  updateSettingsTool,
  applyTool,
];

export const MCP_TOOL_BY_NAME: ReadonlyMap<string, McpTool> = new Map(MCP_TOOLS.map((tool) => [tool.name, tool]));

/** The public description of a tool (the JSON-RPC tools/list shape). */
export function toolDefinition(tool: McpTool) {
  return {
    name: tool.name,
    title: tool.title,
    description: tool.permission
      ? `${tool.description} Needs the ${tool.permission} permission.`
      : tool.description,
    inputSchema: tool.inputSchema,
    annotations: tool.annotations,
  };
}
