import type { AccountRecord, ManagerSnapshot, ProxyPool } from "../types";
import { sanitizeProxyDisplay, sidebarAccountName } from "./accountHelpers";
import {
  accountExitCapsule,
  accountProxyMode,
  proxyModeLabel,
  regionFullLabel,
  regionLabel,
  type AccountProxyMode,
} from "./accountEnvironment";
import { formatShortResetText } from "./quota";

/**
 * 账号矩阵总览的纯逻辑：风险分诊、出口冲突雷达、确定性指纹徽章、额度摘要。
 * 零 DOM / Tauri 依赖，可直接在 Node 单测加载。
 */

export type MatrixRiskSeverity = "high" | "medium" | "low";
export type MatrixRiskFix = "align" | "settings" | "rescan" | "relogin" | "none";

export interface MatrixRisk {
  code: string;
  severity: MatrixRiskSeverity;
  label: string;
  detail?: string;
  fix: MatrixRiskFix;
}

export type MatrixTier = "ok" | "watch" | "risk" | "offline";
export type MatrixFilter = "all" | "risk" | "watch" | "offline" | "drift";

export interface MatrixAccountRow {
  key: string;
  providerId: string;
  uuid: string;
  alias: string;
  displayName: string;
  providerName: string;
  autoAlias: boolean;
  color: string | null;
  tags: string[];
  loggedIn: boolean;
  keepReady: boolean;
  proxyMode: AccountProxyMode;
  proxyModeLabel: string;
  routeLabel: string;
  routeDetail: string;
  routeKey: string;
  exitIp: string | null;
  exitRegion: string | null;
  exitRegionShort: string;
  exitRegionFull: string;
  latencyMs: number | null;
  protocol: string | null;
  checkedAtMs: number | null;
  exitAgeMs: number | null;
  exitStale: boolean;
  timezone: string | null;
  locale: string | null;
  expectedTimezone: string | null;
  expectedLocale: string | null;
  timezoneAligned: boolean;
  localeAligned: boolean;
  webrtcGuard: boolean;
  blockIpv6: boolean;
  dnsRemote: boolean;
  autoAlign: boolean;
  fingerprintSeed: string;
  fingerprintShort: string;
  fingerprintResetNonce: number;
  fingerprintHue: number;
  quotaRemainingPct: number | null;
  quotaLabel: string;
  quotaResetText: string;
  quotaTone: "normal" | "low" | "limited";
  risks: MatrixRisk[];
  riskScore: number;
  tier: MatrixTier;
  sameExitPeers: string[];
}

export interface MatrixSummary {
  total: number;
  ok: number;
  watch: number;
  risk: number;
  offline: number;
  needingAttention: number;
  sameExitGroups: number;
  sameExitAccounts: number;
  driftCount: number;
  unverifiedCount: number;
  webRtcOffCount: number;
  fingerprintDistinct: number;
  quotaLimited: number;
}

const FNV_OFFSET = 14695981039346656037n;
const FNV_PRIME = 1099511628211n;
const U64_MASK = (1n << 64n) - 1n;

/** 与 Rust `account_env::fnv1a64` 同口径（UTF-8 字节）。 */
export function fnv1a64(input: string): bigint {
  let hash = FNV_OFFSET;
  const bytes = new TextEncoder().encode(input);
  for (const b of bytes) {
    hash ^= BigInt(b);
    hash = (hash * FNV_PRIME) & U64_MASK;
  }
  return hash;
}

/** 与 Rust `fingerprint_profile_for` 的 seed 完全一致：`maam-fp-v1:{uuid}:{nonce}`。 */
export function fingerprintSeedFor(uuid: string, resetNonce = 0): string {
  return fnv1a64(`maam-fp-v1:${uuid}:${resetNonce}`).toString(16).padStart(16, "0");
}

/** 由指纹 seed 派生稳定的视觉色相（0–359），让每个账号的指纹徽章可区分且跨重启稳定。 */
export function fingerprintHueFor(seed: string): number {
  const n = Number.parseInt(seed.slice(-4), 16);
  return Number.isFinite(n) ? n % 360 : 210;
}

const REGION_ALIGN: Record<string, [string, string]> = {
  HK: ["Asia/Hong_Kong", "zh-HK"],
  MO: ["Asia/Macau", "zh-MO"],
  TW: ["Asia/Taipei", "zh-TW"],
  CN: ["Asia/Shanghai", "zh-CN"],
  JP: ["Asia/Tokyo", "ja-JP"],
  KR: ["Asia/Seoul", "ko-KR"],
  SG: ["Asia/Singapore", "en-SG"],
  MY: ["Asia/Kuala_Lumpur", "ms-MY"],
  TH: ["Asia/Bangkok", "th-TH"],
  VN: ["Asia/Ho_Chi_Minh", "vi-VN"],
  IN: ["Asia/Kolkata", "en-IN"],
  US: ["America/Los_Angeles", "en-US"],
  CA: ["America/Toronto", "en-CA"],
  GB: ["Europe/London", "en-GB"],
  UK: ["Europe/London", "en-GB"],
  DE: ["Europe/Berlin", "de-DE"],
  FR: ["Europe/Paris", "fr-FR"],
  NL: ["Europe/Amsterdam", "nl-NL"],
  AU: ["Australia/Sydney", "en-AU"],
  TR: ["Europe/Istanbul", "tr-TR"],
  AE: ["Asia/Dubai", "ar-AE"],
  BR: ["America/Sao_Paulo", "pt-BR"],
};

const REGION_ALIGN_BY_NAME: Record<string, [string, string]> = {
  "hong kong": REGION_ALIGN.HK,
  japan: REGION_ALIGN.JP,
  singapore: REGION_ALIGN.SG,
  "united states": REGION_ALIGN.US,
  "united kingdom": REGION_ALIGN.GB,
  germany: REGION_ALIGN.DE,
  taiwan: REGION_ALIGN.TW,
  "south korea": REGION_ALIGN.KR,
  korea: REGION_ALIGN.KR,
};

export function alignmentForRegion(region: string | null | undefined): [string, string] | null {
  if (!region) return null;
  const first = region.trim().split(/[·,|/()]/)[0]?.trim().toLowerCase() ?? "";
  if (!first) return null;
  if (/^[a-z]{2}$/.test(first)) return REGION_ALIGN[first.toUpperCase()] ?? null;
  return REGION_ALIGN_BY_NAME[first] ?? null;
}

function clampPct(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

function quotaForAccount(acc: AccountRecord): {
  remaining: number | null;
  label: string;
  resetText: string;
  tone: "normal" | "low" | "limited";
} {
  const d = acc.quotaDetail;
  let remaining: number | null = null;
  if (d && typeof d.planUsedPercent === "number" && Number.isFinite(d.planUsedPercent)) {
    remaining = clampPct(100 - d.planUsedPercent);
  } else if (typeof acc.quotaPercent === "number" && Number.isFinite(acc.quotaPercent)) {
    remaining = clampPct(acc.quotaPercent);
  }
  const tone: "normal" | "low" | "limited" =
    remaining === null ? "normal" : remaining <= 0 ? "limited" : remaining <= 25 ? "low" : "normal";
  const resetText = formatShortResetText(d?.planSubtext ?? null);
  return {
    remaining,
    label: remaining === null ? "" : `${remaining}%`,
    resetText,
    tone,
  };
}

function routeInfoForAccount(
  acc: AccountRecord,
  state: ManagerSnapshot,
  poolMap: Map<string, ProxyPool>
): { label: string; detail: string; key: string } {
  const mode = accountProxyMode(acc);
  if (mode === "system") {
    return { label: "系统直连", detail: "跟随本机网络", key: "" };
  }
  if (mode === "pool") {
    const pid = (acc.proxyPoolId ?? "").trim();
    const pool = poolMap.get(pid);
    if (!pool) {
      return { label: "代理池缺失", detail: pid ? `池 ${pid} 不存在` : "未选择代理池", key: `missing:${pid}` };
    }
    const activeRoute = (state.activeRoutes ?? []).find(
      (r) => r.providerId === acc.providerId && r.uuid === acc.uuid && r.poolId === pool.id
    );
    const pinned = (acc.proxyPoolNodeId ?? "").trim();
    let nodeName = "";
    if (pinned.startsWith("manual:")) {
      nodeName = sanitizeProxyDisplay(pinned.slice("manual:".length));
    } else if (pinned) {
      nodeName =
        pool.subscriptionNodes?.find((n) => n.id === pinned)?.name ?? pinned;
    }
    const live =
      activeRoute?.displayLabel?.startsWith(`${pool.name} · `)
        ? activeRoute.displayLabel.slice(`${pool.name} · `.length)
        : "";
    const resolved = live || nodeName || (pinned ? "" : "自动选线");
    return {
      label: `${pool.name} · ${resolved || "自动选线"}`,
      detail: activeRoute?.failoverActive ? "同地区故障转移中" : pinned ? "固定节点" : "按账号哈希分配",
      key: `pool:${pool.id}:${pinned || "auto"}`,
    };
  }
  const raw = (acc.proxyUrl ?? "").trim();
  return {
    label: raw ? sanitizeProxyDisplay(raw) : "未填写代理",
    detail: raw ? "单独代理" : "缺少代理地址",
    key: raw ? `manual:${raw}` : "manual:",
  };
}

function baseRiskScore(risks: MatrixRisk[]): number {
  let score = 0;
  for (const r of risks) {
    if (r.severity === "high") score += 28;
    else if (r.severity === "medium") score += 12;
    else score += 4;
  }
  return Math.min(100, score);
}

export function tierForRow(loggedIn: boolean, risks: MatrixRisk[], score: number): MatrixTier {
  if (!loggedIn) return "offline";
  if (score >= 28 || risks.some((r) => r.severity === "high")) return "risk";
  if (score > 0) return "watch";
  return "ok";
}

/** 由 ManagerSnapshot 构建矩阵行（含风险分诊、同出口冲突、稳定指纹徽章）。 */
export function buildMatrixRows(state: ManagerSnapshot, now = Date.now()): MatrixAccountRow[] {
  const pools = state.proxyPools ?? [];
  const poolMap = new Map(pools.map((p) => [p.id, p]));
  const providerMap = new Map(state.providers.map((p) => [p.id, p]));

  const rows: MatrixAccountRow[] = state.accounts.map((acc) => {
    const mode = accountProxyMode(acc);
    const route = routeInfoForAccount(acc, state, poolMap);
    const exitCapsule = accountExitCapsule(acc);
    const expected = alignmentForRegion(acc.exitRegion ?? null);
    const expectedTimezone = expected?.[0] ?? null;
    const expectedLocale = expected?.[1] ?? null;
    const timezone = acc.timezone ?? null;
    const locale = acc.locale ?? null;
    const timezoneAligned = expectedTimezone
      ? (timezone ?? "").trim().toLowerCase() === expectedTimezone.toLowerCase()
      : true;
    const localeAligned = expectedLocale
      ? (locale ?? "").trim().toLowerCase() === expectedLocale.toLowerCase()
      : true;
    const webrtcGuard = acc.webrtcGuard ?? mode !== "system";
    const blockIpv6 = acc.proxyBlockIpv6 ?? true;
    const dnsRemote = acc.proxyDnsRemote ?? true;
    const autoAlign = Boolean(acc.proxyAutoAlign);
    const nonce = acc.fingerprintResetNonce ?? 0;
    const seed = fingerprintSeedFor(acc.uuid, nonce);
    const quota = quotaForAccount(acc);
    const checkedAt = typeof acc.exitCheckedAtMs === "number" ? acc.exitCheckedAtMs : null;
    const exitAgeMs = checkedAt !== null ? Math.max(0, now - checkedAt) : null;
    const exitStale = checkedAt === null || (exitAgeMs !== null && exitAgeMs > 6 * 60 * 60 * 1000);
    const expectedProvider = providerMap.get(acc.providerId);
    const providerName = expectedProvider?.shortName ?? acc.providerId;
    const risks: MatrixRisk[] = [];

    if (acc.authState !== "authenticated") {
      risks.push({ code: "logged_out", severity: "high", label: "需重新登录", fix: "relogin" });
    }
    if (mode !== "system") {
      if (!acc.exitIp) {
        risks.push({
          code: "unverified_exit",
          severity: "medium",
          label: "未验证出口",
          detail: "尚未实测代理出口",
          fix: "rescan",
        });
      } else if (exitStale) {
        risks.push({
          code: "stale_exit",
          severity: "low",
          label: "出口待复检",
          detail: "最近一次出口检测已超过 6 小时",
          fix: "rescan",
        });
      }
      if (!webrtcGuard) {
        risks.push({
          code: "webrtc_off",
          severity: "high",
          label: "WebRTC 未防护",
          detail: "可能泄漏真实 IP",
          fix: "settings",
        });
      }
      if (!blockIpv6) {
        risks.push({
          code: "ipv6_unprotected",
          severity: "medium",
          label: "IPv6 未禁用",
          detail: "真实 IPv6 可能绕过代理",
          fix: "settings",
        });
      }
      if (!dnsRemote) {
        risks.push({
          code: "dns_local",
          severity: "medium",
          label: "DNS 未走代理",
          fix: "settings",
        });
      }
      if (acc.exitRegion && !timezoneAligned) {
        risks.push({
          code: "timezone_drift",
          severity: "medium",
          label: "时区未对齐出口",
          detail: expectedTimezone ? `建议 ${expectedTimezone}` : undefined,
          fix: "align",
        });
      }
      if (acc.exitRegion && !localeAligned) {
        risks.push({
          code: "locale_drift",
          severity: "medium",
          label: "语言未对齐出口",
          detail: expectedLocale ? `建议 ${expectedLocale}` : undefined,
          fix: "align",
        });
      }
    } else if (acc.exitIp) {
      risks.push({
        code: "direct_exit",
        severity: "low",
        label: "系统直连出口",
        detail: exitCapsule?.region || acc.exitIp,
        fix: "none",
      });
    }
    if (quota.remaining !== null && quota.remaining <= 0) {
      risks.push({
        code: "quota_limited",
        severity: "medium",
        label: "额度用尽",
        fix: "none",
      });
    } else if (quota.remaining !== null && quota.remaining <= 25) {
      risks.push({
        code: "quota_low",
        severity: "low",
        label: "额度偏低",
        fix: "none",
      });
    }

    const score = baseRiskScore(risks);
    return {
      key: `${acc.providerId}:${acc.uuid}`,
      providerId: acc.providerId,
      uuid: acc.uuid,
      alias: acc.alias,
      displayName: sidebarAccountName(acc),
      providerName,
      autoAlias: acc.autoAlias,
      color: acc.color ?? null,
      tags: [...(acc.tags ?? [])],
      loggedIn: acc.authState === "authenticated",
      keepReady: Boolean(acc.keepReady),
      proxyMode: mode,
      proxyModeLabel: proxyModeLabel(mode),
      routeLabel: route.label,
      routeDetail: route.detail,
      routeKey: route.key,
      exitIp: acc.exitIp ?? null,
      exitRegion: acc.exitRegion ?? null,
      exitRegionShort: regionLabel(acc.exitRegion ?? null),
      exitRegionFull: regionFullLabel(acc.exitRegion ?? null),
      latencyMs: typeof acc.exitLatencyMs === "number" ? acc.exitLatencyMs : null,
      protocol: acc.exitProtocol ?? null,
      checkedAtMs: checkedAt,
      exitAgeMs,
      exitStale,
      timezone,
      locale,
      expectedTimezone,
      expectedLocale,
      timezoneAligned,
      localeAligned,
      webrtcGuard,
      blockIpv6,
      dnsRemote,
      autoAlign,
      fingerprintSeed: seed,
      fingerprintShort: `#${seed.slice(-6)}`,
      fingerprintResetNonce: nonce,
      fingerprintHue: fingerprintHueFor(seed),
      quotaRemainingPct: quota.remaining,
      quotaLabel: quota.label,
      quotaResetText: quota.resetText,
      quotaTone: quota.tone,
      risks,
      riskScore: score,
      tier: tierForRow(acc.authState === "authenticated", risks, score),
      sameExitPeers: [],
    };
  });

  // 出口冲突雷达：按实际出口 IP 或固定线路聚合；动态轮换池不按 auto 线路误报。
  const groups = new Map<string, MatrixAccountRow[]>();
  for (const row of rows) {
    if (!row.loggedIn) continue;
    if (row.exitIp) {
      const gk = `ip:${row.exitIp.trim()}`;
      const list = groups.get(gk) ?? [];
      list.push(row);
      groups.set(gk, list);
    }
    if (row.routeKey && !row.routeKey.endsWith(":auto")) {
      const gk = `route:${row.routeKey}`;
      const list = groups.get(gk) ?? [];
      list.push(row);
      groups.set(gk, list);
    }
  }
  for (const list of groups.values()) {
    if (list.length < 2) continue;
    for (const row of list) {
      const peers = new Set(row.sameExitPeers);
      for (const other of list) {
        if (other.key !== row.key) peers.add(other.displayName);
      }
      row.sameExitPeers = [...peers];
    }
  }
  for (const row of rows) {
    if (row.sameExitPeers.length === 0) continue;
    if (row.risks.some((r) => r.code === "same_exit")) continue;
    row.risks.push({
      code: "same_exit",
      severity: "high",
      label: `同出口 ${row.sameExitPeers.length} 个账号`,
      detail: row.sameExitPeers.join("、"),
      fix: "settings",
    });
    row.riskScore = baseRiskScore(row.risks);
    row.tier = tierForRow(row.loggedIn, row.risks, row.riskScore);
  }

  const tierRank: Record<MatrixTier, number> = { risk: 0, offline: 1, watch: 2, ok: 3 };
  return rows.sort((a, b) => {
    if (tierRank[a.tier] !== tierRank[b.tier]) return tierRank[a.tier] - tierRank[b.tier];
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    return a.displayName.localeCompare(b.displayName, "zh-CN");
  });
}

export function summarizeMatrixRows(rows: MatrixAccountRow[]): MatrixSummary {
  const fp = new Set<string>();
  let ok = 0;
  let watch = 0;
  let risk = 0;
  let offline = 0;
  let driftCount = 0;
  let unverifiedCount = 0;
  let webRtcOffCount = 0;
  let quotaLimited = 0;
  for (const row of rows) {
    if (row.tier === "ok") ok++;
    else if (row.tier === "risk") risk++;
    else if (row.tier === "watch") watch++;
    else offline++;
    fp.add(row.fingerprintSeed);
    if (row.risks.some((r) => r.code === "timezone_drift" || r.code === "locale_drift")) driftCount++;
    if (row.risks.some((r) => r.code === "unverified_exit" || r.code === "stale_exit")) unverifiedCount++;
    if (row.risks.some((r) => r.code === "webrtc_off")) webRtcOffCount++;
    if (row.quotaRemainingPct !== null && row.quotaRemainingPct <= 0) quotaLimited++;
  }
  // 同出口分组：并查集统计连通组
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let cur = x;
    while (parent.has(cur) && parent.get(cur) !== cur) cur = parent.get(cur)!;
    return cur;
  };
  const union = (a: string, b: string) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(rb, ra);
  };
  for (const row of rows) {
    if (row.sameExitPeers.length === 0) continue;
    parent.set(row.key, find(row.key));
    for (const peer of row.sameExitPeers) {
      const other = rows.find((r) => r.displayName === peer);
      if (other) {
        parent.set(other.key, find(other.key));
        union(row.key, other.key);
      }
    }
  }
  const roots = new Set<string>();
  let sameExitAccounts = 0;
  for (const row of rows) {
    if (row.sameExitPeers.length === 0) continue;
    sameExitAccounts++;
    roots.add(find(row.key));
  }
  return {
    total: rows.length,
    ok,
    watch,
    risk,
    offline,
    needingAttention: risk + offline + watch,
    sameExitGroups: roots.size,
    sameExitAccounts,
    driftCount,
    unverifiedCount,
    webRtcOffCount,
    fingerprintDistinct: fp.size,
    quotaLimited,
  };
}

const DRIFT_CODES = new Set([
  "timezone_drift",
  "locale_drift",
  "unverified_exit",
  "stale_exit",
]);

export function filterMatrixRows(
  rows: MatrixAccountRow[],
  filter: MatrixFilter,
  query = ""
): MatrixAccountRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((row) => {
    if (filter === "risk" && row.tier !== "risk") return false;
    if (filter === "watch" && row.tier !== "watch") return false;
    if (filter === "offline" && row.loggedIn) return false;
    if (filter === "drift" && !row.risks.some((r) => DRIFT_CODES.has(r.code))) return false;
    if (!q) return true;
    const hay = [
      row.displayName,
      row.alias,
      row.providerName,
      row.routeLabel,
      row.exitIp ?? "",
      row.exitRegion ?? "",
      row.timezone ?? "",
      row.locale ?? "",
      row.fingerprintSeed,
      ...row.tags,
      ...row.risks.map((r) => r.label),
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

export function matrixFilterCounts(rows: MatrixAccountRow[]): Record<MatrixFilter, number> {
  return {
    all: rows.length,
    risk: rows.filter((r) => r.tier === "risk").length,
    watch: rows.filter((r) => r.tier === "watch").length,
    offline: rows.filter((r) => !r.loggedIn).length,
    drift: rows.filter((r) => r.risks.some((rk) => DRIFT_CODES.has(rk.code))).length,
  };
}

export function matrixFilters(): ReadonlyArray<{ id: MatrixFilter; label: string }> {
  return [
    { id: "all", label: "全部" },
    { id: "risk", label: "高风险" },
    { id: "drift", label: "待体检" },
    { id: "watch", label: "需观察" },
    { id: "offline", label: "离线" },
  ];
}
