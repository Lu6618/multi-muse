import { escapeHtml, t, tHtml } from "../i18n";
import type { ModalMode } from "../state/uiTypes";
import type { AccountRecord, ManagerSnapshot } from "../types";
import {
  buildMatrixRows,
  matrixFilterCounts,
  matrixFilters,
  summarizeMatrixRows,
  filterMatrixRows,
  type MatrixAccountRow,
  type MatrixFilter,
  type MatrixRisk,
  type MatrixTier,
} from "../utils/matrixConsole";
import { regionCode } from "../utils/accountEnvironment";

export type MatrixModal = Extract<ModalMode, { kind: "matrix" }>;

const ICON_RADAR = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 12 19 5"/><circle cx="12" cy="12" r="4"/><circle cx="12" cy="12" r="0.6" fill="currentColor"/></svg>`;
const ICON_SPARK = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v4M12 17v4M3 12h4M17 12h4M6.3 6.3l2.8 2.8M14.9 14.9l2.8 2.8M17.7 6.3l-2.8 2.8M9.1 14.9l-2.8 2.8"/></svg>`;
const ICON_ALIGN = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h10M4 12h16M4 17h7"/><path d="m17 4 2 2-2 2M19 15l2 2-2 2"/></svg>`;
const ICON_CLOSE = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;
const ICON_GEAR = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>`;
const ICON_ENTER = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>`;
const ICON_FP = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`;
const ICON_GLOBE_SM = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg>`;

function tierLabel(tier: MatrixTier): string {
  switch (tier) {
    case "risk":
      return "高风险";
    case "watch":
      return "需观察";
    case "offline":
      return "离线";
    default:
      return "正常";
  }
}

function formatAge(checkedAtMs: number | null, now: number): string {
  if (!checkedAtMs) return "未检测";
  const diff = Math.max(0, now - checkedAtMs);
  if (diff < 60_000) return "刚刚";
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`;
  return `${Math.floor(diff / 86_400_000)} 天前`;
}

function severityRank(r: MatrixRisk): number {
  return r.severity === "high" ? 0 : r.severity === "medium" ? 1 : 2;
}

function renderRiskChips(risks: MatrixRisk[]): string {
  if (risks.length === 0) {
    return `<span class="mtx-risk-chip is-ok"><i aria-hidden="true"></i>${tHtml("环境与线路正常")}</span>`;
  }
  return [...risks]
    .sort((a, b) => severityRank(a) - severityRank(b))
    .map(
      (r) =>
        `<span class="mtx-risk-chip is-${r.severity}" title="${escapeHtml(r.detail ?? r.label)}"><i aria-hidden="true"></i>${escapeHtml(t(r.label))}</span>`
    )
    .join("");
}

function renderQuota(row: MatrixAccountRow): string {
  if (row.quotaRemainingPct === null) {
    return `<span class="mtx-metric-empty">${tHtml("未获取额度")}</span>`;
  }
  const pct = Math.max(0, Math.min(100, row.quotaRemainingPct));
  return `
    <div class="mtx-quota ${row.quotaTone}">
      <div class="mtx-quota-track"><span style="width:${pct}%"></span></div>
      <span class="mtx-quota-num">${escapeHtml(row.quotaLabel)}</span>
      ${row.quotaResetText ? `<span class="mtx-quota-reset">${escapeHtml(row.quotaResetText)}</span>` : ""}
    </div>
  `;
}

function renderCard(row: MatrixAccountRow, modal: MatrixModal, now: number): string {
  const busy = Boolean(modal.scanning || modal.aligning);
  const rowScanning = Boolean(modal.scanningKey === row.key);
  const canAlign = row.risks.some((r) => r.fix === "align");
  const accent = row.color ?? `hsl(${row.fingerprintHue} 58% 52%)`;
  const regionCodeStr = (regionCode(row.exitRegion) ?? "").toLowerCase();
  const protocol = row.protocol ? row.protocol.toUpperCase() : "—";
  const latency = row.latencyMs !== null ? `${row.latencyMs}ms` : "—";
  const checkedAge = formatAge(row.checkedAtMs, now);
  const stale = row.exitStale && row.proxyMode !== "system";
  const drift = !row.timezoneAligned || !row.localeAligned;
  const showScore = row.tier === "risk" || row.tier === "watch" || row.tier === "ok";
  const pid = escapeHtml(row.providerId);
  const uuid = escapeHtml(row.uuid);
  return `
    <article class="mtx-card tier-${row.tier}${row.sameExitPeers.length > 0 ? " has-conflict" : ""}${rowScanning ? " is-scanning" : ""}" data-matrix-card="${escapeHtml(row.key)}" style="--mtx-accent:${escapeHtml(accent)};--mtx-fp-hue:${row.fingerprintHue}">
      <div class="mtx-card-accent" aria-hidden="true"></div>
      <header class="mtx-card-head">
        <div class="mtx-fp-emblem" title="${tHtml("稳定指纹 seed：{0}（由账号 UUID + 重置计数确定性派生）", row.fingerprintSeed)}">
          <svg viewBox="0 0 48 48" class="mtx-fp-ring" aria-hidden="true">
            <circle cx="24" cy="24" r="21" class="mtx-fp-ring-bg"/>
            <circle cx="24" cy="24" r="21" class="mtx-fp-ring-arc" stroke-dasharray="${18 + (row.fingerprintHue % 30)} 120" transform="rotate(${row.fingerprintHue % 360} 24 24)"/>
            <circle cx="24" cy="24" r="14" class="mtx-fp-ring-inner"/>
          </svg>
          <span class="mtx-fp-emblem-glyph">${ICON_FP}</span>
        </div>
        <div class="mtx-card-identity">
          <div class="mtx-card-title-row">
            <span class="mtx-card-name" title="${escapeHtml(row.displayName)}">${escapeHtml(row.displayName)}</span>
            <span class="mtx-tier-pill tier-${row.tier}">${escapeHtml(t(tierLabel(row.tier)))}</span>
          </div>
          <div class="mtx-card-sub">
            <span class="mtx-provider-tag">${escapeHtml(row.providerName)}</span>
            <span class="mtx-mode-tag mode-${row.proxyMode}">${escapeHtml(t(row.proxyModeLabel))}</span>
            ${row.keepReady ? `<span class="mtx-soft-tag">${tHtml("保活")}</span>` : ""}
            ${row.tags.slice(0, 3).map((tg) => `<span class="mtx-tag">${escapeHtml(tg)}</span>`).join("")}
          </div>
          <div class="mtx-route-line" title="${escapeHtml(row.routeLabel)}">
            <span class="mtx-route-dot proxy-${row.proxyMode}"></span>
            <span class="mtx-route-text">${escapeHtml(row.routeLabel)}</span>
            <span class="mtx-route-detail">${escapeHtml(t(row.routeDetail))}</span>
          </div>
        </div>
      </header>

      <div class="mtx-score-row">
        <div class="mtx-risk-meter" title="${tHtml("风险评分 {0}/100", row.riskScore)}">
          <span class="mtx-risk-meter-fill" style="width:${Math.max(4, row.riskScore)}%"></span>
        </div>
        <span class="mtx-score-num">${showScore ? `${row.riskScore}` : "—"}<small>/100</small></span>
      </div>

      <div class="mtx-metrics">
        <div class="mtx-metric mtx-metric-exit">
          <div class="mtx-metric-head">
            <span class="mtx-metric-ico">${ICON_GLOBE_SM}</span>
            <span>${tHtml("出口")}</span>
            ${row.exitRegionShort ? `<span class="mtx-region-pill${regionCodeStr ? ` region-${regionCodeStr}` : ""}">${escapeHtml(row.exitRegionShort)}</span>` : ""}
          </div>
          <div class="mtx-metric-value ${stale ? "is-stale" : ""}">
            ${row.exitIp ? `<span class="mtx-mono">${escapeHtml(row.exitIp)}</span>` : `<span class="mtx-metric-empty">${tHtml("未验证")}</span>`}
          </div>
          <div class="mtx-metric-foot">
            <span>${escapeHtml(protocol)}</span>
            <span>${escapeHtml(latency)}</span>
            <span class="${stale ? "is-warn" : ""}">${escapeHtml(checkedAge)}</span>
          </div>
        </div>

        <div class="mtx-metric mtx-metric-env">
          <div class="mtx-metric-head">
            <span class="mtx-metric-ico">${ICON_ALIGN}</span>
            <span>${tHtml("时区 / 语言")}</span>
            ${row.loggedIn && row.proxyMode !== "system"
              ? `<span class="mtx-align-pill ${drift ? "is-drift" : "is-ok"}">${drift ? tHtml("未对齐") : tHtml("已对齐")}</span>`
              : ""}
          </div>
          <div class="mtx-metric-value mtx-env-lines">
            <span class="mtx-mono" title="${escapeHtml(row.timezone ?? t("跟随系统"))}">${escapeHtml(row.timezone ?? t("跟随系统"))}</span>
            <span class="mtx-mono" title="${escapeHtml(row.locale ?? t("跟随系统"))}">${escapeHtml(row.locale ?? t("跟随系统"))}</span>
          </div>
          <div class="mtx-metric-foot">
            ${
              drift && (row.expectedTimezone || row.expectedLocale)
                ? `<span class="is-warn">${escapeHtml(t("建议 {0}", `${row.expectedTimezone ?? "—"} / ${row.expectedLocale ?? "—"}`))}</span>`
                : `<span>${row.autoAlign ? tHtml("随出口自动对齐") : tHtml("固定环境")}</span>`
            }
          </div>
        </div>

        <div class="mtx-metric mtx-metric-fp">
          <div class="mtx-metric-head">
            <span class="mtx-metric-ico">${ICON_FP}</span>
            <span>${tHtml("稳定指纹")}</span>
            <span class="mtx-fp-chip" title="${escapeHtml(row.fingerprintSeed)}">${escapeHtml(row.fingerprintShort)}</span>
          </div>
          <div class="mtx-metric-value mtx-mono">${escapeHtml(row.fingerprintSeed.slice(0, 8))}<span class="mtx-fp-seed-tail">${escapeHtml(row.fingerprintSeed.slice(8, 12))}</span></div>
          <div class="mtx-metric-foot">
            <span>${row.fingerprintResetNonce === 0 ? tHtml("初始派生") : tHtml("已重置 ×{0}", row.fingerprintResetNonce)}</span>
            <span>${tHtml("跨重启稳定")}</span>
          </div>
        </div>

        <div class="mtx-metric mtx-metric-quota">
          <div class="mtx-metric-head">
            <span class="mtx-metric-ico">${ICON_SPARK}</span>
            <span>${tHtml("额度")}</span>
          </div>
          <div class="mtx-metric-value">${renderQuota(row)}</div>
          <div class="mtx-metric-foot">
            <span>${row.webrtcGuard ? tHtml("WebRTC 防护中") : tHtml("WebRTC 未防护")}</span>
            <span>${row.blockIpv6 ? tHtml("IPv6 关闭") : tHtml("IPv6 开启")}</span>
          </div>
        </div>
      </div>

      <div class="mtx-risk-list">${renderRiskChips(row.risks)}</div>

      <footer class="mtx-card-actions">
        <button class="mtx-action-btn" data-matrix-scan-account="${pid}|${uuid}" type="button" ${busy ? "disabled" : ""} title="${tHtml("重新检测该账号出口与环境")}">${rowScanning ? tHtml("体检中…") : `${ICON_RADAR}${tHtml("复检")}`}</button>
        ${
          canAlign
            ? `<button class="mtx-action-btn is-accent" data-matrix-align-account="${pid}|${uuid}" type="button" ${busy ? "disabled" : ""} title="${tHtml("按出口地区对齐时区与语言")}">${ICON_ALIGN}${tHtml("对齐环境")}</button>`
            : ""
        }
        <span class="mtx-action-spacer"></span>
        <button class="mtx-action-btn" data-matrix-open-settings="${pid}|${uuid}" type="button" ${busy ? "disabled" : ""} title="${tHtml("打开账号设置")}">${ICON_GEAR}${tHtml("设置")}</button>
        <button class="mtx-action-btn is-primary" data-matrix-select-account="${pid}|${uuid}" type="button" ${busy ? "disabled" : ""} title="${tHtml("进入该账号会话")}">${tHtml("进入")} ${ICON_ENTER}</button>
      </footer>
      ${rowScanning ? `<div class="mtx-card-scanline" aria-hidden="true"></div>` : ""}
    </article>
  `;
}

/**
 * 账号矩阵运营台：一屏看全部账号的出口 / 时区 / 指纹 / 额度 / 风险，
 * 支持一键体检、一键对齐、同出口冲突雷达与单卡直达设置。
 */
export function renderMatrixConsoleHtml(
  state: ManagerSnapshot,
  modal: MatrixModal,
  overlayClass: string,
  opts: { embedded?: boolean } = {}
): string {
  const now = Date.now();
  const rows = buildMatrixRows(state);
  const summary = summarizeMatrixRows(rows);
  const filter = modal.filter ?? "all";
  const query = modal.query ?? "";
  const visible = filterMatrixRows(rows, filter, query);
  const counts = matrixFilterCounts(rows);
  const scanning = Boolean(modal.scanning);
  const aligning = Boolean(modal.aligning);
  const busy = scanning || aligning;
  const progressTotal = scanning ? modal.scanningTotal ?? 0 : aligning ? modal.aligningTotal ?? 0 : 0;
  const progressDone = scanning ? modal.scanningDone ?? 0 : aligning ? modal.aligningDone ?? 0 : 0;
  const progressLabel = scanning
    ? t("正在体检 {0}/{1} 个账号…", progressDone, progressTotal)
    : t("正在对齐 {0}/{1} 个账号环境…", progressDone, progressTotal);
  const pct = progressTotal > 0 ? Math.min(100, Math.round((progressDone / progressTotal) * 100)) : 0;
  const hasDrift = summary.driftCount > 0;
  const filters = matrixFilters();

  const statCards = [
    { label: "账号总数", value: summary.total, sub: `${summary.fingerprintDistinct} 个独立指纹`, tone: "neutral" },
    { label: "环境正常", value: summary.ok, sub: "出口 / 时区 / 防护就绪", tone: "ok" },
    { label: "需处理", value: summary.risk + summary.offline, sub: `${summary.risk} 高风险 · ${summary.offline} 离线`, tone: "risk" },
    { label: "同等出口冲突", value: summary.sameExitAccounts, sub: `${summary.sameExitGroups} 组账号共用出口`, tone: summary.sameExitAccounts > 0 ? "warn" : "neutral" },
  ];

  const radarChips = [
    { label: "同出口冲突", value: summary.sameExitGroups, unit: "组", tone: summary.sameExitGroups > 0 ? "risk" : "ok" },
    { label: "环境漂移", value: summary.driftCount, unit: "账号", tone: summary.driftCount > 0 ? "warn" : "ok" },
    { label: "待复检出口", value: summary.unverifiedCount, unit: "账号", tone: summary.unverifiedCount > 0 ? "warn" : "ok" },
    { label: "WebRTC 未防护", value: summary.webRtcOffCount, unit: "账号", tone: summary.webRtcOffCount > 0 ? "risk" : "ok" },
    { label: "额度告急", value: summary.quotaLimited, unit: "账号", tone: summary.quotaLimited > 0 ? "warn" : "ok" },
  ];

  const cardsHtml = visible.length
    ? visible.map((row) => renderCard(row, modal, now)).join("")
    : `<div class="mtx-empty">
        <div class="mtx-empty-glyph">${ICON_RADAR}</div>
        <div class="mtx-empty-title">${query.trim() ? tHtml("没有匹配「{0}」的账号", query.trim()) : tHtml("当前筛选下没有账号")}</div>
        <button class="mtx-action-btn is-accent" data-matrix-filter="all" type="button">${tHtml("查看全部账号")}</button>
      </div>`;

  const embedded = Boolean(opts.embedded);
  const consoleMarkup = `
      <section class="mtx-console${embedded ? " mtx-console-embedded" : ""}" data-matrix-console="1"${embedded ? ` role="region"` : ""}>
        <header class="mtx-header" data-wx-drag="1">
          <div class="mtx-brand">
            <div class="mtx-brand-mark" aria-hidden="true">${ICON_RADAR}</div>
            <div class="mtx-brand-text">
              <div class="mtx-kicker">MULTI-MUSE · MATRIX CONSOLE</div>
              <h2 class="mtx-title">${tHtml("账号矩阵运营台")}</h2>
              <p class="mtx-subtitle">${tHtml("一屏看清每个账号的出口、环境、稳定指纹与额度风险；异常直接定位并治理。")}</p>
            </div>
          </div>
          <div class="mtx-header-actions">
            <button id="matrix-rescan-all-btn" class="mtx-btn primary" type="button" ${busy || summary.total === 0 ? "disabled" : ""}>
              ${ICON_RADAR}<span>${scanning ? tHtml("体检中 {0}/{1}…", progressDone, progressTotal) : tHtml("一键体检")}</span>
            </button>
            <button id="matrix-align-all-btn" class="mtx-btn accent" type="button" ${busy || !hasDrift ? "disabled" : ""} title="${hasDrift ? tHtml("为 {0} 个漂移账号按出口自动对齐时区与语言", summary.driftCount) : tHtml("没有需要对齐的账号")}">
              ${ICON_ALIGN}<span>${aligning ? tHtml("对齐中 {0}/{1}…", progressDone, progressTotal) : tHtml("一键对齐环境{0}", hasDrift ? ` (${summary.driftCount})` : "")}</span>
            </button>
            <button id="matrix-close-btn" class="mtx-btn ghost" type="button" title="${embedded ? tHtml("进入当前会话") : tHtml("返回当前会话")}">${embedded ? ICON_ENTER : ICON_CLOSE}<span>${embedded ? tHtml("进入会话") : tHtml("返回会话")}</span></button>
          </div>
        </header>

        <div class="mtx-stats">
          ${statCards
            .map(
              (s) => `
            <div class="mtx-stat tone-${s.tone}">
              <div class="mtx-stat-label">${escapeHtml(t(s.label))}</div>
              <div class="mtx-stat-value">${s.value}</div>
              <div class="mtx-stat-sub">${escapeHtml(s.sub)}</div>
            </div>`
            )
            .join("")}
        </div>

        <div class="mtx-radar">
          <div class="mtx-radar-label">${ICON_RADAR}<span>${tHtml("出口冲突与防关联雷达")}</span></div>
          <div class="mtx-radar-chips">
            ${radarChips
              .map(
                (c) =>
                  `<span class="mtx-radar-chip tone-${c.tone}"><i aria-hidden="true"></i>${escapeHtml(t(c.label))} <strong>${c.value}</strong><small>${escapeHtml(c.unit)}</small></span>`
              )
              .join("")}
            <span class="mtx-radar-chip tone-neutral"><i aria-hidden="true"></i>${tHtml("独立指纹派生")} <strong>${summary.fingerprintDistinct}</strong><small>${tHtml("份")}</small></span>
          </div>
        </div>

        <div class="mtx-toolbar">
          <div class="mtx-filters" role="tablist" aria-label="${tHtml("账号矩阵筛选")}">
            ${filters
              .map(
                (f) =>
                  `<button class="mtx-filter ${filter === f.id ? "active" : ""}" data-matrix-filter="${f.id}" type="button" role="tab" aria-selected="${filter === f.id}">${escapeHtml(t(f.label))}<span class="mtx-filter-count">${counts[f.id as MatrixFilter] ?? 0}</span></button>`
              )
              .join("")}
          </div>
          <div class="mtx-search-wrap">
            <input id="matrix-search-input" class="mtx-search" type="search" placeholder="${tHtml("搜索账号 / 出口 IP / 时区 / 指纹 / 标签…")}" value="${escapeHtml(query)}" autocomplete="off" spellcheck="false" />
          </div>
        </div>

        ${
          busy
            ? `<div class="mtx-progress" role="status" aria-live="polite">
                <div class="mtx-progress-label"><span>${escapeHtml(progressLabel)}</span><span>${pct}%</span></div>
                <div class="mtx-progress-track"><span style="width:${pct}%"></span></div>
              </div>`
            : ""
        }
        ${
          modal.error
            ? `<div id="matrix-error-box" class="update-error-box mtx-error" role="alert">${escapeHtml(modal.error)}</div>`
            : ""
        }
        ${
          modal.lastAction
            ? `<div class="mtx-toast" role="status">${escapeHtml(modal.lastAction)}</div>`
            : ""
        }

        <div class="mtx-scroll" data-matrix-scroll="1">
          <div class="mtx-grid">${cardsHtml}</div>
        </div>
      </section>
  `;
  if (embedded) return consoleMarkup;
  return `
    <div class="${overlayClass} mtx-overlay" role="dialog" aria-modal="true" aria-label="${tHtml("账号矩阵总览")}">
      ${consoleMarkup}
    </div>
  `;
}

/** 右侧常驻「环境舱」：账号会话页里直接看到出口 / 时区 / 稳定指纹 / 防护 / 风险，并一键体检或对齐。 */
export function renderAccountCockpitHtml(
  state: ManagerSnapshot,
  acc: AccountRecord
): string {
  const row = buildMatrixRows(state).find(
    (r) => r.providerId === acc.providerId && r.uuid === acc.uuid
  );
  if (!row) return "";
  const canAlign = row.risks.some((r) => r.fix === "align");
  const regionCls = (regionCode(row.exitRegion) ?? "").toLowerCase();
  const pid = escapeHtml(row.providerId);
  const uuid = escapeHtml(row.uuid);
  return `
    <section class="wx-cockpit" data-cockpit-key="${escapeHtml(row.key)}">
      <div class="wx-cockpit-head">
        <span class="wx-cockpit-kicker">ENV COCKPIT · ${escapeHtml(row.displayName)}</span>
        <span class="mtx-tier-pill tier-${row.tier}">${escapeHtml(t(tierLabel(row.tier)))}</span>
      </div>
      <div class="wx-cockpit-hero">
        <div class="mtx-fp-emblem" style="--mtx-fp-hue:${row.fingerprintHue}">
          <svg viewBox="0 0 48 48" class="mtx-fp-ring" aria-hidden="true">
            <circle cx="24" cy="24" r="21" class="mtx-fp-ring-bg"/>
            <circle cx="24" cy="24" r="21" class="mtx-fp-ring-arc" stroke-dasharray="${18 + (row.fingerprintHue % 30)} 120" transform="rotate(${row.fingerprintHue % 360} 24 24)"/>
            <circle cx="24" cy="24" r="14" class="mtx-fp-ring-inner"/>
          </svg>
          <span class="mtx-fp-emblem-glyph">${ICON_FP}</span>
        </div>
        <div class="wx-cockpit-id">
          <div class="wx-cockpit-route" title="${escapeHtml(row.routeLabel)}">
            <span class="mtx-route-dot proxy-${row.proxyMode}"></span>
            <span>${escapeHtml(row.routeLabel)}</span>
          </div>
          <div class="wx-cockpit-seed" title="${escapeHtml(row.fingerprintSeed)}">
            ${tHtml("稳定指纹")} <strong>${escapeHtml(row.fingerprintShort)}</strong> · ${row.fingerprintResetNonce === 0 ? tHtml("初始派生") : tHtml("已重置 ×{0}", row.fingerprintResetNonce)}
          </div>
        </div>
      </div>
      <div class="wx-cockpit-grid">
        <div class="wx-cockpit-cell">
          <span class="wx-cockpit-cell-label">${tHtml("出口")}</span>
          <strong>${row.exitRegionShort ? `<span class="mtx-region-pill${regionCls ? ` region-${regionCls}` : ""}">${escapeHtml(row.exitRegionShort)}</span>` : tHtml("未验证")}</strong>
          <small class="mtx-mono">${row.exitIp ? escapeHtml(row.exitIp) : tHtml("尚未实测")}${row.latencyMs !== null ? ` · ${row.latencyMs}ms` : ""}</small>
        </div>
        <div class="wx-cockpit-cell">
          <span class="wx-cockpit-cell-label">${tHtml("时区 / 语言")}</span>
          <strong class="${row.timezoneAligned && row.localeAligned ? "is-ok" : "is-warn"}">${row.timezoneAligned && row.localeAligned ? tHtml("已对齐") : tHtml("未对齐")}</strong>
          <small>${escapeHtml(row.timezone ?? t("跟随系统"))} · ${escapeHtml(row.locale ?? t("跟随系统"))}</small>
        </div>
      </div>
      <div class="wx-cockpit-guards">
        <span class="${row.webrtcGuard ? "is-on" : "is-off"}">WebRTC</span>
        <span class="${row.blockIpv6 ? "is-on" : "is-off"}">IPv6</span>
        <span class="${row.dnsRemote ? "is-on" : "is-off"}">DNS</span>
        ${row.quotaLabel ? `<span class="is-on">${tHtml("额度")} ${escapeHtml(row.quotaLabel)}</span>` : ""}
      </div>
      <div class="wx-cockpit-risks">${renderRiskChips(row.risks)}</div>
      <div class="wx-cockpit-actions">
        <button class="mtx-action-btn" data-cockpit-action="scan" data-provider-id="${pid}" data-cockpit-uuid="${uuid}" type="button">${ICON_RADAR}${tHtml("体检")}</button>
        ${canAlign ? `<button class="mtx-action-btn is-accent" data-cockpit-action="align" data-provider-id="${pid}" data-cockpit-uuid="${uuid}" type="button">${ICON_ALIGN}${tHtml("对齐环境")}</button>` : ""}
        <span class="mtx-action-spacer"></span>
        <button class="mtx-action-btn is-primary" data-cockpit-action="settings" data-provider-id="${pid}" data-cockpit-uuid="${uuid}" type="button">${ICON_GEAR}${tHtml("完整设置")}</button>
      </div>
    </section>
  `;
}

/** 弹窗关闭时用于恢复矩阵滚动位置。 */
export function matrixScrollTopFromDom(): number {
  if (typeof document === "undefined") return 0;
  return document.querySelector<HTMLElement>("[data-matrix-scroll]")?.scrollTop ?? 0;
}
