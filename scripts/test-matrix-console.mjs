// Run with node scripts/test-matrix-console.mjs. Synthetic fixtures only.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { build } from "vite";

async function loadModule(entry) {
  const [bundle] = await build({
    configFile: false,
    logLevel: "error",
    build: {
      write: false,
      lib: { entry, formats: ["es"] },
      rollupOptions: { output: { inlineDynamicImports: true } },
    },
  });
  const source = Buffer.from(bundle.output[0].code).toString("base64");
  return import(`data:text/javascript;base64,${source}`);
}

globalThis.document = { documentElement: {} };
const mtx = await loadModule("src/utils/matrixConsole.ts");

// 1. FNV-1a 64-bit 与 Rust 同口径；seed = maam-fp-v1:{uuid}:{nonce}
assert.equal(mtx.fnv1a64("hello"), 0xa430d84680aabd0bn);
const seed0 = mtx.fingerprintSeedFor("11111111-2222-4333-8444-555555555555", 0);
const seed1 = mtx.fingerprintSeedFor("11111111-2222-4333-8444-555555555555", 1);
assert.match(seed0, /^[0-9a-f]{16}$/);
assert.notEqual(seed0, seed1, "reset nonce changes the fingerprint seed");
assert.equal(seed0, mtx.fingerprintSeedFor("11111111-2222-4333-8444-555555555555", 0), "seed is deterministic");
assert.equal(mtx.fingerprintSeedFor("11111111-2222-4333-8444-555555555555", 0), mtx.fnv1a64("maam-fp-v1:11111111-2222-4333-8444-555555555555:0").toString(16).padStart(16, "0"));
const seedA1 = mtx.fingerprintSeedFor("a1", 0);
const hue = mtx.fingerprintHueFor(seed0);
assert.ok(hue >= 0 && hue < 360);
assert.equal(hue, mtx.fingerprintHueFor(seed0), "hue is stable for the same seed");

// 2. 地区对齐映射
assert.deepEqual(mtx.alignmentForRegion("HK · Hong Kong"), ["Asia/Hong_Kong", "zh-HK"]);
assert.deepEqual(mtx.alignmentForRegion("JP · Tokyo"), ["Asia/Tokyo", "ja-JP"]);
assert.deepEqual(mtx.alignmentForRegion("United States"), ["America/Los_Angeles", "en-US"]);
assert.deepEqual(mtx.alignmentForRegion("SG"), ["Asia/Singapore", "en-SG"]);
assert.equal(mtx.alignmentForRegion("Unknownland"), null);
assert.equal(mtx.alignmentForRegion(null), null);

// 3. 矩阵行构建：风险分诊 / 同出口冲突 / 离线 / 额度 / 指纹
const now = Date.now();
const baseAcc = {
  autoAlias: false, proxyViaRelay: false, proxyPoolId: null, proxyPoolNodeId: null,
  timezone: "Asia/Hong_Kong", locale: "zh-HK", avatarUrl: null, createdAtMs: 1,
  authState: "authenticated", keepReady: false, lightweight_chat: false,
  webrtcGuard: true, proxyBlockIpv6: true, proxyDnsRemote: true, proxyAutoAlign: false,
  fingerprintResetNonce: 0, tags: [], color: null, exitCheckedAtMs: now - 60_000,
};
const accounts = [
  {
    ...baseAcc, providerId: "cue", uuid: "a0", alias: "干净直连号", proxyMode: "manual",
    proxyUrl: "http://127.0.0.1:7890",
    exitIp: "198.51.100.77", exitRegion: "HK · Hong Kong", exitLatencyMs: 35, exitProtocol: "http",
    quotaDetail: { planLabel: "周额度", planValue: "已用 20%", planUsedPercent: 20, planSubtext: "3 天后重置" },
  },
  {
    ...baseAcc, providerId: "muse", uuid: "a1", alias: "香港主号", proxyMode: "pool",
    proxyPoolId: "pool-a", proxyPoolNodeId: "node-1",
    exitIp: "203.0.113.10", exitRegion: "HK · Hong Kong", exitLatencyMs: 42, exitProtocol: "http",
    quotaDetail: { planLabel: "周额度", planValue: "已用 20%", planUsedPercent: 20, planSubtext: "3 天后重置" },
  },
  {
    ...baseAcc, providerId: "muse", uuid: "a2", alias: "日本漂移号", proxyMode: "manual",
    proxyUrl: "socks5://user:pw@198.51.100.20:1080",
    exitIp: "203.0.113.10", exitRegion: "JP · Tokyo", exitLatencyMs: 88, exitProtocol: "socks5",
    timezone: "UTC", locale: "en-US", webrtcGuard: false, proxyBlockIpv6: false, proxyDnsRemote: false,
    quotaDetail: { planLabel: "周额度", planValue: "已用 100%", planUsedPercent: 100, planSubtext: "明天重置" },
  },
  {
    ...baseAcc, providerId: "hark", uuid: "a3", alias: "离线号", proxyMode: "system",
    authState: "logged_out", exitIp: null, exitRegion: null, exitCheckedAtMs: null,
    timezone: null, locale: null,
  },
  {
    ...baseAcc, providerId: "cue", uuid: "a4", alias: "直连观察号", proxyMode: "system",
    exitIp: "198.51.100.5", exitRegion: "SG · Singapore", exitCheckedAtMs: now - 8 * 3600_000,
    timezone: "Asia/Singapore", locale: "en-SG",
    quotaDetail: { planLabel: "周额度", planValue: "已用 90%", planUsedPercent: 90, planSubtext: null },
  },
];
const state = {
  platform: "macos",
  accounts,
  providers: [
    { id: "muse", shortName: "Muse", name: "Muse", enabled: true },
    { id: "hark", shortName: "Hark", name: "Hark", enabled: true },
    { id: "cue", shortName: "Cue", name: "Cue", enabled: true },
  ],
  proxyPools: [
    { id: "pool-a", name: "池 A 香港", proxies: ["http://127.0.0.1:8080"], subscriptionNodes: [{ id: "node-1", name: "HK-01", enabled: true, unsupported: null }], timezone: "Asia/Hong_Kong", bypassTun: false, dynamicRotating: false, ipv6Enabled: false },
  ],
  activeRoutes: [],
  settings: {},
};
const rows = mtx.buildMatrixRows(state, now);
assert.equal(rows.length, 5);
const byUuid = Object.fromEntries(rows.map((r) => [r.uuid, r]));
assert.equal(byUuid.a0.tier, "ok");
assert.equal(byUuid.a0.risks.length, 0);
assert.equal(byUuid.a0.routeLabel.includes("127.0.0.1:7890"), true);
assert.equal(byUuid.a0.exitRegionShort, "香港");
assert.equal(byUuid.a0.quotaRemainingPct, 80);
assert.equal(byUuid.a1.tier, "risk", "shared exit escalates both accounts");
assert.ok(byUuid.a1.risks.some((r) => r.code === "same_exit"));
assert.equal(byUuid.a1.routeLabel, "池 A 香港 · HK-01");
assert.equal(byUuid.a1.exitRegionShort, "香港");
assert.equal(byUuid.a1.fingerprintSeed, seedA1);
assert.equal(byUuid.a1.quotaRemainingPct, 80);
assert.deepEqual(byUuid.a1.sameExitPeers, ["日本漂移号"]);

assert.equal(byUuid.a2.tier, "risk");
assert.ok(byUuid.a2.risks.some((r) => r.code === "same_exit"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "webrtc_off"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "ipv6_unprotected"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "dns_local"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "timezone_drift"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "locale_drift"));
assert.ok(byUuid.a2.risks.some((r) => r.code === "quota_limited"));
assert.equal(byUuid.a2.routeLabel.includes("pw"), false, "proxy credentials never appear in route labels");
assert.ok(byUuid.a2.sameExitPeers.includes("香港主号"));

assert.equal(byUuid.a3.tier, "offline");
assert.ok(byUuid.a3.risks.some((r) => r.code === "logged_out"));
assert.equal(byUuid.a4.tier, "watch");
assert.ok(byUuid.a4.risks.some((r) => r.code === "direct_exit"));
assert.ok(byUuid.a4.risks.some((r) => r.code === "quota_low"));

const summary = mtx.summarizeMatrixRows(rows);
assert.equal(summary.total, 5);
assert.equal(summary.ok, 1);
assert.equal(summary.risk, 2);
assert.equal(summary.offline, 1);
assert.equal(summary.watch, 1);
assert.equal(summary.sameExitGroups, 1);
assert.equal(summary.sameExitAccounts, 2);
assert.equal(summary.driftCount, 1, "drift filter counts rows with timezone/locale drift");
assert.equal(summary.webRtcOffCount, 1);
assert.equal(summary.quotaLimited, 1);
assert.equal(summary.fingerprintDistinct, 5);

// 4. 筛选 / 搜索
assert.equal(mtx.filterMatrixRows(rows, "risk").length, 2);
assert.equal(mtx.filterMatrixRows(rows, "offline").length, 1);
assert.equal(mtx.filterMatrixRows(rows, "drift").length, 1);
assert.equal(mtx.filterMatrixRows(rows, "watch").length, 1);
assert.equal(mtx.filterMatrixRows(rows, "all", "香港主号").length, 1);
assert.equal(mtx.filterMatrixRows(rows, "all", "203.0.113.10").length, 2);
assert.equal(mtx.filterMatrixRows(rows, "all", "HTTP").length, 1, "search matches sanitized route labels");
assert.equal(mtx.filterMatrixRows(rows, "risk", "不存在").length, 0);
assert.deepEqual(
  mtx.matrixFilters().map((f) => f.id),
  ["all", "risk", "drift", "watch", "offline"]
);
assert.equal(mtx.matrixFilterCounts(rows).all, 5);

// 5. 同线路冲突（无出口缓存时按固定线路聚合；动态 auto 不误报）
const poolTemplate = accounts.find((a) => a.uuid === "a1");
const routeState = {
  ...state,
  accounts: [
    { ...poolTemplate, uuid: "b1", alias: "同线 A", exitIp: null, exitRegion: null, exitCheckedAtMs: null },
    { ...poolTemplate, uuid: "b2", alias: "同线 B", exitIp: null, exitRegion: null, exitCheckedAtMs: null },
  ],
};
const routeRows = mtx.buildMatrixRows(routeState, now);
assert.deepEqual(routeRows.find((r) => r.uuid === "b1").sameExitPeers, ["同线 B"]);
assert.ok(routeRows.find((r) => r.uuid === "b1").risks.some((r) => r.code === "same_exit"));
const autoState = {
  ...state,
  accounts: [
    { ...poolTemplate, uuid: "c1", alias: "自动 A", proxyPoolNodeId: "", exitIp: null, exitRegion: null, exitCheckedAtMs: null },
    { ...poolTemplate, uuid: "c2", alias: "自动 B", proxyPoolNodeId: "", exitIp: null, exitRegion: null, exitCheckedAtMs: null },
  ],
};
const autoRows = mtx.buildMatrixRows(autoState, now);
assert.equal(autoRows.find((r) => r.uuid === "c1").sameExitPeers.length, 0, "auto pools hash per account");

// 6. 渲染器：统计 / 卡片 / 筛选 / 搜索 / 扫描进度 / XSS 转义
const view = await loadModule("src/views/matrixConsole.ts");
const evilState = {
  ...state,
  accounts: [
    ...accounts.filter((a) => a.uuid !== "a2"),
    { ...accounts.find((a) => a.uuid === "a2"), alias: '<img src=x onerror=alert(1)>' },
  ],
};
const html = view.renderMatrixConsoleHtml(
  evilState,
  { kind: "matrix", filter: "all", query: "" },
  "modal-overlay"
);
assert.ok(html.includes("账号矩阵运营台"));
assert.ok(html.includes("出口冲突与防关联雷达"));
assert.ok(html.includes("一键体检") && html.includes("一键对齐环境"));
assert.ok(html.includes('data-matrix-filter="all"') && html.includes('data-matrix-filter="drift"'));
assert.ok(html.includes('id="matrix-search-input"'));
assert.ok(html.includes("data-matrix-open-settings="));
assert.ok(html.includes("data-matrix-select-account="));
assert.ok(html.includes("data-matrix-scan-account="));
assert.ok(html.includes("data-matrix-align-account="));
assert.ok(html.includes("稳定指纹"));
assert.ok(html.includes(seedA1.slice(0, 8)), "fingerprint seed rendered from deterministic derivation");
assert.ok(html.includes("同出口 1 个账号") || html.includes("同出口"));
assert.ok(!html.includes("<img src=x onerror"));
assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
const scanningHtml = view.renderMatrixConsoleHtml(
  evilState,
  { kind: "matrix", filter: "risk", query: "", scanning: true, scanningDone: 1, scanningTotal: 2, scanningKey: "muse:a2" },
  "modal-overlay"
);
assert.ok(scanningHtml.includes("正在体检 1/2 个账号…"));
assert.ok(scanningHtml.includes("mtx-progress-track"));
assert.match(scanningHtml, /id="matrix-rescan-all-btn"[^>]*disabled/);
assert.ok(scanningHtml.includes("is-scanning"));
const emptyHtml = view.renderMatrixConsoleHtml(
  evilState,
  { kind: "matrix", filter: "all", query: "no-such-account-xyz" },
  "modal-overlay"
);
assert.ok(emptyHtml.includes("没有匹配「no-such-account-xyz」的账号"));
assert.ok(emptyHtml.includes("查看全部账号"));

// 7. 侧栏矩阵入口与徽标；main.ts 接线；CSS 作用域
const sidebar = await loadModule("src/views/almaSidebar.ts");
const railBase = sidebar.renderAlmaSidebar({
  state: { accounts: [], providers: [], groupChats: [], platform: "macos", settings: {} },
  themeMode: "light", themeLabelText: "Light", themeIconSvg: "", hasUpdate: false,
});
assert.ok(railBase.includes('id="alma-matrix-btn"'));
assert.equal(railBase.match(/data-desktop-tab="/g)?.length, 4);
assert.ok(!railBase.includes("alma-matrix-badge"));
const railRisk = sidebar.renderAlmaSidebar({
  state: { accounts: [], providers: [], groupChats: [], platform: "macos", settings: {} },
  themeMode: "light", themeLabelText: "Light", themeIconSvg: "", hasUpdate: false, matrixRiskCount: 3,
});
assert.ok(railRisk.includes("alma-matrix-badge") && railRisk.includes(">3<"));

const mainSource = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
for (const needle of [
  "renderMatrixConsoleHtml(",
  'kind: "matrix"',
  "matrixScanAccounts(",
  "matrixAlignAccounts(",
  'id="alma-matrix-strip"',
  "detect_account_environment",
  "apply_account_environment_alignment",
]) {
  assert.ok(mainSource.includes(needle), `main.ts must wire ${needle}`);
}
const css = readFileSync(new URL("../src/styles/matrix-console.css", import.meta.url), "utf8");
assert.ok(css.includes(".mtx-console") && css.includes(".mtx-card") && css.includes("@media (max-width: 860px)"));
assert.ok(!css.includes("@layer mm-guard"));
// 8. 内联主舞台 / 环境舱 / 启动器网格
const embeddedHtml = view.renderMatrixConsoleHtml(
  evilState,
  { kind: "matrix", filter: "all", query: "" },
  "inline-modal",
  { embedded: true }
);
assert.ok(embeddedHtml.includes("mtx-console-embedded"));
assert.ok(!embeddedHtml.includes("mtx-overlay"), "embedded matrix stage must not render a modal backdrop");
assert.ok(embeddedHtml.includes("进入会话"));
const cockpitHtml = view.renderAccountCockpitHtml(evilState, evilState.accounts.find((a) => a.uuid === "a2"));
assert.ok(cockpitHtml.includes("ENV COCKPIT"));
assert.ok(cockpitHtml.includes("稳定指纹"));
assert.ok(cockpitHtml.includes('data-cockpit-action="scan"'));
assert.ok(cockpitHtml.includes('data-cockpit-action="align"'));
assert.ok(cockpitHtml.includes('data-cockpit-action="settings"'));
assert.ok(cockpitHtml.includes("&lt;img src=x onerror=alert(1)&gt;"), "cockpit escapes account alias");
assert.ok(!cockpitHtml.includes("<img src=x onerror"));
const railActive = sidebar.renderAlmaSidebar({
  state: { accounts: [], providers: [], groupChats: [], platform: "macos", settings: {} },
  themeMode: "light", themeLabelText: "Light", themeIconSvg: "", hasUpdate: false, matrixActive: true,
});
assert.ok(railActive.includes("is-matrix-deck"));
assert.ok(railActive.includes("alma-matrix-tool active"));
for (const needle of [
  'let desktopStageDeck: "matrix" | "session" = "matrix";',
  'renderMatrixConsoleHtml(state, matrixDeckState, "inline-modal", { embedded: true })',
  "renderAccountCockpitHtml(state, acc)",
  'id="stage-matrix-btn"',
  'alma-account-tile',
  'alma-account-deck',
  "data-cockpit-action",
]) {
  assert.ok(mainSource.includes(needle), `main.ts must wire layout deck: ${needle}`);
}
assert.ok(css.includes(".wx-stage.wx-stage-matrix") && css.includes(".mtx-console-embedded"));
assert.ok(css.includes(".alma-account-tile") && css.includes(".alma-sb-list.alma-account-deck"));
assert.ok(css.includes(".wx-cockpit"));

const stylesEntry = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
assert.ok(stylesEntry.includes('@import "./styles/matrix-console.css";'));
const poolsSource = readFileSync(new URL("../src/views/poolsPanel.ts", import.meta.url), "utf8");
assert.ok(poolsSource.includes('id="pools-topology"') && poolsSource.includes("data-topo-open-pool="), "pools page renders route fabric topology");
assert.ok(poolsSource.includes("pool-topo") && mainSource.includes("data-topo-open-pool"), "topology pool nodes open pool editor");

console.log("Matrix console risk triage, exit-conflict radar, fingerprint emblem, bulk actions and renderer checks passed.");
