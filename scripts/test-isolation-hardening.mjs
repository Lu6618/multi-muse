// Run with node scripts/test-isolation-hardening.mjs. Only synthetic, in-memory fixtures; no browser or network required.
// 覆盖 Wave 1F1 / 2F2 的防封隔离加固：
//   utils/isolationAudit.ts（FNV-1a 64 位节点哈希 / 按时区推荐区域语言 / 同平台同出口冲突 / 同平台群聊并发检测 / XSS 转义）、
//   views/extraModals.ts（区域语言输入 + 同出口提示槽）、views/groupModals.ts（并发提示槽）、
//   views/workbenchUx.ts（抽屉「网络出口」隔离卡），以及 main.ts / alma-desktop.css / locales/en.ts 的集成接线断言。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "vite";

// i18n.ts 在模块加载时触碰 document.documentElement / localStorage（均有容错），给一个极简 document 桩即可。
globalThis.document = { documentElement: {}, activeElement: null };

const vite = await createServer({
  configFile: false,
  logLevel: "error",
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});
const i18n = await vite.ssrLoadModule("/src/i18n.ts");
const { english } = await vite.ssrLoadModule("/src/locales/en.ts");
const iso = await vite.ssrLoadModule("/src/utils/isolationAudit.ts");
const extraModals = await vite.ssrLoadModule("/src/views/extraModals.ts");
const groupModals = await vite.ssrLoadModule("/src/views/groupModals.ts");
const ux = await vite.ssrLoadModule("/src/views/workbenchUx.ts");
const helpers = await vite.ssrLoadModule("/src/utils/accountHelpers.ts");
const { localizeProviderShortName } = helpers;
const { extractComposerAtMentions, memberProviderTag } = await vite.ssrLoadModule("/src/utils/markdown.ts");
await i18n.ensureLanguageLoaded("en");
await vite.close();
i18n.setLanguage("zh-CN");

const mainSource = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
const cssSource = readFileSync(new URL("../src/styles/alma-desktop.css", import.meta.url), "utf8");

// ---------------------------------------------------------------------------
// 夹具：账号 / 代理池 / 快照
// ---------------------------------------------------------------------------
const acc = (overrides = {}) => ({
  providerId: "muse", uuid: "u-muse-a", alias: "Muse 主号", createdAtMs: 1, autoAlias: false,
  proxyUrl: null, proxyPoolId: null, proxyPoolNodeId: null, proxySessionNonce: null, timezone: null, locale: null,
  avatarUrl: null, quotaText: null, quotaPercent: null, quotaDetail: null, authState: "authenticated",
  cookieExpiresAtMs: null, cookieSessionOnly: true, ...overrides,
});
const node = (id, overrides = {}) => ({ id, name: id, protocol: "ss", server: "127.0.0.1", port: 443, outbound: null, enabled: true, unsupported: null, ...overrides });
const providers = [
  { id: "muse", name: "Muse", shortName: "Muse", enabled: true, statusText: "", entryUrl: "", homepageUrl: "", callbackOrigins: [], verifiedMethods: [] },
  { id: "hark", name: "Hark", shortName: "Hark", enabled: true, statusText: "", entryUrl: "", homepageUrl: "", callbackOrigins: [], verifiedMethods: [] },
  { id: "cue", name: "Cue", shortName: "Cue", enabled: true, statusText: "", entryUrl: "", homepageUrl: "", callbackOrigins: [], verifiedMethods: [] },
];
const makeState = (accounts = [], proxyPools = [], extra = {}) => ({
  platform: "macos", providers, accounts, proxyPools, groupChats: [], externalAgents: [], accountErrors: [], warmAccounts: [],
  settings: {}, activeAccount: null, switchingAccount: null, activeGroupId: null, ...extra,
});

// ---------------------------------------------------------------------------
// 1. fnv1a64 / hashPoolNodeIndex：标准 FNV-1a 64 位测试向量 + 独立实现交叉验证（对齐 Rust hash_pool_node_index）
// ---------------------------------------------------------------------------
{
  assert.equal(iso.fnv1a64(""), 0xcbf29ce484222325n, "empty string returns the FNV offset basis");
  assert.equal(iso.fnv1a64("a"), 0xaf63dc4c8601ec8cn);
  assert.equal(iso.fnv1a64("b"), 0xaf63df4c8601f1a5n);
  assert.equal(iso.fnv1a64("foobar"), 0x85944171f73967e8n);
  assert.equal(iso.fnv1a64(null), 0xcbf29ce484222325n, "null input is treated as empty");
  assert.equal(typeof iso.fnv1a64("x"), "bigint");
  // 独立参考实现（UTF-8 字节、wrapping mul 与 u64 掩码），逐字节对齐 Rust proxy_bridge::hash_pool_node_index。
  const ref = (s) => {
    let h = 14695981039346656037n;
    for (const b of Buffer.from(s ?? "", "utf8")) { h ^= BigInt(b); h = (h * 1099511628211n) & 0xffffffffffffffffn; }
    return h;
  };
  const samples = ["", "a", "foobar", "123e4567-e89b-12d3-a456-426614174000", "中文", "x".repeat(300), "混合-ASCII-🚀"];
  for (let i = 0; i < 64; i += 1) samples.push(`uuid-${i.toString(16)}-${"z".repeat(i % 17)}`);
  for (const s of samples) assert.equal(iso.fnv1a64(s), ref(s), `fnv1a64 must match the reference for ${JSON.stringify(s)}`);
  for (const s of samples) {
    for (const len of [1, 2, 3, 7, 16, 97]) {
      assert.equal(iso.hashPoolNodeIndex(s, len), Number(ref(s) % BigInt(len)), `index(${JSON.stringify(s)}, ${len}) must equal hash mod len`);
    }
  }
  assert.equal(iso.hashPoolNodeIndex("foobar", 7), 6);
  assert.equal(iso.hashPoolNodeIndex("anything", 0), 0, "len 0 → 0 (Rust: len == 0 → 0)");
  assert.equal(iso.hashPoolNodeIndex("anything", -3), 0);
  assert.equal(iso.hashPoolNodeIndex("anything", NaN), 0);
  assert.equal(iso.hashPoolNodeIndex("anything", 2.9), Number(ref("anything") % 2n), "fractional len is truncated like Rust usize");
  assert.equal(iso.hashPoolNodeIndex(null, 5), Number(ref("") % 5n));
  // main.ts 的私有 hashPoolNodeIndex 已被 isolationAudit 导出版替代（行为等价，不再重复实现）。
  assert.ok(mainSource.includes("hashPoolNodeIndex,\n") || /import \{[^}]*hashPoolNodeIndex[^}]*\} from "\.\/utils\/isolationAudit";/s.test(mainSource), "main.ts imports hashPoolNodeIndex from isolationAudit");
  assert.equal(/function hashPoolNodeIndex\(/.test(mainSource), false, "the private duplicate in main.ts is removed");
  assert.ok(mainSource.includes("candidates[hashPoolNodeIndex(acc.uuid, candidates.length)]"), "pool summary keeps the same auto-index lookup");
}
console.log("fnv1a64 / hashPoolNodeIndex vectors and reference cross-check passed.");

// ---------------------------------------------------------------------------
// 2. 区域语言：按时区推荐 + 输入规范化 / 合法性
// ---------------------------------------------------------------------------
{
  const tz = iso.suggestLocaleForTimezone;
  assert.equal(tz("America/Los_Angeles"), "en-US");
  assert.equal(tz("America/New_York"), "en-US");
  assert.equal(tz("Asia/Tokyo"), "ja-JP");
  assert.equal(tz("Europe/London"), "en-GB");
  assert.equal(tz("Asia/Singapore"), "en-SG");
  assert.equal(tz("Asia/Taipei"), "zh-TW");
  assert.equal(tz("Asia/Shanghai"), "zh-CN");
  assert.equal(tz("Asia/Hong_Kong"), "zh-TW");
  assert.equal(tz("Asia/Calcutta"), "en-IN", "legacy alias zone");
  assert.equal(tz("Europe/Kiev"), "uk-UA");
  assert.equal(tz("Australia/Sydney"), "en-AU", "prefix fallback");
  assert.equal(tz("  ASIA/TOKYO  "), "ja-JP", "case-insensitive and trimmed");
  assert.equal(tz("Mars/Olympus"), null, "unknown zone");
  assert.equal(tz("UTC"), null, "UTC carries no region semantics");
  assert.equal(tz("Etc/UTC"), null);
  assert.equal(tz("America/Nowhere_Unknown"), null);
  assert.equal(tz(""), null);
  assert.equal(tz("   "), null);
  assert.equal(tz(null), null);
  assert.equal(tz(undefined), null);
  for (const preset of iso.LOCALE_PRESETS) {
    assert.ok(iso.isValidLocaleTag(preset.code), `preset ${preset.code} must be a valid tag`);
    assert.ok(preset.label.length > 0);
  }
  assert.ok(iso.LOCALE_PRESETS.some((p) => p.code === "en-US") && iso.LOCALE_PRESETS.some((p) => p.code === "ja-JP"));

  const norm = iso.normalizeLocaleInput;
  assert.equal(norm("en-us"), "en-US");
  assert.equal(norm("  en_US "), "en-US");
  assert.equal(norm("JA-jp"), "ja-JP");
  assert.equal(norm("zh-Hant-tw"), "zh-Hant-TW", "script subtag is title-cased");
  assert.equal(norm("en-US,en;q=0.9"), "en-US", "accept-language modifiers are cut");
  assert.equal(norm("en-US;posix"), "en-US");
  assert.equal(norm("de"), "de");
  assert.equal(norm(""), "");
  assert.equal(norm("   "), "");
  assert.equal(norm(null), "");
  assert.equal(norm(undefined), "");
  assert.equal(norm("english"), "", "5-letter language subtag is invalid → follow system");
  assert.equal(norm("e"), "", "1-letter language subtag is invalid");
  assert.equal(norm("en-"), "");
  assert.equal(norm("zh_Hans_CN"), "zh-Hans-CN");
  assert.equal(norm("en-us-x-foo"), "en-US-x-foo", "extension singleton stays lowercase");
  assert.equal(norm("<script>"), "", "markup never survives normalization");

  const valid = iso.isValidLocaleTag;
  assert.equal(valid("en-US"), true);
  assert.equal(valid("ja"), true);
  assert.equal(valid("zh-Hant-TW"), true);
  assert.equal(valid("yue-Hant-HK"), true);
  assert.equal(valid(""), false);
  assert.equal(valid(null), false);
  assert.equal(valid("en_"), false);
  assert.equal(valid("1234"), false);
  assert.equal(valid("en-US-"), false);
}
console.log("Locale suggestion by time zone and input normalization passed.");

// ---------------------------------------------------------------------------
// 3. 同平台同出口冲突：直连互撞 / 同固定代理（大小写、尾部斜杠、scheme 别名）/ 跨平台不撞 / 动态豁免 / 池节点
// ---------------------------------------------------------------------------
{
  const direct = { providerId: "muse", proxyUrl: "" };
  // 同平台直连互撞。
  let state = makeState([acc()]);
  let c = iso.findSamePlatformExitConflicts(state, direct);
  assert.equal(c.hasConflict, true);
  assert.equal(c.isDirect, true);
  assert.equal(c.exitLabel, "本机直连");
  assert.deepEqual(c.peers.map((p) => p.uuid), ["u-muse-a"]);
  assert.deepEqual(c.peers.map((p) => p.alias), ["Muse 主号"]);
  // 跨平台直连不撞。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "hark", proxyUrl: "" }).hasConflict, false);
  // 不与其他平台账号比较，即使它们同样直连。
  state = makeState([acc({ providerId: "hark" })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, direct).hasConflict, false);

  // 同固定代理 URL：大小写 / 尾部斜杠 / 用户名大小写差异都归一为同一出口。
  state = makeState([acc({ proxyUrl: "HTTP://User:Pw@10.0.0.1:8080" })]);
  c = iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "http://user:pw@10.0.0.1:8080/" });
  assert.equal(c.hasConflict, true, "case and trailing slash must not hide a shared proxy");
  assert.equal(c.isDirect, false);
  assert.equal(c.exitLabel.includes("pw"), false, "proxy credentials are redacted in the exit label");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "socks://user:pw@10.0.0.1:8080" }).hasConflict, false, "http vs socks5 are different exits");
  state = makeState([acc({ proxyUrl: "socks5://User:Pw@10.0.0.1:8080" })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "socks://user:pw@10.0.0.1:8080" }).hasConflict, true, "socks:// alias normalizes like socks5://");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "socks5h://user:pw@10.0.0.1:8080" }).hasConflict, true, "socks5h:// normalizes to the socks5 scheme");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "socket5://user:pw@10.0.0.1:8080" }).hasConflict, true, "socket5:// typo alias normalizes like socks5://");
  state = makeState([acc({ proxyUrl: "HTTP://User:Pw@10.0.0.1:8080" })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "http://user:pw@10.0.0.1:8081" }).hasConflict, false, "different port = different exit");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "http://user:pw@10.0.0.2:8080" }).hasConflict, false, "different host = different exit");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "10.0.0.1:8080:user:pw" }).hasConflict, true, "host:port:user:pass shorthand resolves to the same exit");
  // 不同平台同代理不撞。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "hark", proxyUrl: "http://user:pw@10.0.0.1:8080" }).hasConflict, false);
  // 自身不算同伴（编辑态传入自身 uuid）。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: "u-muse-a", proxyUrl: "http://User:Pw@10.0.0.1:8080" }).hasConflict, false);

  // {rand} / 账号级模板 / 动态轮换池：动态出口不参与冲突判定。
  const rand = "http://user:{rand}:pw@10.0.0.1:8080";
  state = makeState([acc({ uuid: "r1", proxyUrl: rand }), acc({ uuid: "r2", proxyUrl: rand })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: rand }).hasConflict, false, "{rand} proxies are dynamic");
  assert.equal(iso.proxyUrlHasRandTemplate("http://u:%7Brand%7D:p@h:1"), true, "URL-encoded braces are recognized");
  assert.equal(iso.proxyUrlHasRandTemplate("http://u:p@h:1"), false);
  assert.equal(iso.proxyUrlHasAccountTemplate("http://{session}:p@h:1"), true);
  assert.equal(iso.proxyUrlHasAccountTemplate("http://{alias}:p@h:1"), true);
  assert.equal(iso.proxyUrlHasAccountTemplate("http://{provider}:p@h:1"), true);
  assert.equal(iso.proxyUrlHasAccountTemplate("http://u:p@h:1"), false);
  // 需 uuid 展开的模板：有 uuid 的两个账号展开为不同会话出口 → 不撞；无 uuid 的新建草稿 → 视作动态独立。
  const sessTpl = "http://{session}:pw@10.0.0.1:8080";
  state = makeState([acc({ uuid: "s1", proxyUrl: sessTpl }), acc({ uuid: "s2", proxyUrl: sessTpl })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: sessTpl }).hasConflict, false, "draft without uuid is a dynamic per-session exit");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: "s3", proxyUrl: sessTpl }).hasConflict, false, "different uuid expands to a different session slug");
  assert.equal(iso.resolveAccountExitKey(state, { providerId: "muse", proxyUrl: sessTpl }).label, "独立会话出口");
  // {provider} 模板不需要 uuid：同平台两个账号会撞。
  state = makeState([acc({ uuid: "p1", proxyUrl: "http://{provider}:pw@10.0.0.1:8080" })]);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "http://{provider}:pw@10.0.0.1:8080" }).hasConflict, true, "{provider} expands identically for the same platform");

  // 代理池：dynamicRotating 整池动态。
  const pools = [
    { id: "pool-dyn", name: "动态池", proxies: ["http://a:b@10.1.0.1:1"], timezone: null, dynamicRotating: true },
    { id: "pool-one", name: "单节点池", proxies: ["http://a:b@10.1.1.1:1"], timezone: null },
    { id: "pool-two", name: "双节点池", proxies: [], timezone: null, subscriptionNodes: [node("n-tokyo"), node("n-osaka")] },
    { id: "pool-tpl", name: "模板池", proxies: ["http://{account}:b@10.1.2.1:1"], timezone: null },
  ];
  state = makeState([acc({ uuid: "d1", proxyPoolId: "pool-dyn" })], pools);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-dyn" }).hasConflict, false, "dynamic rotating pools are exempt");
  assert.equal(iso.resolveAccountExitKey(state, { providerId: "muse", proxyPoolId: "pool-dyn" }).label, "动态轮换出口");
  state = makeState([acc({ uuid: "t1", proxyPoolId: "pool-tpl" })], pools);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-tpl" }).hasConflict, false, "pools with account-level templates are dynamic");

  // 单节点池：新建草稿（无 uuid、自动分配）vs 固定节点 / 自动分配的已存账号 → 必撞。
  state = makeState([acc({ uuid: "o1", proxyPoolId: "pool-one", proxyPoolNodeId: "manual:http://a:b@10.1.1.1:1" })], pools);
  c = iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-one" });
  assert.equal(c.hasConflict, true, "single-entry pool auto-assignment is decidable without a uuid");
  assert.equal(c.isDirect, false);
  assert.equal(c.exitLabel.includes("b@"), false, "manual proxy credentials are redacted");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-one", proxyPoolNodeId: "manual:http://a:b@10.1.1.1:1" }).hasConflict, true);
  // 池内手动代理与另一个账号的手动代理 URL 相同 → 跨「池 / 手动」也互撞（键都是规范 URL）。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "http://a:b@10.1.1.1:1/" }).hasConflict, true);
  // 不同平台同池不撞。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "hark", proxyPoolId: "pool-one" }).hasConflict, false);

  // 多节点池：新建草稿（无 uuid）无法哈希 → 不与任何已存账号误报。
  const idx = (uuid) => iso.hashPoolNodeIndex(uuid, 2);
  let uA = "auto-a", uB = "auto-b";
  while (idx(uA) === idx(uB)) uB = `${uB}x`;
  state = makeState([acc({ uuid: uA, proxyPoolId: "pool-two" })], pools);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-two" }).hasConflict, false, "multi-node pool drafts never false-positive");
  assert.equal(iso.resolveAccountExitKey(state, { providerId: "muse", proxyPoolId: "pool-two" }).key, "pool:pool-two:auto");
  // 编辑态带 uuid：自动分配按 FNV-1a 下标，落在同一节点才撞。
  let collide = null, differ = null;
  for (let i = 0; i < 5000 && !(collide && differ); i += 1) {
    const id = `cand-${i}`;
    if (idx(id) === idx(uA)) collide ??= id; else differ ??= id;
  }
  assert.ok(collide && differ);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: collide, proxyPoolId: "pool-two" }).hasConflict, true, "same FNV index → same node → conflict");
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: differ, proxyPoolId: "pool-two" }).hasConflict, false, "different FNV index → different node");
  // 固定节点 vs 自动落到同一节点也撞。
  const pinnedByA = iso.resolveAccountExitKey(state, { providerId: "muse", uuid: uA, proxyPoolId: "pool-two" });
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: differ, proxyPoolId: "pool-two", proxyPoolNodeId: pinnedByA.key.slice("pool:pool-two:node:".length) }).hasConflict, true);
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", uuid: differ, proxyPoolId: "pool-two", proxyPoolNodeId: "manual:http://a:b@10.1.1.1:1" }).hasConflict, false, "a dangling manual node id is compared by URL and does not match subscription nodes");
  // 不存在的池：动态（宁可不报）。
  assert.equal(iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyPoolId: "pool-missing" }).hasConflict, false);
  assert.equal(iso.resolveAccountExitKey(state, { providerId: "muse", proxyPoolId: "pool-missing" }).isDynamic, true);
  // 便捷封装。
  assert.equal(iso.findSameExitConflictsForAccount(state, null), null);
  assert.equal(iso.findSameExitConflictsForAccount(state, undefined), null);
  assert.equal(iso.findSameExitConflictsForAccount(state, state.accounts[0]).hasConflict, false, "the account itself is excluded");
  // 空快照 / 缺字段不抛错。
  assert.equal(iso.findSamePlatformExitConflicts(null, direct).hasConflict, false);
  assert.equal(iso.findSamePlatformExitConflicts({}, direct).hasConflict, false);
  assert.equal(iso.resolveAccountExitKey({}, { providerId: "muse" }).isDirect, true);
}
console.log("Same-platform same-exit conflict detection (direct / proxy / dynamic / pools) passed.");

// ---------------------------------------------------------------------------
// 4. 同平台群聊并发检测
// ---------------------------------------------------------------------------
{
  const det = iso.detectSamePlatformGroupConcurrency;
  const name = (pid) => localizeProviderShortName(providers.find((p) => p.id === pid));
  assert.equal(det([]), null);
  assert.equal(det(null), null);
  assert.equal(det(undefined), null);
  assert.equal(det([{ providerId: "api", uuid: "k1" }, { providerId: "cli", uuid: "k2" }]), null, "api / cli members are ignored");
  const two = det([{ providerId: "muse", uuid: "m1", alias: "A" }, { providerId: "muse", uuid: "m2", alias: "B" }]);
  assert.equal(two.groups.length, 1);
  assert.equal(two.groups[0].providerId, "muse");
  assert.equal(two.groups[0].count, 2);
  assert.deepEqual(two.groups[0].aliases, ["A", "B"]);
  assert.equal(two.totalDuplicateAccounts, 2);
  assert.equal(two.groups[0].providerName, "muse", "falls back to providerId without a resolver");
  const named = det([{ providerId: "muse", uuid: "m1" }, { providerId: "muse", uuid: "m2" }, { providerId: "hark", uuid: "h1" }], name);
  assert.equal(named.groups[0].providerName, "Muse");
  assert.deepEqual(named.groups[0].aliases, ["m1", "m2"], "alias falls back to uuid");
  // 跨平台不同账号不报。
  assert.equal(det([{ providerId: "muse", uuid: "m1" }, { providerId: "hark", uuid: "h1" }, { providerId: "api", uuid: "k" }], name), null);
  // 多组按 count 降序；总数累加。
  const multi = det([
    { providerId: "hark", uuid: "h1", alias: " H1 " }, { providerId: "hark", uuid: "h2", alias: "" },
    { providerId: "muse", uuid: "m1", alias: "M1" }, { providerId: "muse", uuid: "m2", alias: "M2" }, { providerId: "muse", uuid: "m3", alias: "M3" },
    { providerId: "cue", uuid: "c1" },
  ], name);
  assert.deepEqual(multi.groups.map((g) => [g.providerId, g.count]), [["muse", 3], ["hark", 2]]);
  assert.equal(multi.totalDuplicateAccounts, 5);
  assert.deepEqual(multi.groups[1].aliases, ["H1", "h2"], "aliases are trimmed and blank ones fall back to uuid");
  assert.equal(det([{ providerId: "muse", uuid: "m1" }, { providerId: "muse", uuid: "m2" }], () => "   ").groups[0].providerName, "muse", "blank resolver result falls back to providerId");
}
console.log("Same-platform group concurrency detection passed.");

// ---------------------------------------------------------------------------
// 5. 渲染与 XSS 转义
// ---------------------------------------------------------------------------
const untrusted = `"><img src=x onerror=bad>&'`;
const escaped = "&quot;&gt;&lt;img src=x onerror=bad&gt;&amp;&#39;";
{
  // 无冲突 → 空串。
  assert.equal(iso.renderSameExitWarningBanner(null), "");
  assert.equal(iso.renderSameExitWarningBanner({ hasConflict: false, isDirect: true, exitLabel: "", peers: [] }), "");
  const conflict = {
    hasConflict: true, isDirect: false, exitLabel: "http://u:***@10.0.0.1:8080",
    peers: [{ uuid: "p1", alias: untrusted }, { uuid: "p2", alias: `B${untrusted}` }, { uuid: "p3", alias: "C" }],
  };
  const banner = iso.renderSameExitWarningBanner(conflict);
  assert.match(banner, /<div class="alma-isolation-warn is-proxy" role="status" data-exit-kind="proxy" data-exit-peer-count="3"/);
  assert.ok(banner.includes(`title="${escaped}、B${escaped}、C"`), "full peer list goes into an escaped title");
  assert.ok(banner.includes("等 3 个同平台账号"), "more than two peers are summarized");
  assert.ok(banner.includes("共用相同网络出口（http://u:***@10.0.0.1:8080）"));
  assert.ok(banner.includes("强风控平台建议分配独立固定代理"));
  assert.ok(banner.includes('<span class="alma-isolation-warn-icon" aria-hidden="true"><svg'));
  assert.ok(!banner.includes(untrusted) && !banner.includes("<img src=x"), "peer aliases are escaped");
  assert.equal(banner.includes("alma-isolation-warn-action"), false, "no switch button without options");
  const compact = iso.renderSameExitWarningBanner(conflict, { compact: true });
  assert.match(compact, /<div class="alma-isolation-warn compact is-proxy"/);
  const direct = iso.renderSameExitWarningBanner({ hasConflict: true, isDirect: true, exitLabel: "本机直连", peers: [{ uuid: "p1", alias: "A" }, { uuid: "p2", alias: untrusted }] }, { showSwitchAction: true, providerId: "muse", uuid: untrusted });
  assert.match(direct, /<div class="alma-isolation-warn is-direct" role="status" data-exit-kind="direct" data-exit-peer-count="2"/);
  assert.ok(direct.includes(`<button class="btn tiny alma-isolation-warn-action" type="button" data-recovery-action="edit-account" data-recovery-provider="muse" data-recovery-uuid="${escaped}" title="为此账号切换独立代理线路">切换线路</button>`), "switch action reuses the edit-account delegation with escaped ids");
  assert.ok(!direct.includes(untrusted));
  assert.equal(iso.renderSameExitWarningBanner(conflict, { showSwitchAction: true, providerId: "muse", uuid: "" }).includes("alma-isolation-warn-action"), false, "switch action needs a uuid");
  assert.equal(iso.renderSameExitWarningBanner(conflict, { showSwitchAction: true, providerId: "", uuid: "x" }).includes("alma-isolation-warn-action"), false, "switch action needs a provider");

  // 并发提示条。
  assert.equal(iso.renderSamePlatformGroupWarning(null), "");
  assert.equal(iso.renderSamePlatformGroupWarning(undefined), "");
  assert.equal(iso.renderSamePlatformGroupWarning({ groups: [], totalDuplicateAccounts: 0 }), "");
  const warn = {
    groups: [{ providerId: "evil", providerName: untrusted, count: 2, aliases: [untrusted, "B"] }],
    totalDuplicateAccounts: 2,
  };
  const modal = iso.renderSamePlatformGroupWarning(warn, { variant: "modal" });
  assert.match(modal, /<div class="alma-concurrency-warn modal" role="status" data-concurrency-groups="1"/);
  assert.ok(modal.includes(`title="${escaped}、B"`));
  assert.ok(modal.includes("包含同平台多账号（2 个 "));
  assert.ok(modal.includes("），并发发送已自动启用错峰延迟；强风控平台建议优先跨平台协同"));
  assert.ok(!modal.includes(untrusted) && !modal.includes("<img src=x"), "provider names are escaped");
  const composer = iso.renderSamePlatformGroupWarning(warn);
  assert.match(composer, /<div class="alma-concurrency-warn modal" role="status"/, "default variant is modal");
  const pill = iso.renderSamePlatformGroupWarning(warn, { variant: "composer" });
  assert.match(pill, /<div class="alma-concurrency-warn composer" role="status" data-concurrency-groups="1"/);
  assert.ok(pill.includes("同平台多账号（2 个 "));
  assert.ok(pill.includes("），并发已自动错峰"));
  assert.ok(!pill.includes("并发发送已自动启用错峰延迟"), "composer variant uses the short copy");
  assert.ok(!pill.includes(untrusted));
  const twoGroups = iso.renderSamePlatformGroupWarning({
    groups: [
      { providerId: "muse", providerName: "Muse", count: 3, aliases: ["a", "b", "c"] },
      { providerId: "hark", providerName: "Hark", count: 2, aliases: ["d", "e"] },
    ],
    totalDuplicateAccounts: 5,
  });
  assert.ok(twoGroups.includes("包含同平台多账号（3 个 Muse、2 个 Hark）"));
  assert.match(twoGroups, /data-concurrency-groups="2" title="a、b、c、d、e"/);
}
console.log("Warning banner / concurrency warning rendering (XSS-safe) passed.");

// ---------------------------------------------------------------------------
// 6. 视图接线：建号弹窗（区域语言 + 同出口槽）/ 群聊弹窗（并发槽）/ 抽屉（隔离卡）
// ---------------------------------------------------------------------------
{
  const provider = providers[0];
  const baseModal = {
    kind: "add", providerId: "muse", draft: "", proxyDraft: "", proxyViaRelayDraft: false, proxyPoolIdDraft: "", proxyPoolNodeIdDraft: "",
    timezoneDraft: "America/Los_Angeles", localeDraft: "en-US", cookieDraft: "",
  };
  const state = makeState([acc()]);
  const html = extraModals.renderAddRenameModalHtml(state, baseModal, provider, "inline-modal", new Map());
  assert.ok(html.includes('<input id="modal-locale-input"'), "locale input is rendered");
  assert.match(html, /<input id="modal-locale-input"[^>]*list="modal-locale-presets"[^>]*maxlength="35"[^>]*value="en-US"/);
  assert.ok(html.includes('placeholder="可选，如 en-US / ja-JP（留空跟随系统）"'));
  assert.ok(html.includes('<datalist id="modal-locale-presets"><option value="en-US">English (US)</option>'));
  assert.ok(html.includes('<button id="modal-locale-match-tz-btn" class="btn tiny" type="button" title="按当前时区自动匹配区域语言"'), "match-by-timezone button is rendered as a tiny btn");
  assert.ok(html.includes(">按时区匹配</button>"));
  assert.ok(html.includes('<label class="modal-desc" for="modal-locale-input">区域语言（Locale）</label>'));
  assert.ok(html.includes("匹配代理地区语言，Windows 走引擎级覆写、macOS 与直连同步对齐"));
  assert.ok(html.includes('<div id="modal-same-exit-warn-slot"></div>'), "the same-exit slot exists and is empty without a conflict");
  assert.ok(html.includes('<div id="modal-same-exit-warn-slot"></div>\n          <label class="modal-desc" for="modal-timezone-input">'), "the slot sits right below the proxy block, above the time zone section");
  // localeDraft 为 undefined 时回退空串；恶意值被转义。
  const noLocale = extraModals.renderAddRenameModalHtml(state, { ...baseModal, localeDraft: undefined }, provider, "inline-modal", new Map());
  assert.match(noLocale, /id="modal-locale-input"[^>]*value=""/);
  const evilLocale = extraModals.renderAddRenameModalHtml(state, { ...baseModal, localeDraft: untrusted }, provider, "inline-modal", new Map());
  assert.ok(evilLocale.includes(`value="${escaped}"`) && !evilLocale.includes(untrusted), "locale draft is escaped into the value attribute");
  // 传入冲突 → 紧凑告警条；saving 时按钮 disabled。
  const conflict = iso.findSamePlatformExitConflicts(state, { providerId: "muse", proxyUrl: "" });
  assert.equal(conflict.hasConflict, true);
  const withConflict = extraModals.renderAddRenameModalHtml(state, baseModal, provider, "inline-modal", new Map(), { sameExitConflict: conflict });
  assert.ok(withConflict.match(/<div id="modal-same-exit-warn-slot">\s*<div class="alma-isolation-warn compact is-direct"/), "compact banner is rendered inside the slot");
  assert.ok(withConflict.includes("与 Muse 主号 共用相同网络出口（本机直连）"));
  const saving = extraModals.renderAddRenameModalHtml(state, { ...baseModal, saving: true }, provider, "inline-modal", new Map());
  assert.match(saving, /<button id="modal-locale-match-tz-btn" class="btn tiny" type="button" title="[^"]*" disabled>/);
  // 5 参调用（无 opts）保持向后兼容。
  assert.ok(extraModals.renderAddRenameModalHtml(state, baseModal, provider, "inline-modal", new Map()).includes('id="modal-same-exit-warn-slot"'));

  // 群聊弹窗：选中同平台 2 账号 → 并发提示条；仅跨平台 → 空。
  const gState = makeState([acc({ uuid: "m1" }), acc({ uuid: "m2", alias: "Muse 备号" }), acc({ uuid: "h1", providerId: "hark", alias: "Hark 主号" })]);
  const groupHtml = (selectedMembers) => groupModals.renderGroupModalHtml(gState, { kind: "group", nameDraft: "g", selectedMembers, saving: false }, "inline-modal");
  const g2 = groupHtml([{ providerId: "muse", uuid: "m1" }, { providerId: "muse", uuid: "m2" }]);
  assert.ok(g2.match(/<div id="modal-group-concurrency-warn-slot">\s*<div class="alma-concurrency-warn modal" role="status" data-concurrency-groups="1"/));
  assert.ok(g2.includes("包含同平台多账号（2 个 Muse）"));
  assert.ok(g2.includes('title="Muse 主号、Muse 备号"'));
  assert.ok(g2.includes('<div id="modal-group-hint" class="modal-hint">'), "hint still follows the warn slot");
  const gCross = groupHtml([{ providerId: "muse", uuid: "m1" }, { providerId: "hark", uuid: "h1" }]);
  assert.ok(gCross.includes('<div id="modal-group-concurrency-warn-slot"></div>'), "cross-platform picks render no warning");
  assert.ok(groupHtml([]).includes('<div id="modal-group-concurrency-warn-slot"></div>'));
  // Cue 子角色：按「账号 · 角色」命名。
  const cueState = makeState([acc({ uuid: "c1", providerId: "cue", alias: "Cue 号", cueAgents: [{ agentUid: "r1", name: "审稿", rolePrompt: "", description: "" }, { agentUid: "r2", name: "写手", rolePrompt: "", description: "" }] })]);
  const cueHtml = groupModals.renderGroupModalHtml(cueState, { kind: "group", nameDraft: "g", selectedMembers: [{ providerId: "cue", uuid: "c1#r1" }, { providerId: "cue", uuid: "c1#r2" }], saving: false }, "inline-modal");
  assert.ok(cueHtml.includes("包含同平台多账号（2 个 Cue）"));
  assert.ok(cueHtml.includes('title="Cue 号 · 审稿、Cue 号 · 写手"'));

  // 抽屉：无异常但有同出口冲突 → 独立隔离卡 + edit-account 按钮；无冲突 → 空。
  const target = acc({ uuid: "m9", proxyUrl: "http://u:p@10.0.0.9:9" });
  const dState = makeState([target, acc({ uuid: "m8", alias: "同线路备号", proxyUrl: "http://u:p@10.0.0.9:9" })]);
  const dConflict = iso.findSameExitConflictsForAccount(dState, target);
  assert.equal(dConflict.hasConflict, true);
  const drawer = ux.renderDrawerRecoveryCard({ account: target, issue: null, supportsDirectMode: false, isDirectMode: false, hasDraft: false, sameExitConflict: dConflict });
  assert.ok(drawer.includes('<div class="wx-drawer-card alma-drawer-isolation is-proxy" data-exit-kind="proxy">'));
  assert.ok(drawer.includes('<div class="wx-drawer-section-title">网络出口</div>'));
  assert.ok(drawer.includes(`<button class="btn tiny alma-isolation-warn-action" type="button" data-recovery-action="edit-account" data-recovery-provider="muse" data-recovery-uuid="m9" title="为此账号切换独立代理线路">切换线路</button>`));
  assert.ok(drawer.includes("与 同线路备号 共用相同网络出口（"));
  assert.ok(!drawer.includes("alma-drawer-recovery\""), "no issue card without an issue");
  assert.equal(ux.renderDrawerRecoveryCard({ account: target, issue: null, supportsDirectMode: false, isDirectMode: false, hasDraft: false }), "", "nothing without issue, dual mode or conflict");
  assert.equal(ux.renderDrawerRecoveryCard({ account: target, issue: null, supportsDirectMode: false, isDirectMode: false, hasDraft: false, sameExitConflict: null }), "");
  assert.equal(ux.renderDrawerRecoveryCard({ account: target, issue: null, supportsDirectMode: false, isDirectMode: false, hasDraft: false, sameExitConflict: { hasConflict: false, isDirect: true, exitLabel: "", peers: [] } }), "");
  assert.equal(ux.renderDrawerIsolationNotice(dConflict, null), "");
  assert.equal(ux.renderDrawerIsolationNotice(null, target), "");
  // 直连冲突 → is-direct；恶意别名转义。
  const evilTarget = acc({ uuid: untrusted, alias: untrusted });
  const evilState = makeState([evilTarget, acc({ uuid: "peer", alias: untrusted })]);
  const evilDrawer = ux.renderDrawerIsolationNotice(iso.findSameExitConflictsForAccount(evilState, evilTarget), evilTarget);
  assert.ok(evilDrawer.includes('class="wx-drawer-card alma-drawer-isolation is-direct" data-exit-kind="direct"'));
  assert.ok(evilDrawer.includes(`data-recovery-uuid="${escaped}"`));
  assert.ok(!evilDrawer.includes(untrusted) && !evilDrawer.includes("<img src=x"));
}
console.log("Add/rename modal, group modal and drawer isolation wiring passed.");

// ---------------------------------------------------------------------------
// 7. main.ts 集成接线断言
// ---------------------------------------------------------------------------
{
  const count = (needle) => mainSource.split(needle).length - 1;
  const fn = (signature) => mainSource.match(new RegExp(`${signature.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[\\s\\S]*?\\n\\}`))?.[0] ?? "";
  // 区域语言草稿：4 处 AccountDraft 初始化全部填充。
  assert.ok(mainSource.includes('    timezoneDraft: "",\n    localeDraft: "",\n    cookieDraft: "",\n  });\n}\nasync function runLocalClashDiscovery'), "openAddModalForProvider seeds an empty localeDraft");
  assert.ok(mainSource.includes('timezoneDraft: "", localeDraft: "", cookieDraft: "" });'), "openAddModal seeds an empty localeDraft");
  assert.equal(count('timezoneDraft: acc.timezone ?? "",\n          localeDraft: acc.locale ?? "",'), 2, "both rename entry points (edit-account delegation + data-rename-uuid) carry the stored locale");
  // 输入期间不丢焦点。
  const preserved = fn("const PRESERVED_INPUT_IDS = new Set([");
  assert.ok(preserved.includes('"modal-locale-input"'), "PRESERVED_INPUT_IDS keeps the locale input focused across re-renders");
  assert.ok(preserved.includes('"modal-proxy-input"') && preserved.includes('"modal-timezone-input"'));
  // 输入事件绑定。
  assert.ok(mainSource.includes('"#modal-alias-input, #modal-proxy-input, #modal-timezone-input, #modal-locale-input, #modal-shortcut-input, #modal-group-name-input"'));
  assert.ok(mainSource.includes('} else if (input.id === "modal-locale-input") {\n            modal.localeDraft = input.value;'));
  // 「按时区匹配」按钮。
  assert.ok(mainSource.includes('document.querySelector("#modal-locale-match-tz-btn")?.addEventListener("click", () => {'));
  assert.ok(mainSource.includes("const suggested = suggestLocaleForTimezone(modal.timezoneDraft);"));
  assert.ok(mainSource.includes("if (localeInput) localeInput.value = suggested;"), "the suggestion is written back into the input");
  assert.ok(mainSource.includes('const hintId = "modal-locale-match-hint";') && mainSource.includes('hint.className = "modal-hint alma-locale-match-hint";'), "no-match path shows an inline hint");
  assert.ok(mainSource.includes('localeInput.closest(".proxy-input-row")?.insertAdjacentElement("afterend", hint);'));
  // 提交：add_account 传 null / 规范化值；rename_account 传空串 / 规范化值；仅改路由时 locale: null。
  const submitStart = mainSource.indexOf('document.querySelector("#modal-confirm-btn")?.addEventListener("click", async () => {');
  const submit = mainSource.slice(submitStart, mainSource.indexOf("} else if (currentModal.kind === \"settings\") {", submitStart));
  assert.ok(submit.includes('const rawLocale = (currentModal.localeDraft ?? "").trim();'));
  assert.ok(submit.includes('const locale = rawLocale ? (normalizeLocaleInput(rawLocale) || rawLocale) : "";'), "invalid non-empty locale input keeps the raw string for backend validation instead of collapsing to an empty string");
  assert.equal(submit.includes("const locale = normalizeLocaleInput(currentModal.localeDraft);"), false, "the silent-clear normalization is gone");
  // localeDraft 只有三种写入：初始化、input 事件、「按时区匹配」命中回填；没有 blur / 预设静默覆盖。
  assert.equal(count("localeDraft = "), 2, "only the input event and the successful time-zone match write localeDraft");
  assert.ok(mainSource.includes('} else if (input.id === "modal-locale-input") {\n            modal.localeDraft = input.value;'));
  assert.ok(mainSource.includes("modal.localeDraft = suggested;"), "the match button only overwrites after a successful suggestion");
  assert.equal(/modal-locale-input[^\n]*blur|blur[^\n]*modal-locale-input/.test(mainSource), false, "no blur handler rewrites the locale input");
  const addCall = submit.slice(submit.indexOf('await callCommand("add_account", {'), submit.indexOf('await callCommand("rename_account", {'));
  const renameCall = submit.slice(submit.indexOf('await callCommand("rename_account", {'));
  assert.ok(addCall.includes("locale: locale || null,"), "add_account: normalized locale or null (follow system)");
  assert.ok(renameCall.includes("\n            locale,\n"), "rename_account: empty string clears, mirroring timezone");
  assert.ok(mainSource.includes('providerId, uuid, alias: "", timezone: null, locale: null,'), "route-only rename keeps the stored locale");
  // 弹窗同出口预警：渲染时计算 + 输入 / 选线时局部刷新。
  assert.ok(fn("function renderModal(").includes("sameExitConflict: findModalSameExitConflicts(state, modal),"));
  const findModal = fn("function findModalSameExitConflicts(");
  assert.ok(findModal.includes("return findSamePlatformExitConflicts(state, {") && findModal.includes("proxyPoolId: m.proxyPoolIdDraft,") && findModal.includes("uuid: acc.uuid,"));
  assert.ok(fn("function refreshModalSameExitWarnSlot(").includes('document.querySelector<HTMLElement>("#modal-same-exit-warn-slot")'));
  assert.ok(mainSource.includes('document.querySelector("#proxy-test-result")?.remove();\n            // 同出口风险预警随输入实时局部刷新（不整屏重绘，保持焦点与光标）。\n            refreshModalSameExitWarnSlot();'), "typing in the proxy input patches the slot locally");
  const routePickStart = mainSource.indexOf('} else if (curPicker.kind === "account-modal" && (modal.kind === "add" || modal.kind === "rename")) {');
  const routePick = mainSource.slice(routePickStart, mainSource.indexOf("function openRoutePickerFromTrigger("));
  assert.ok(routePick.includes("refreshModalSameExitWarnSlot();"), "pool / node picks also refresh the slot");
  assert.equal(count("refreshModalSameExitWarnSlot();"), 2);
  // 抽屉：KV 行 + 隔离卡。
  const drawer = fn("function renderDesktopDetailDrawer(");
  assert.ok(drawer.includes('<span>${tHtml("区域语言")}</span></span><strong title="${escapeHtml(acc.locale ? acc.locale : t("跟随系统"))}">${escapeHtml(acc.locale ? acc.locale : t("跟随系统"))}</strong>'));
  assert.ok(drawer.indexOf('tHtml("伪装时区")') < drawer.indexOf('tHtml("区域语言")'), "locale row follows the time zone row");
  assert.ok(drawer.includes("sameExitConflict: findSameExitConflictsForAccount(state, acc),"));
  // 默认开启同代理隔离兜底。
  assert.equal(count("isolateSameProxyKeepAlive ?? true"), 2, "both readers default to true");
  assert.equal(count("Boolean(s.isolateSameProxyKeepAlive)"), 0);
  assert.equal(count("Boolean(state.settings.isolateSameProxyKeepAlive)"), 0);
  // 群聊弹窗：勾选局部刷新并发槽。
  const toggleStart = mainSource.indexOf('document.querySelectorAll<HTMLButtonElement>("[data-toggle-group-member]")');
  const toggle = mainSource.slice(toggleStart, mainSource.indexOf("const commitKnowledgeSkillDraft", toggleStart));
  assert.ok(toggle.includes('document.querySelector<HTMLElement>("#modal-group-concurrency-warn-slot")'));
  assert.ok(toggle.includes("renderSamePlatformGroupWarning(warn, { variant: \"modal\" })") && toggle.includes("detectGroupModalConcurrency(state, modal)"));
  assert.ok(!toggle.includes("\n      render();"), "toggling members must not re-render the whole modal");
  const modalMembers = fn("function buildGroupModalConcurrencyMembers(");
  assert.ok(modalMembers.includes("parseCueRoleUuid(m.uuid)") && modalMembers.includes("${sidebarAccountName(acc)} · ${role.name}"), "cue sub-roles mirror groupModals.ts naming");
  // 舞台：口径 + 容器（桌面 + 移动）+ @ 变化局部刷新。
  const composerDetect = fn("function detectGroupComposerConcurrency(");
  assert.ok(composerDetect.includes('if (params.workflowMode === "review") return null;'), "review workflow is serial → never reported");
  assert.ok(composerDetect.includes("targetKeys = inline.isAll ? liveMembers : inline.targets.filter(isLive);"));
  assert.ok(composerDetect.includes("targetKeys = selected.filter(isLive);"), "auto single-pick channels are excluded from the concurrent set");
  assert.ok(composerDetect.includes('} else if (params.workflowMode === "commander") {\n      return null;'), "commander mode without explicit targets only dispatches the commander → no concurrency warning");
  assert.ok(composerDetect.includes("targetKeys = liveMembers;"), "no explicit target → everyone (non-commander)");
  assert.ok(composerDetect.includes("const liveMembers = activeGroup.members.filter((m) => isGroupMemberDispatchable(state, m));"), "liveness mirrors the backend eligible-member filter");
  const dispatchable = fn("function isGroupMemberDispatchable(");
  assert.ok(dispatchable.includes("if (meta.loggedOut || meta.pageError) return false;"), "page errors exclude members like the backend");
  assert.ok(dispatchable.includes('return state.providers.find((p) => p.id === key.providerId)?.enabled === true;'), "disabled providers exclude members like the backend");
  assert.ok(composerDetect.includes("const validAutoChannelIds = params.selectedAutoChannelIds.filter("), "only still-valid auto channel ids may trigger the explicit branch");
  assert.ok(composerDetect.includes("!selectedCats.has(catId) &&") && composerDetect.includes("liveMembers.some((m) => resolveMemberCategory(state, m).id === catId)"));
  assert.ok(composerDetect.includes("if (selected.length > 0 || validAutoChannelIds.length > 0) {"));
  assert.ok(!composerDetect.includes("params.selectedAutoChannelIds.length > 0"), "raw (possibly stale) auto ids no longer decide the branch");
  const stage = fn("function renderGroupRightStage(");
  assert.ok(stage.includes("detectGroupComposerConcurrency(state, activeGroup, {") && stage.includes("selectedAutoChannelIds: selectedAutoIds,"));
  assert.equal(count('<div id="group-concurrency-warn-slot">${groupConcurrencyWarnHtml}</div>'), 2, "desktop and mobile composers both carry the slot");
  const pillsAt = stage.indexOf('<div class="alma-composer-pills">');
  const slotAt = stage.indexOf('<div id="group-concurrency-warn-slot">');
  assert.ok(pillsAt > 0 && slotAt > pillsAt && stage.indexOf("wx-composer-toolbar alma-composer-toolbar", pillsAt) < slotAt && stage.indexOf("<div class=\"wx-composer-card alma-composer-card\">", pillsAt) > slotAt, "desktop slot lives inside .alma-composer-pills, below the toolbar and above the composer card");
  assert.ok(stage.includes("          ${harkWorkflowHintHtml}\n          <div id=\"group-concurrency-warn-slot\">"), "desktop slot is a sibling of the Hark workflow hint");
  assert.ok(stage.includes("        ${harkWorkflowHintHtml}\n        <div id=\"group-concurrency-warn-slot\">"), "mobile slot sits next to its Hark hint too");
  const hintStart = mainSource.indexOf("const updateComposerHint = () => {");
  const hintBlock = mainSource.slice(hintStart, mainSource.indexOf("const hideMentionMenu = ", hintStart));
  assert.ok(hintBlock.includes("refreshGroupConcurrencyWarnSlot();"), "@ changes refresh the pill locally");
  const refreshPill = mainSource.slice(mainSource.indexOf("const refreshGroupConcurrencyWarnSlot = () => {"), mainSource.indexOf("const hideMentionMenu = "));
  assert.ok(refreshPill.includes('document.querySelector<HTMLElement>("#group-concurrency-warn-slot")') && refreshPill.includes('renderSamePlatformGroupWarning(warn, { variant: "composer" })'));
  assert.ok(refreshPill.includes("selectedAutoChannelIds: groupAutoChannels[activeGid] ?? [],"));
  // 局部刷新按签名去重，避免每键重排。
  const patch = fn("function patchWarnSlotHtml(");
  assert.ok(patch.includes("if (slot.dataset.warnSig === sig) return;") && patch.includes("slot.innerHTML = nextHtml;"));
  assert.equal(count("patchWarnSlotHtml("), 4, "two slots × (definition + call sites)");
  // 懒加载：renderAddRenameModalHtml / renderGroupModalHtml 仍经 loadedExtraModals / loadedGroupModals 调用。
  assert.ok(mainSource.includes("return loadedExtraModals.renderAddRenameModalHtml(") && mainSource.includes("return loadedGroupModals.renderGroupModalHtml(state, modal, modalOverlayClass());"));
}
console.log("main.ts wiring assertions passed.");

// ---------------------------------------------------------------------------
// 8. en.ts：Wave 1F1 全部新增 key + 本轮新增 key + 历史错位 key 均有英文映射；英文口径抽查
// ---------------------------------------------------------------------------
{
  const requiredKeys = [
    "{0} 个 {1}",
    "与 {0} 共用相同网络出口（{1}）",
    "，强风控平台建议分配独立固定代理",
    "等 {0} 个同平台账号",
    "为此账号切换独立代理线路",
    "本机直连",
    "动态轮换出口",
    "随机出口",
    "独立会话出口",
    "自动分配",
    "无可用节点",
    "包含同平台多账号（{0}）",
    "，并发发送已自动启用错峰延迟；强风控平台建议优先跨平台协同",
    "同平台多账号（{0}），并发已自动错峰",
    "区域语言（Locale）",
    "可选，如 en-US / ja-JP（留空跟随系统）",
    "按时区匹配",
    "按当前时区自动匹配区域语言",
    "匹配代理地区语言，Windows 走引擎级覆写、macOS 与直连同步对齐",
    "网络出口",
    // 本轮 main.ts 新增
    "区域语言",
    "请先填写时区（如 Asia/Tokyo 或 America/Los_Angeles），再按时区匹配区域语言",
    "未识别时区 {0} 对应的区域语言，请改用常见 IANA 时区（如 America/Los_Angeles）",
    // 历史错位修复：settingsModal.ts 实际 key
    "同代理仅保活当前账号（防限流）",
    // 既有依赖 key
    "切换线路",
    "跟随系统",
    // Round 2 · 后端报错原文（tBackend 精确匹配）
    "语言标签格式无效，请使用 BCP-47 格式（例如 en-US、zh-CN、ja-JP、zh-Hant-TW）",
    "请先处理 UUID 归属冲突后再修改代理、时区或语言",
    // Round 2 · 顺手补齐的历史遗漏
    "仅桌面端可编辑本地 CLI 智能体",
    "输入提示词正文内容（支持 {{clipboard}} / {{date}} / {{time}} 动态变量）…",
    "快速模板：",
    "API · CLI",
  ];
  for (const key of requiredKeys) {
    assert.ok(Object.hasOwn(english, key), `en.ts must map ${JSON.stringify(key)}`);
    assert.equal(typeof english[key], "string");
    assert.ok(english[key].trim().length > 0, `en.ts mapping for ${JSON.stringify(key)} must not be empty`);
    const zh = (key.match(/\{(\d+)\}/g) ?? []).sort().join(",");
    const en = (english[key].match(/\{(\d+)\}/g) ?? []).sort().join(",");
    assert.equal(en, zh, `placeholders must match for ${JSON.stringify(key)}`);
  }
  assert.equal(english["同代理仅保活当前账号（防限流）"], english["同代理仅保活当前账号（防多号同 IP 限流）"], "old and corrected keys share the same English copy");
  const settingsSource = readFileSync(new URL("../src/views/settingsModal.ts", import.meta.url), "utf8");
  assert.ok(settingsSource.includes('tHtml("同代理仅保活当前账号（防限流）")'), "settingsModal.ts uses the corrected key");
  // 英文口径抽查。
  i18n.setLanguage("en");
  assert.equal(i18n.t("区域语言"), "Locale");
  assert.equal(i18n.t("网络出口"), "Network exit");
  assert.equal(i18n.t("同代理仅保活当前账号（防限流）"), "Keep only one account active per proxy to reduce rate limits");
  const enBanner = iso.renderSamePlatformGroupWarning({ groups: [{ providerId: "muse", providerName: "Muse", count: 2, aliases: ["a", "b"] }], totalDuplicateAccounts: 2 }, { variant: "composer" });
  assert.ok(enBanner.includes("Multiple same-platform accounts (2 Muse); concurrent sends are staggered"), enBanner);
  const enExit = iso.renderSameExitWarningBanner({ hasConflict: true, isDirect: true, exitLabel: "Direct connection", peers: [{ uuid: "p1", alias: "A" }] });
  assert.ok(enExit.includes("Shares the same network exit as A (Direct connection)"), enExit);
  assert.ok(enExit.includes("for platforms with strict risk control, assign a dedicated static proxy"));
  assert.equal(iso.resolveAccountExitKey(makeState(), { providerId: "muse" }).label, "Direct connection");
  assert.ok(extraModals.renderAddRenameModalHtml(makeState(), { kind: "add", providerId: "muse", draft: "", proxyDraft: "", proxyViaRelayDraft: false, proxyPoolIdDraft: "", proxyPoolNodeIdDraft: "", timezoneDraft: "", localeDraft: "", cookieDraft: "" }, providers[0], "inline-modal", new Map()).includes(">Match time zone</button>"));
  i18n.setLanguage("zh-CN");
}
console.log("en.ts key coverage and English copy passed.");

// ---------------------------------------------------------------------------
// 9. alma-desktop.css：新样式齐全、全部限定在桌面壳层、不碰几何红线
// ---------------------------------------------------------------------------
{
  const bodyStart = cssSource.indexOf("15b. 防封隔离提示");
  const sectionStart = cssSource.lastIndexOf("/*", bodyStart);
  const sectionEnd = cssSource.indexOf("/* --------------------------------------------------------------------------\n   16. 焦点可见环", sectionStart);
  assert.ok(bodyStart > 0 && sectionStart > 0 && sectionEnd > bodyStart, "section 15b exists before the focus-ring section");
  const section = cssSource.slice(sectionStart, sectionEnd);
  // 规则扫描前剔除注释（注释里可能出现「{」或全文冒号）。
  const rulesText = section.replace(/\/\*[\s\S]*?\*\//g, "");
  for (const selector of [
    ".desktop-shell.wx-desktop .btn.tiny",
    ".desktop-shell.wx-desktop .inline-modal .proxy-input-row > #modal-locale-input",
    ".desktop-shell.wx-desktop .inline-modal .proxy-input-row > #modal-locale-match-tz-btn",
    ".desktop-shell.wx-desktop .alma-isolation-warn {",
    ".desktop-shell.wx-desktop .alma-isolation-warn.compact {",
    ".desktop-shell.wx-desktop .alma-drawer-isolation .alma-isolation-warn {",
    ".desktop-shell.wx-desktop .alma-concurrency-warn.modal {",
    ".desktop-shell.wx-desktop .alma-concurrency-warn.composer {",
  ]) {
    assert.ok(section.includes(selector), `15b must style ${selector}`);
  }
  assert.ok(cssSource.includes(".desktop-shell.wx-desktop .wx-drawer-card.alma-drawer-isolation {"));
  assert.ok(cssSource.includes(".alma-isolation-warn-icon") && cssSource.includes(".alma-concurrency-warn-icon") && cssSource.includes(".alma-isolation-warn-action"));
  // 每条规则的选择器都以桌面壳层（或其深色变体）开头：不误伤 .wx-mobile。
  // 每条规则的选择器都以桌面壳层（或其深色变体）开头：不误伤 .wx-mobile（按括号深度 0 的逗号拆分，兼容 :is(..., ...)）。
  const splitSelectors = (selector) => {
    const parts = [];
    let depth = 0, cur = "";
    for (const ch of selector) {
      if (ch === "(") depth += 1;
      if (ch === ")") depth -= 1;
      if (ch === "," && depth === 0) { parts.push(cur); cur = ""; continue; }
      cur += ch;
    }
    parts.push(cur);
    return parts.map((p) => p.trim()).filter(Boolean);
  };
  const rules = rulesText.match(/(^|\n)([^{}\n][^{}]*)\{/g) ?? [];
  for (const raw of rules) {
    const selector = raw.replace(/^[\n{]+/, "").replace(/\s*\{$/, "").trim();
    assert.ok(selector.length > 0);
    for (const part of splitSelectors(selector)) {
      assert.ok(/^(?::root\[data-theme="dark"\] )?\.desktop-shell\.wx-desktop\b/.test(part), `every selector must be scoped to the desktop shell: ${part}`);
      assert.ok(!/wx-mobile|alma-settings-modal/.test(part), `selector must not touch mobile / settings surfaces: ${part}`);
    }
  }
  assert.equal(rules.length, 29, "all 15b rules are checked");
  // 仅消费 --mm-* 与本节私有派生量；不重新赋值受保护布局变量，不声明 @layer mm-guard。
  const customProps = [...rulesText.matchAll(/(--[a-z0-9-]+)\s*:/g)].map((m) => m[1]).filter((p, i, arr) => arr.indexOf(p) === i);
  for (const prop of customProps) {
    assert.ok(prop.startsWith("--alma-isolation-"), `15b only defines its own private derived vars, found ${prop}`);
  }
  for (const ref of rulesText.matchAll(/var\((--[a-z0-9-]+)/g)) {
    const name = ref[1];
    assert.ok(name.startsWith("--mm-") || name.startsWith("--alma-"), `unexpected token ${name}`);
    assert.ok(!["--mm-sidebar-w", "--mm-topbar-h", "--wx-rail-w", "--wx-list-w", "--wx-list-search-pl", "--wx-stage-header-pl"].includes(name), `must not touch protected layout vars: ${name}`);
  }
  assert.equal(/--mm-sidebar-w\s*:|--mm-topbar-h\s*:|--wx-rail-w\s*:|--wx-list-w\s*:/.test(rulesText), false, "protected layout variables are never reassigned");
  assert.equal(rulesText.includes("@layer"), false, "desktop css never declares @layer mm-guard");
  // 对比度：浅色 ink 在 4 套内置 card-bg × 琥珀淡底上最差 ≥ 4.5:1；深色同理。
  const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const mix = (a, b, pa) => hex(a).map((v, i) => Math.round(v * pa + hex(b)[i] * (1 - pa)));
  const lum = ([r, g, b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const contrast = (a, b) => { const [l1, l2] = [lum(a), lum(b)].sort((x, y) => y - x); return (l1 + 0.05) / (l2 + 0.05); };
  const lightInk = rulesText.match(/--alma-isolation-ink:\s*(#[0-9a-f]{6})/)?.[1];
  assert.equal(lightInk, "#92400e");
  const lightCards = ["#ffffff", "#faf8f3", "#faf6ee", "#fcfbf9"];
  const darkCards = ["#232327", "#2a2a2f", "#26272b", "#211e1b"];
  for (const card of lightCards) for (const pa of [0.10, 0.09, 0.06]) {
    assert.ok(contrast(hex(lightInk), mix("#d97706", card, pa)) >= 4.5, `light ink contrast on ${card} @ ${pa}`);
    assert.ok(contrast(hex("#b45309"), mix("#d97706", card, pa)) >= 3, `light icon contrast on ${card} @ ${pa}`);
  }
  for (const card of darkCards) for (const pa of [0.10, 0.09, 0.06]) {
    assert.ok(contrast(hex("#fbbf24"), mix("#f59e0b", card, pa)) >= 4.5, `dark ink contrast on ${card} @ ${pa}`);
    assert.ok(contrast(hex("#f59e0b"), mix("#f59e0b", card, pa)) >= 3, `dark icon contrast on ${card} @ ${pa}`);
  }
  // 深色变体把 ink / icon 指回 --alma-warn-text / --alma-warn；焦点环列表包含新按钮。
  assert.ok(rulesText.includes(':root[data-theme="dark"] .desktop-shell.wx-desktop {\n  --alma-isolation-ink: var(--alma-warn-text);\n  --alma-isolation-icon: var(--alma-warn);\n}'));
  assert.ok(cssSource.includes(", .btn.tiny, .alma-isolation-warn-action):focus-visible {"));
}
console.log("alma-desktop.css isolation styles, scoping and contrast passed.");

// ---------------------------------------------------------------------------
// 10. Round 2 · P1 凭据脱敏回归：出口标签 / 告警条 / 抽屉诊断 HTML 绝不出现密码明文片段
// ---------------------------------------------------------------------------
{
  const leaked = ["p@ss", "word", "user:", "u:p", "ss'", 'p"ss', "p#ss", "p/ss", "p ss"];
  const secretUrls = [
    "http://user:p@ss'word@proxy.example:8080",
    'http://user:p"ss@proxy.example:8080',
    "http://user:p#ss@proxy.example:8080",
    "http://user:p/ss@proxy.example:8080",
    "http://user:p ss@proxy.example:8080",
    "socks5h://u:p@ss'word@[::1]:1080",
  ];
  const expectNoLeak = (text, label) => {
    for (const frag of leaked) assert.equal(text.includes(frag), false, `${label} leaks ${JSON.stringify(frag)}: ${text}`);
  };
  for (const url of secretUrls) {
    const hostPart = url.includes("[::1]") ? "[::1]:1080" : "proxy.example:8080";
    // 严格版：只保留 scheme://***@host[:port]。
    const strict = iso.redactProxyCredentials(url);
    assert.ok(strict.includes("://***@") && strict.endsWith(hostPart), `strict redaction keeps only scheme://***@host:port for ${url}: ${strict}`);
    expectNoLeak(strict, `redactProxyCredentials(${url})`);
    // 同出口冲突：两个账号共用该代理 → 出口标签 / 告警条 / 抽屉卡均走严格脱敏。
    const a = acc({ uuid: "s1", alias: "主号", proxyUrl: url });
    const b = acc({ uuid: "s2", alias: "同线路备号", proxyUrl: url });
    const state = makeState([a, b]);
    const conflict = iso.findSameExitConflictsForAccount(state, a);
    assert.equal(conflict.hasConflict, true, `two accounts on ${url} must conflict`);
    assert.ok(conflict.exitLabel.endsWith(hostPart), `exit label keeps the host:port for ${url}: ${conflict.exitLabel}`);
    expectNoLeak(conflict.exitLabel, "exitLabel");
    expectNoLeak(iso.resolveAccountExitKey(state, a).label, "resolveAccountExitKey label");
    const banner = iso.renderSameExitWarningBanner(conflict, { compact: true });
    assert.ok(banner.includes(hostPart) && banner.includes("共用相同网络出口"));
    expectNoLeak(banner, "modal banner");
    const drawer = ux.renderDrawerRecoveryCard({ account: a, issue: null, supportsDirectMode: false, isDirectMode: false, hasDraft: false, sameExitConflict: conflict });
    assert.ok(drawer.includes("alma-drawer-isolation") && drawer.includes(hostPart));
    expectNoLeak(drawer, "drawer isolation card");
    expectNoLeak(ux.renderDrawerIsolationNotice(conflict, a), "drawer isolation notice");
  }
  // 文本级脱敏（accountHelpers）：authority 内最后一个 @ 之前的 userinfo 全部丢弃；无凭据 URL 原样保留。
  // 覆盖 `'` / `"` / `/` / socks5h / IPv6 这些 authority 不被 URL 语法截断的形态（`#` / 空白会把 authority 截断在 `user:p`，
  // 属 F1 文本函数的已知残留，不在本回归里断言；严格版与三类展示面已覆盖这两种密码）。
  const textCases = [
    "http://user:p@ss'word@proxy.example:8080",
    'http://user:p"ss@proxy.example:8080',
    "http://user:p/ss@proxy.example:8080",
    "socks5h://u:p@ss'word@[::1]:1080",
  ];
  for (const url of textCases) {
    const out = helpers.redactProxyCredentialsInText(`探测 ${url} 失败`);
    assert.ok(out.startsWith("探测 ") && out.endsWith(" 失败") && out.includes("://***@"), `text redaction keeps the surrounding text for ${url}: ${out}`);
    expectNoLeak(out, `redactProxyCredentialsInText(${url})`);
    // 弹窗测速结果框走同一文本脱敏。
    const a = acc({ uuid: "s1", alias: "主号", proxyUrl: url });
    const modalHtml = extraModals.renderAddRenameModalHtml(makeState([a]), {
      kind: "rename", account: a, draft: "", proxyDraft: url, proxyViaRelayDraft: false, proxyPoolIdDraft: "", proxyPoolNodeIdDraft: "",
      timezoneDraft: "", localeDraft: "", cookieDraft: "",
      proxyTestResult: { ok: false, latencyMs: 0, statusCode: null, targetHost: "x", usedProxy: true, message: `探测 ${url} 失败` },
    }, providers[0], "inline-modal", new Map());
    const boxStart = modalHtml.indexOf('id="proxy-test-result"');
    const testBox = modalHtml.slice(boxStart, modalHtml.indexOf("</div>", boxStart));
    assert.ok(boxStart > 0 && testBox.includes("://***@"), `proxy test result box is redacted for ${url}: ${testBox}`);
    expectNoLeak(testBox, "proxy test result box");
  }
  expectNoLeak(helpers.redactProxyCredentialsInText("a http://u:p@ss@h:1 b socks5://x:y@z:2 c"), "multiple urls in text");
  assert.equal(helpers.redactProxyCredentialsInText("无凭据 http://proxy.example:8080 原样"), "无凭据 http://proxy.example:8080 原样");
  assert.equal(helpers.redactProxyCredentialsInText(""), "");
  assert.equal(helpers.redactProxyCredentialsInText(null), "");
  // 其余严格版边界：无凭据原样、空串、模板片段、无 scheme 的 user:pass@host:port 简写。
  assert.equal(iso.redactProxyCredentials("http://proxy.example:8080"), "http://proxy.example:8080");
  assert.equal(iso.redactProxyCredentials(""), "");
  assert.equal(iso.redactProxyCredentials(null), "");
  assert.equal(iso.redactProxyCredentials(undefined), "");
  expectNoLeak(iso.redactProxyCredentials("http://user:{rand}@proxy.example:8080"), "template url");
  assert.equal(iso.redactProxyCredentials("user:p@ss'word@proxy.example:8080"), "***@proxy.example:8080");
}
console.log("Round 2 · credential redaction (strict / text / exitLabel / banner / drawer) passed.");

// ---------------------------------------------------------------------------
// 11. Round 2 · P2 BCP-47 收紧 + 端口十进制规范化
// ---------------------------------------------------------------------------
{
  assert.equal(iso.isValidLocaleTag("en-a"), false, "1-letter region is not BCP-47");
  assert.equal(iso.normalizeLocaleInput("en-a"), "");
  assert.equal(iso.normalizeLocaleInput("en-US-Latn"), "", "script subtag after region is not well-formed");
  assert.equal(iso.normalizeLocaleInput("english"), "", "language subtag must be 2–3 letters");
  assert.equal(iso.isValidLocaleTag("en-US-Latn"), false);
  assert.equal(iso.isValidLocaleTag("english"), false);
  assert.equal(iso.normalizeLocaleInput("en-US-x"), "", "private-use singleton needs a subtag");
  assert.equal(iso.normalizeLocaleInput("en-a-foo-a-bar"), "", "duplicate singleton");
  assert.equal(iso.normalizeLocaleInput("zh-Hans-CN-x-a-x-b"), "zh-Hans-CN-x-a-x-b", "private-use x singletons may repeat");
  for (const tag of ["en-US", "zh-Hant-TW", "de-CH-1996", "ja", "en", "zh-Hans-CN", "en-US-x-foo", "yue-Hant-HK", "sl-rozaj-biske", "de-CH-1901"]) {
    assert.equal(iso.isValidLocaleTag(tag), true, `${tag} must be valid`);
    assert.equal(iso.normalizeLocaleInput(tag), tag, `${tag} must normalize to itself`);
  }
  assert.equal(iso.normalizeLocaleInput("EN-us"), "en-US");
  assert.equal(iso.normalizeLocaleInput("zh_hant_tw"), "zh-Hant-TW");
  assert.equal(iso.normalizeLocaleInput(" de-ch-1996 "), "de-CH-1996");

  // 端口按十进制整数规范化：前导零不影响同出口判定；0 / > 65535 视为非法（回退原文，不误判）。
  const same = (a, b) => iso.findSamePlatformExitConflicts(makeState([acc({ proxyUrl: a })]), { providerId: "muse", proxyUrl: b }).hasConflict;
  assert.equal(same("http://proxy.example:08080", "http://proxy.example:8080"), true);
  assert.equal(same("http://proxy.example:8080", "http://proxy.example:08080"), true);
  assert.equal(same("socks5://proxy.example:01080", "socks5://proxy.example:1080"), true);
  assert.equal(same("http://u:p@proxy.example:00080", "http://u:p@proxy.example:80"), true);
  assert.equal(same("http://proxy.example:8080", "http://proxy.example:8081"), false);
  assert.equal(same("http://proxy.example:65536", "http://proxy.example:65536"), true, "invalid ports fall back to the raw lowercased string, which still only equals itself");
  assert.equal(same("http://proxy.example:65536", "http://proxy.example:0"), false);
  assert.equal(iso.resolveAccountExitKey(makeState(), { providerId: "muse", proxyUrl: "http://proxy.example:08080" }).key, "http://proxy.example:8080");
}
console.log("Round 2 · BCP-47 tightening and decimal port normalization passed.");

// ---------------------------------------------------------------------------
// 12. Round 2 · P3 群聊并发口径：直接执行 main.ts 中的纯函数（transpile 后注入依赖），对齐后端派发逻辑
// ---------------------------------------------------------------------------
{
  const ts = (await import("typescript")).default;
  const fnSrc = (signature) => mainSource.match(new RegExp(`${signature.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[\\s\\S]*?\\n\\}`))?.[0] ?? "";
  const sources = `${fnSrc("function isGroupMemberDispatchable(")}\n${fnSrc("function detectGroupComposerConcurrency(")}`;
  assert.ok(sources.includes("function detectGroupComposerConcurrency(") && sources.includes("function isGroupMemberDispatchable("), "both helpers are extracted from main.ts");
  const js = ts.transpileModule(sources, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
  const detectGroupComposerConcurrency = new Function(
    "resolveMemberMeta", "sameAccountKey", "extractComposerAtMentions", "detectSamePlatformGroupConcurrency", "resolveProviderShortNameForWarning", "resolveMemberCategory", "isExternalProviderId",
    `${js}\nreturn detectGroupComposerConcurrency;`
  )(helpers.resolveMemberMeta, helpers.sameAccountKey, extractComposerAtMentions, iso.detectSamePlatformGroupConcurrency, (state, pid) => localizeProviderShortName(state.providers.find((p) => p.id === pid)), helpers.resolveMemberCategory, helpers.isExternalProviderId);

  const key = (uuid, providerId = "muse") => ({ providerId, uuid });
  const ext = { id: "ext-1", kind: "openai_api", name: "GPT", baseUrl: "https://api.example.com", apiKey: "k", model: "gpt", command: "", args: [], workdir: "" };
  const state = makeState(
    [
      acc({ uuid: "m1", alias: "Muse A" }),
      acc({ uuid: "m2", alias: "Muse B" }),
      acc({ uuid: "m3", alias: "Muse C", authState: "logged_out" }),
      acc({ uuid: "m4", alias: "Muse D" }),
      acc({ uuid: "h1", providerId: "hark", alias: "Hark A" }),
      acc({ uuid: "h2", providerId: "hark", alias: "Hark B" }),
      acc({ uuid: "x1", providerId: "momo", alias: "Momo A" }),
    ],
    [],
    {
      providers: [providers[0], { ...providers[1], enabled: false }, providers[2]],
      accountErrors: [{ providerId: "muse", uuid: "m4", message: "net::ERR_TUNNEL_CONNECTION_FAILED" }],
      externalAgents: [ext],
    }
  );
  const members = [key("m1"), key("m2"), key("m3"), key("m4"), key("h1", "hark"), key("h2", "hark"), key("x1", "momo"), key("ext-1", "api")];
  const group = { id: "g", name: "g", createdAtMs: 1, messages: [], sharedContext: "", sharedSkills: [], memberRoles: [], members };
  const composerMembers = members.map((m) => ({ key: m, alias: helpers.resolveMemberMeta(state, m).alias, providerShort: memberProviderTag(m.providerId) }));
  const run = (params) => detectGroupComposerConcurrency(state, group, { draft: "", selectedTargets: [], selectedAutoChannelIds: [], composerMembers, ...params });
  const summary = (warn) => (warn ? warn.groups.map((g) => `${g.providerName}:${g.count}[${g.aliases.join(",")}]`).join("|") : null);

  // 可派发成员 = 已登录 + 平台启用 + 无页面异常：m3 登出 / m4 页面异常 / h1 h2 平台禁用 / x1 平台不存在 均被排除，api 成员不计。
  assert.equal(summary(run({ workflowMode: "parallel" })), "Muse:2[Muse A,Muse B]", "default dispatch only counts dispatchable accounts");
  // 指挥官模式：无显式 @ / 点选 / 有效自动通道时后端首轮只发指挥官 → 不报。
  assert.equal(run({ workflowMode: "commander" }), null, "commander mode without explicit targets must not warn");
  assert.equal(run({ workflowMode: "commander", selectedAutoChannelIds: ["hark"] }), null, "a stale auto channel (disabled provider) must not push the commander default into the explicit branch either");
  // 指挥官模式下的显式目标仍并发派发给被指定的成员。
  assert.equal(summary(run({ workflowMode: "commander", draft: "@Muse A @Muse B 请评审" })), "Muse:2[Muse A,Muse B]");
  assert.equal(summary(run({ workflowMode: "commander", selectedTargets: [key("m1"), key("m2")] })), "Muse:2[Muse A,Muse B]");
  assert.equal(summary(run({ workflowMode: "commander", draft: "@全体成员 开始" })), "Muse:2[Muse A,Muse B]", "@all still fans out in commander mode");
  // 评审流串行。
  assert.equal(run({ workflowMode: "review", draft: "@Muse A @Muse B" }), null);
  assert.equal(run({ workflowMode: "review", selectedTargets: [key("m1"), key("m2")] }), null);
  // 页面异常 / 禁用平台成员被 @ 时按不可派发处理。
  assert.equal(run({ draft: "@Muse A @Muse D " }), null, "a page-error member is not dispatched, so no pair");
  assert.equal(run({ draft: "@Hark A @Hark B " }), null, "members of a disabled provider are not dispatched");
  assert.equal(run({ draft: "@Momo A @Muse A " }), null, "an account whose provider is missing from the snapshot is not dispatched");
  assert.equal(summary(run({ draft: "@Muse A @Muse B " })), "Muse:2[Muse A,Muse B]");
  assert.equal(run({ draft: "@Muse C @Muse A " }), null, "a logged-out member is not dispatched");
  // 自动单选通道：有效通道每类仅 1 号 → 不计入并发；与点选类别互斥；残留失效通道不再触发点选分支。
  assert.equal(run({ workflowMode: "parallel", selectedAutoChannelIds: ["muse"] }), null, "a valid auto channel picks one account per category");
  assert.equal(run({ workflowMode: "parallel", selectedTargets: [key("m1")], selectedAutoChannelIds: ["muse"] }), null, "auto channel conflicting with the selected category is dropped, the single selected account remains");
  assert.equal(run({ workflowMode: "parallel", selectedTargets: [key("m1")] }), null);
  assert.equal(summary(run({ workflowMode: "parallel", selectedTargets: [key("m1"), key("m2")] })), "Muse:2[Muse A,Muse B]");
  assert.equal(summary(run({ workflowMode: "parallel", selectedAutoChannelIds: ["hark"] })), "Muse:2[Muse A,Muse B]", "a stale auto channel id alone falls back to the default (all dispatchable members), not to an empty explicit branch");
  assert.equal(run({ workflowMode: "parallel", selectedTargets: [key("m1")], selectedAutoChannelIds: ["hark", "momo"] }), null, "stale auto channels beside a selected target keep the explicit branch");
  assert.equal(run({ workflowMode: "parallel", selectedAutoChannelIds: ["api"] }), null, "api / cli auto channels never count as same-platform web accounts");
  // 不在群里的点选成员被忽略：全是陌生 key 时回落到默认分支，向有效点选成员派发时不计入陌生 key。
  assert.equal(summary(run({ workflowMode: "parallel", selectedTargets: [key("zzz")] })), "Muse:2[Muse A,Muse B]", "unknown selected targets are dropped and the default applies");
  assert.equal(summary(run({ workflowMode: "parallel", selectedTargets: [key("zzz"), key("m1")] })), null);
}
console.log("Round 2 · group composer concurrency parity with backend dispatch passed.");

// ---------------------------------------------------------------------------
// 13. Round 2 · P3 国际化：两条后端报错原文映射
// ---------------------------------------------------------------------------
{
  for (const key of [
    "语言标签格式无效，请使用 BCP-47 格式（例如 en-US、zh-CN、ja-JP、zh-Hant-TW）",
    "请先处理 UUID 归属冲突后再修改代理、时区或语言",
  ]) {
    assert.ok(Object.hasOwn(english, key), `en.ts must map backend error ${JSON.stringify(key)}`);
    assert.ok(english[key].trim().length > 0);
  }
  assert.equal(
    mainSource.split('"语言标签格式无效，请使用 BCP-47 格式（例如 en-US、zh-CN、ja-JP、zh-Hant-TW）"').length - 1,
    0,
    "main.ts never hardcodes the backend copy; it is rendered through tBackend"
  );
  i18n.setLanguage("en");
  assert.equal(i18n.tBackend("语言标签格式无效，请使用 BCP-47 格式（例如 en-US、zh-CN、ja-JP、zh-Hant-TW）"), "Invalid language tag. Use BCP-47 format (e.g. en-US, zh-CN, ja-JP, zh-Hant-TW)");
  assert.equal(i18n.tBackend("请先处理 UUID 归属冲突后再修改代理、时区或语言"), "Resolve the account ID conflict before changing the proxy, time zone or language");
  // 弹窗错误框走 tBackend：非法 locale 由后端报错后以英文展示。
  const errModal = extraModals.renderAddRenameModalHtml(makeState(), { kind: "add", providerId: "muse", draft: "", proxyDraft: "", proxyViaRelayDraft: false, proxyPoolIdDraft: "", proxyPoolNodeIdDraft: "", timezoneDraft: "", localeDraft: "english", cookieDraft: "", error: "语言标签格式无效，请使用 BCP-47 格式（例如 en-US、zh-CN、ja-JP、zh-Hant-TW）" }, providers[0], "inline-modal", new Map());
  assert.ok(errModal.includes('<div id="modal-error-box" class="update-error-box" role="alert">Invalid language tag. Use BCP-47 format (e.g. en-US, zh-CN, ja-JP, zh-Hant-TW)</div>'));
  assert.ok(errModal.includes('value="english"'), "the invalid draft is kept in the input so the user can fix it");
  i18n.setLanguage("zh-CN");
}
console.log("Round 2 · backend error i18n passed.");

console.log("\nAll isolation hardening checks passed.");
