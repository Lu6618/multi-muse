import { escapeHtml, t, tHtml } from "../i18n";
import type { AccountRecord, ManagerSnapshot, ProviderId, ProxyPool, SubscriptionNode } from "../types";
import { sidebarAccountName } from "./accountHelpers";

/**
 * 前端防封隔离审计工具（Wave 1 · Worker F1 · 纯函数、零副作用）。
 *
 * 三块能力：
 * 1. 区域语言（Locale）预设与按时区智能推荐（`LOCALE_PRESETS` / `suggestLocaleForTimezone` / `normalizeLocaleInput`）。
 * 2. 同平台同出口冲突审计：与 Rust `session_manager::normalized_proxy_group`（mod.rs）同口径，
 *    把一个账号（或新建弹窗里的草稿）解析为「网络出口键」，再在 `state.accounts` 里找同平台同出口的同伴。
 * 3. 同平台群聊并发防撞检测：按 `providerId` 聚合群成员，提示「并发已错峰、建议跨平台协同」。
 *
 * 口径对齐说明（与 Rust 的差异均为「宁可不报、绝不误报」方向）：
 * - 节点哈希：64 位 FNV-1a（`BigInt`），offset `14695981039346656037`、prime `1099511628211`、`(1n << 64n) - 1n` 掩码，
 *   与 `proxy_bridge::hash_pool_node_index` 逐字节一致（`hashPoolNodeIndex`）。
 * - 静态节点列表：Rust 在 sidecar 运行时取 `get_pool_local_nodes`，否则取可运行的订阅节点；前端只有后者，
 *   两者 node_id 同源（`stable_node_id`），因此这里统一用 `enabled && !unsupported` 的订阅节点，顺序与 Rust 一致（手动代理在前）。
 * - 尚无 uuid 的新建草稿：无法哈希。仅 1 个有效节点的单节点池可直接判定；多节点池返回 `pool:<poolId>:auto`，
 *   该键只与同样未解析的草稿相等，不会与任何已存账号误判。
 * - `{rand}` / `{session}` / `{account}` 等账号级模板：池内任一手动代理含模板 → 整池视为动态（与 Rust 一致）；
 *   手动代理 URL 含 `{rand}` → 动态；含需 uuid 展开的模板但草稿尚无 uuid → 视作动态独立。
 *
 * 所有动态文本在渲染函数内一律经 `escapeHtml()`；对外只返回 HTML 字符串。
 */

/* --------------------------------------------------------------------------
 * 1. 区域语言（Locale）预设与按时区推荐
 * -------------------------------------------------------------------------- */

export interface LocalePreset {
  /** BCP-47 语言标签（规范大小写）。 */
  code: string;
  /** 展示名（原生语言名，不参与翻译）。 */
  label: string;
}

export const LOCALE_PRESETS: readonly LocalePreset[] = [
  { code: "en-US", label: "English (US)" },
  { code: "en-GB", label: "English (UK)" },
  { code: "ja-JP", label: "日本語" },
  { code: "zh-CN", label: "简体中文" },
  { code: "zh-TW", label: "繁體中文" },
  { code: "ko-KR", label: "한국어" },
  { code: "de-DE", label: "Deutsch" },
  { code: "fr-FR", label: "Français" },
  { code: "en-SG", label: "English (Singapore)" },
];

/** IANA 时区 → BCP-47 locale（键统一小写；按地区分组书写，便于维护）。 */
const LOCALE_BY_ZONE: ReadonlyMap<string, string> = (() => {
  const map = new Map<string, string>();
  const add = (locale: string, zones: string): void => {
    for (const zone of zones.split(/\s+/)) {
      if (zone) map.set(zone.toLowerCase(), locale);
    }
  };
  add("en-US", `
    America/New_York America/Detroit America/Kentucky/Louisville America/Kentucky/Monticello
    America/Indiana/Indianapolis America/Indiana/Knox America/Indiana/Marengo America/Indiana/Petersburg
    America/Indiana/Tell_City America/Indiana/Vevay America/Indiana/Vincennes America/Indiana/Winamac
    America/Chicago America/Menominee America/North_Dakota/New_Salem America/North_Dakota/Center
    America/North_Dakota/Beulah America/Denver America/Boise America/Phoenix America/Los_Angeles
    America/Anchorage America/Juneau America/Sitka America/Metlakatla America/Yakutat America/Nome
    America/Adak America/Honolulu`);
  add("en-CA", `
    America/Toronto America/Vancouver America/Edmonton America/Winnipeg America/Halifax America/St_Johns
    America/Regina America/Swift_Current America/Whitehorse America/Yellowknife America/Iqaluit
    America/Moncton America/Glace_Bay America/Blanc-Sablon America/Creston America/Dawson
    America/Fort_Nelson America/Inuvik America/Pangnirtung America/Rainy_River America/Rankin_Inlet
    America/Resolute America/Thunder_Bay America/Cambridge_Bay`);
  add("es-MX", `
    America/Mexico_City America/Cancun America/Hermosillo America/Mazatlan America/Merida
    America/Monterrey America/Tijuana America/Chihuahua America/Ojinaga America/Matamoros
    America/Ciudad_Juarez America/Bahia_Banderas`);
  add("pt-BR", `
    America/Sao_Paulo America/Fortaleza America/Recife America/Manaus America/Bahia America/Belem
    America/Cuiaba America/Campo_Grande America/Noronha America/Porto_Velho America/Boa_Vista
    America/Rio_Branco America/Araguaina America/Maceio`);
  add("es-AR", "America/Buenos_Aires America/Argentina/Buenos_Aires America/Argentina/Cordoba America/Argentina/Mendoza");
  add("es-CL", "America/Santiago America/Punta_Arenas");
  add("es-CO", "America/Bogota");
  add("es-PE", "America/Lima");
  add("es-VE", "America/Caracas");
  add("es-EC", "America/Guayaquil");
  add("es-BO", "America/La_Paz");
  add("es-UY", "America/Montevideo");
  add("es-PY", "America/Asuncion");
  add("es-CU", "America/Havana");
  add("es-GT", "America/Guatemala");
  add("es-PA", "America/Panama");
  add("es-CR", "America/Costa_Rica");
  add("es-HN", "America/Tegucigalpa");
  add("es-NI", "America/Managua");
  add("es-SV", "America/San_Salvador");
  add("es-DO", "America/Santo_Domingo");
  add("en-TT", "America/Port_of_Spain");
  add("en-JM", "America/Kingston");
  add("ht-HT", "America/Port-au-Prince");
  add("ja-JP", "Asia/Tokyo");
  add("ko-KR", "Asia/Seoul");
  add("zh-CN", "Asia/Shanghai Asia/Chongqing Asia/Harbin Asia/Urumqi Asia/Kashgar");
  add("zh-TW", "Asia/Taipei Asia/Hong_Kong");
  add("zh-MO", "Asia/Macau");
  add("en-SG", "Asia/Singapore");
  add("ms-MY", "Asia/Kuala_Lumpur Asia/Kuching");
  add("th-TH", "Asia/Bangkok");
  add("id-ID", "Asia/Jakarta Asia/Makassar Asia/Jayapura Asia/Pontianak");
  add("en-PH", "Asia/Manila");
  add("vi-VN", "Asia/Ho_Chi_Minh");
  add("km-KH", "Asia/Phnom_Penh");
  add("lo-LA", "Asia/Vientiane");
  add("my-MM", "Asia/Yangon");
  add("en-IN", "Asia/Kolkata Asia/Calcutta");
  add("si-LK", "Asia/Colombo");
  add("bn-BD", "Asia/Dhaka");
  add("ne-NP", "Asia/Kathmandu");
  add("dz-BT", "Asia/Thimphu");
  add("ur-PK", "Asia/Karachi");
  add("uz-UZ", "Asia/Tashkent Asia/Samarkand");
  add("kk-KZ", "Asia/Almaty Asia/Qostanay Asia/Aqtobe Asia/Aqtau Asia/Atyrau Asia/Oral");
  add("ky-KG", "Asia/Bishkek");
  add("tg-TJ", "Asia/Dushanbe");
  add("tk-TM", "Asia/Ashgabat");
  add("az-AZ", "Asia/Baku");
  add("ka-GE", "Asia/Tbilisi");
  add("hy-AM", "Asia/Yerevan");
  add("fa-IR", "Asia/Tehran");
  add("ar-IQ", "Asia/Baghdad");
  add("ar-SA", "Asia/Riyadh");
  add("ar-KW", "Asia/Kuwait");
  add("ar-QA", "Asia/Qatar");
  add("ar-AE", "Asia/Dubai");
  add("ar-OM", "Asia/Muscat");
  add("ar-YE", "Asia/Aden");
  add("ar-JO", "Asia/Amman");
  add("ar-LB", "Asia/Beirut");
  add("ar-SY", "Asia/Damascus");
  add("he-IL", "Asia/Jerusalem");
  add("el-CY", "Asia/Nicosia");
  add("mn-MN", "Asia/Ulaanbaatar Asia/Ulan_Bator");
  add("en-GB", "Europe/London Europe/Belfast");
  add("en-IE", "Europe/Dublin");
  add("de-DE", "Europe/Berlin");
  add("de-AT", "Europe/Vienna");
  add("de-CH", "Europe/Zurich");
  add("lb-LU", "Europe/Luxembourg");
  add("fr-FR", "Europe/Paris");
  add("fr-BE", "Europe/Brussels");
  add("fr-MC", "Europe/Monaco");
  add("ca-AD", "Europe/Andorra");
  add("es-ES", "Europe/Madrid Europe/Canary Africa/Ceuta");
  add("pt-PT", "Europe/Lisbon Europe/Azores Europe/Madeira");
  add("it-IT", "Europe/Rome");
  add("nl-NL", "Europe/Amsterdam");
  add("da-DK", "Europe/Copenhagen");
  add("nb-NO", "Europe/Oslo");
  add("sv-SE", "Europe/Stockholm");
  add("fi-FI", "Europe/Helsinki");
  add("pl-PL", "Europe/Warsaw");
  add("cs-CZ", "Europe/Prague");
  add("sk-SK", "Europe/Bratislava");
  add("hu-HU", "Europe/Budapest");
  add("ro-RO", "Europe/Bucharest");
  add("bg-BG", "Europe/Sofia");
  add("el-GR", "Europe/Athens");
  add("sr-RS", "Europe/Belgrade");
  add("hr-HR", "Europe/Zagreb");
  add("sl-SI", "Europe/Ljubljana");
  add("bs-BA", "Europe/Sarajevo");
  add("mk-MK", "Europe/Skopje");
  add("sq-AL", "Europe/Tirane");
  add("sr-ME", "Europe/Podgorica");
  add("lt-LT", "Europe/Vilnius");
  add("lv-LV", "Europe/Riga");
  add("et-EE", "Europe/Tallinn");
  add("be-BY", "Europe/Minsk");
  add("uk-UA", "Europe/Kyiv Europe/Kiev");
  add("ro-MD", "Europe/Chisinau");
  add("ru-RU", "Europe/Moscow Europe/Kaliningrad Europe/Samara Europe/Volgograd Europe/Saratov Europe/Astrakhan Europe/Ulyanovsk Europe/Kirov Europe/Simferopol");
  add("tr-TR", "Europe/Istanbul");
  add("mt-MT", "Europe/Malta");
  add("gv-IM", "Europe/Isle_of_Man");
  add("en-JE", "Europe/Jersey");
  add("en-GG", "Europe/Guernsey");
  add("en-GI", "Europe/Gibraltar");
  add("fo-FO", "Europe/Faroe");
  add("en-ZA", "Africa/Johannesburg");
  add("en-NG", "Africa/Lagos");
  add("sw-KE", "Africa/Nairobi");
  add("ar-EG", "Africa/Cairo");
  add("ar-MA", "Africa/Casablanca");
  add("ar-DZ", "Africa/Algiers");
  add("ar-TN", "Africa/Tunis");
  add("ar-LY", "Africa/Tripoli");
  add("ar-SD", "Africa/Khartoum");
  add("am-ET", "Africa/Addis_Ababa");
  add("en-GH", "Africa/Accra");
  add("fr-CI", "Africa/Abidjan");
  add("fr-SN", "Africa/Dakar");
  add("fr-CD", "Africa/Kinshasa");
  add("pt-AO", "Africa/Luanda");
  add("pt-MZ", "Africa/Maputo");
  add("sw-TZ", "Africa/Dar_es_Salaam");
  add("en-UG", "Africa/Kampala");
  add("en-ZW", "Africa/Harare");
  add("en-ZM", "Africa/Lusaka");
  add("en-BW", "Africa/Gaborone");
  add("en-NA", "Africa/Windhoek");
  add("en-MW", "Africa/Blantyre");
  add("en-LS", "Africa/Maseru");
  add("en-SZ", "Africa/Mbabane");
  add("rw-RW", "Africa/Kigali");
  add("rn-BI", "Africa/Bujumbura");
  add("fr-GA", "Africa/Libreville");
  add("fr-CF", "Africa/Bangui");
  add("fr-TD", "Africa/Ndjamena");
  add("fr-CG", "Africa/Brazzaville");
  add("fr-GN", "Africa/Conakry");
  add("fr-ML", "Africa/Bamako");
  add("fr-NE", "Africa/Niamey");
  add("fr-BF", "Africa/Ouagadougou");
  add("fr-TG", "Africa/Lome");
  add("fr-BJ", "Africa/Cotonou Africa/Porto-Novo");
  add("es-GQ", "Africa/Malabo");
  add("so-SO", "Africa/Mogadishu");
  add("fr-DJ", "Africa/Djibouti");
  add("ti-ER", "Africa/Asmara");
  add("en-SS", "Africa/Juba");
  add("ar-EH", "Africa/El_Aaiun");
  add("pt-ST", "Africa/Sao_Tome");
  add("en-SL", "Africa/Freetown");
  add("en-LR", "Africa/Monrovia");
  add("en-GM", "Africa/Banjul");
  add("pt-GW", "Africa/Bissau");
  add("pt-CV", "Africa/Praia");
  add("en-NZ", "Pacific/Auckland Pacific/Chatham");
  add("en-FJ", "Pacific/Fiji");
  add("en-PG", "Pacific/Port_Moresby");
  add("en-SB", "Pacific/Guadalcanal");
  add("en-VU", "Pacific/Efate");
  add("mi-NZ", "Pacific/Wallis");
  add("ty-PF", "Pacific/Tahiti");
  add("en-AS", "Pacific/Pago_Pago");
  add("en-GU", "Pacific/Guam");
  add("en-MH", "Pacific/Majuro Pacific/Kwajalein");
  add("en-KI", "Pacific/Tarawa");
  add("en-TV", "Pacific/Funafuti");
  add("en-TO", "Pacific/Tongatapu");
  add("en-WS", "Pacific/Apia");
  add("rar-CK", "Pacific/Rarotonga");
  return map;
})();

/** 前缀兜底规则（小写匹配）。 */
const LOCALE_BY_ZONE_PREFIX: ReadonlyArray<readonly [string, string]> = [
  ["australia/", "en-AU"],
  ["us/", "en-US"],
  ["indian/", "en-IO"],
];

/**
 * 根据 IANA 时区推荐匹配的 BCP-47 locale（如 `America/Los_Angeles` → `en-US`、`Asia/Tokyo` → `ja-JP`）。
 * `UTC` / `Etc/*` 等无地区语义或未知时区返回 `null`。
 */
export function suggestLocaleForTimezone(tz: string | null | undefined): string | null {
  const zone = (tz ?? "").trim().toLowerCase();
  if (!zone) return null;
  const exact = LOCALE_BY_ZONE.get(zone);
  if (exact) return exact;
  for (const [prefix, locale] of LOCALE_BY_ZONE_PREFIX) {
    if (zone.startsWith(prefix)) return locale;
  }
  return null;
}

/**
 * BCP-47 well-formedness（RFC 5646 §2.2.9，比 `Intl` 更严格、与 Rust 侧校验同口径）：
 * `language ["-" script] ["-" region] *("-" variant) *("-" extension) ["-" privateuse]`，顺序不可颠倒；
 * - language：2–3 位字母；script：4 位字母；region：2 位字母或 3 位数字；
 * - variant：5–8 位字母数字，或数字开头的 4 位；
 * - extension：单字符 singleton（非 x）后接 ≥ 1 个 2–8 位字母数字，singleton 不得重复；
 * - privateuse：`x` 后接 ≥ 1 个 1–8 位字母数字。
 * 单字符子标签（如 `en-a`）、乱序（如 `en-US-Latn`）、空段（如 `en-`）均判非法。
 */
function isWellFormedLocaleTag(tag: string): boolean {
  const parts = tag.split("-");
  if (parts.some((p) => p.length === 0)) return false;
  let i = 0;
  if (!/^[A-Za-z]{2,3}$/.test(parts[i++])) return false;
  if (i < parts.length && /^[A-Za-z]{4}$/.test(parts[i])) i += 1;
  if (i < parts.length && /^([A-Za-z]{2}|\d{3})$/.test(parts[i])) i += 1;
  while (i < parts.length && /^([A-Za-z0-9]{5,8}|\d[A-Za-z0-9]{3})$/.test(parts[i])) i += 1;
  const singletons = new Set<string>();
  while (i < parts.length && parts[i].length === 1 && !/^x$/i.test(parts[i])) {
    const singleton = parts[i++].toLowerCase();
    if (singletons.has(singleton)) return false;
    singletons.add(singleton);
    let subtags = 0;
    while (i < parts.length && /^[A-Za-z0-9]{2,8}$/.test(parts[i])) {
      i += 1;
      subtags += 1;
    }
    if (subtags === 0) return false;
  }
  if (i < parts.length && /^x$/i.test(parts[i])) {
    i += 1;
    let subtags = 0;
    while (i < parts.length && /^[A-Za-z0-9]{1,8}$/.test(parts[i])) {
      i += 1;
      subtags += 1;
    }
    if (subtags === 0) return false;
  }
  return i === parts.length;
}

/** 第二道防线：引擎（ICU）也必须接受该标签；无 `Intl` 的环境仅依赖结构校验。 */
function isAcceptedByIntl(candidate: string): boolean {
  if (typeof Intl === "undefined" || typeof Intl.DateTimeFormat !== "function") return true;
  try {
    new Intl.DateTimeFormat(candidate);
    return true;
  } catch {
    return false;
  }
}

function cleanLocaleTag(raw: string | null | undefined): string {
  return (raw ?? "")
    .trim()
    .replace(/_/g, "-")
    .split(/[;,@]/)[0]
    .trim();
}

/** 是否为合法 BCP-47 语言标签（如 `en-US` / `zh-Hant-TW` / `ja`）：结构校验 + `Intl.DateTimeFormat` 兑底。 */
export function isValidLocaleTag(raw: string | null | undefined): boolean {
  const tag = cleanLocaleTag(raw);
  if (tag === "" || !isWellFormedLocaleTag(tag)) return false;
  return isAcceptedByIntl(canonicalizeLocaleTag(tag));
}

/** 规范大小写：语言小写、脚本首字母大写、地区大写、其余小写（与 `Intl.Locale` 的 `maximize` 结果一致）。 */
function canonicalizeLocaleTag(tag: string): string {
  const out: string[] = [];
  let inExtension = false;
  tag.split("-").forEach((part, idx) => {
    if (idx === 0) {
      out.push(part.toLowerCase());
      return;
    }
    if (inExtension || part.length === 1) {
      inExtension = true;
      out.push(part.toLowerCase());
      return;
    }
    if (part.length === 4 && /^[A-Za-z]+$/.test(part)) {
      out.push(part[0].toUpperCase() + part.slice(1).toLowerCase());
      return;
    }
    if ((part.length === 2 && /^[A-Za-z]{2}$/.test(part)) || (part.length === 3 && /^\d{3}$/.test(part))) {
      out.push(part.toUpperCase());
      return;
    }
    out.push(part.toLowerCase());
  });
  return out.join("-");
}

/**
 * 规范化用户输入的 locale：去空白、`_` → `-`、截断 `,` / `;` / `@` 之后的修饰，
 * 通过 BCP-47 结构校验与 `Intl` 兑底后规范大小写（`en-us` → `en-US`）。
 * 空或不合法一律返回 `""`（视为跟随系统，避免非法值流入 WebView / 引擎）。
 */
export function normalizeLocaleInput(raw: string | null | undefined): string {
  const tag = cleanLocaleTag(raw);
  if (tag === "" || !isWellFormedLocaleTag(tag)) return "";
  const canonical = canonicalizeLocaleTag(tag);
  return isAcceptedByIntl(canonical) ? canonical : "";
}

/* --------------------------------------------------------------------------
 * 2. 同平台同出口冲突审计（与 Rust `normalized_proxy_group` 同口径）
 * -------------------------------------------------------------------------- */

const FNV1A64_OFFSET_BASIS = 14695981039346656037n;
const FNV1A64_PRIME = 1099511628211n;
const U64_MASK = (1n << 64n) - 1n;

/** 64 位 FNV-1a（UTF-8 字节），与 Rust `proxy_bridge::hash_pool_node_index` 的哈希过程逐字节一致。 */
export function fnv1a64(input: string): bigint {
  let hash = FNV1A64_OFFSET_BASIS;
  for (const byte of new TextEncoder().encode(input ?? "")) {
    hash ^= BigInt(byte);
    hash = (hash * FNV1A64_PRIME) & U64_MASK;
  }
  return hash;
}

/** 账号在池内静态候选列表中的自动分配下标（Rust `hash_pool_node_index` 同口径；`len <= 0` 返回 0）。 */
export function hashPoolNodeIndex(accountUuid: string, len: number): number {
  if (!Number.isFinite(len) || len <= 0) return 0;
  return Number(fnv1a64(accountUuid ?? "") % BigInt(Math.trunc(len)));
}

const ACCOUNT_TEMPLATE_PATTERNS: readonly string[] = [
  "{session}",
  "{rand}",
  "{account}",
  "{provider}",
  "{uuid}",
  "{short_uuid}",
  "{alias}",
];
/** 必须依赖 uuid 才能展开的模板（草稿尚无 uuid 时视作动态独立）。 */
const UUID_DEPENDENT_TEMPLATES: readonly string[] = ["{session}", "{account}", "{uuid}", "{short_uuid}", "{alias}"];

/** `%7B` / `%7b` → `{`，`%7D` / `%7d` → `}`（Rust `unescape_template_braces`）。 */
function unescapeTemplateBraces(raw: string): string {
  return raw.replace(/%7B/gi, "{").replace(/%7D/gi, "}");
}

/** URL 是否含 `{rand}` 随机模板（大小写不敏感、识别 URL 编码花括号）。 */
export function proxyUrlHasRandTemplate(raw: string | null | undefined): boolean {
  return unescapeTemplateBraces(raw ?? "").toLowerCase().includes("{rand}");
}

/** URL 是否含任一账号级模板（Rust `proxy_url_has_account_template` 同列表）。 */
export function proxyUrlHasAccountTemplate(raw: string | null | undefined): boolean {
  const lower = unescapeTemplateBraces(raw ?? "").toLowerCase();
  return ACCOUNT_TEMPLATE_PATTERNS.some((pat) => lower.includes(pat));
}

function templateNeedsUuid(lower: string): boolean {
  return UUID_DEPENDENT_TEMPLATES.some((pat) => lower.includes(pat));
}

/** Rust `sanitize_proxy_session_part`：仅保留 `[A-Za-z0-9._-]`，其余替换为 `_`，去首尾 `_`，空则回退。 */
function sanitizeProxySessionPart(raw: string, fallback: string): string {
  const clean = raw.trim().replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+/, "").replace(/_+$/, "");
  return clean || fallback;
}

interface TemplateContext {
  providerId: string;
  uuid: string;
  alias: string | null | undefined;
  sessionNonce: string | null | undefined;
}

/** Rust `resolve_proxy_url_template_with_session(.., expand_rand = false)`（`{rand}` 原样保留）。 */
function resolveProxyUrlTemplate(raw: string, ctx: TemplateContext): string {
  const restored = unescapeTemplateBraces(raw);
  if (!restored.includes("{")) return restored;
  const prov = sanitizeProxySessionPart(ctx.providerId.toLowerCase(), "agent");
  const uid = sanitizeProxySessionPart(ctx.uuid, "00000000");
  let shortUid = uid.replace(/-/g, "").slice(0, 8);
  if (!shortUid) shortUid = uid;
  const accountSlug = `${prov}.${shortUid}`;
  const aliasSlug = ctx.alias ? sanitizeProxySessionPart(ctx.alias, shortUid) : shortUid;
  let sessionSlug = shortUid;
  if (ctx.sessionNonce) {
    const nonce = ctx.sessionNonce.trim().replace(/[^A-Za-z0-9]/g, "").slice(0, 24).toLowerCase();
    if (nonce) sessionSlug = nonce;
  }
  return restored
    .replace("{session}", sessionSlug)
    .replace("{account}", accountSlug)
    .replace("{provider}", prov)
    .replace("{uuid}", uid)
    .replace("{short_uuid}", shortUid)
    .replace("{alias}", aliasSlug);
}

const PROXY_SCHEME_RE = /^(http|socks5|socks5h):\/\/(.*)$/i;

/**
 * 规范化静态代理 URL 为小写 `scheme://[user:pass@]host:port`（Rust `parse_account_proxy` + `format_account_proxy`）：
 * 支持 `socks://` / `socket5://` 别名、省略 scheme、`host:port:user:pass` 简写；要求显式端口、主机字符合法、无路径 / 查询。
 * 端口按十进制整数规范化（`08080` → `8080`，与 `url::Url` 一致；`0` 或 > 65535 视为非法），显式默认端口保留（`http://h:80` 键仍带 `:80`，与 Rust `port_or_known_default` 输出一致）。
 * 不合法时返回模板展开后的小写原文（与 Rust 回退一致），空串返回 `""`。
 */
function normalizeStaticProxyUrl(resolved: string): string {
  let raw = resolved.trim();
  if (!raw) return "";
  if (/\s/.test(raw)) return resolved.toLowerCase();
  if (/^socket5:\/\//i.test(raw)) raw = `socks5://${raw.slice(10)}`;
  else if (/^socks:\/\//i.test(raw)) raw = `socks5://${raw.slice(8)}`;
  if (!raw.includes("://")) {
    if (!raw.includes("@") && !raw.startsWith("[")) {
      const parts = raw.split(":");
      if (parts.length === 4 && parts[0] && parts[1] && /^\d+$/.test(parts[1]) && parts[2] && parts[3]) {
        raw = `http://${parts[2]}:${parts[3]}@${parts[0]}:${parts[1]}`;
      } else {
        raw = `http://${raw}`;
      }
    } else {
      raw = `http://${raw}`;
    }
  }
  const match = PROXY_SCHEME_RE.exec(raw);
  if (!match) return resolved.toLowerCase();
  const scheme = match[1].toLowerCase();
  let rest = match[2];
  if (rest.endsWith("/")) rest = rest.slice(0, -1);
  const at = rest.lastIndexOf("@");
  const userInfo = at >= 0 ? rest.slice(0, at) : "";
  const hostPort = at >= 0 ? rest.slice(at + 1) : rest;
  let host: string;
  let port: string;
  if (hostPort.startsWith("[")) {
    const close = hostPort.indexOf("]");
    if (close < 0) return resolved.toLowerCase();
    host = hostPort.slice(0, close + 1);
    port = hostPort.slice(close + 1);
    if (port.startsWith(":")) port = port.slice(1);
  } else {
    const colon = hostPort.indexOf(":");
    if (colon < 0) return resolved.toLowerCase();
    host = hostPort.slice(0, colon);
    port = hostPort.slice(colon + 1);
  }
  if (!host) return resolved.toLowerCase();
  if (!/^\d+$/.test(port)) return resolved.toLowerCase();
  const portNum = Number(port);
  if (portNum === 0 || portNum > 65535) return resolved.toLowerCase();
  const canonicalPort = String(portNum);
  if (!host.startsWith("[")) {
    const bareHost = host.toLowerCase();
    const isIpv4Literal = /^[0-9.]+$/.test(bareHost);
    if (!isIpv4Literal && !/^[a-z0-9._-]+$/.test(bareHost)) return resolved.toLowerCase();
  }
  const outScheme = scheme === "http" ? "http" : "socks5";
  return `${outScheme}://${userInfo ? `${userInfo}@` : ""}${host}:${canonicalPort}`.toLowerCase();
}

/** 仅这些 scheme 的 URL 才交给 `new URL` 解析凭据（其余如 `host:8080:user:pass` 会被当成 `host:` 伪 scheme，必须走 authority 扫描）。 */
const CREDENTIAL_BEARING_PROXY_SCHEME_RE = /^(?:https?|socks[45]h?):\/\//i;
const SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/s;
const HOST_PORT_USER_PASS_RE = /^([^\s:@/]+):(\d+):([^\s:@/]+):([^\s:@/]+)$/;

/** 在 `scheme://` 之后的 `rest` 中定位最后一个 `@`，丢弃其之前的全部 userinfo（含 `'` / `"` / `@` / `:` / `#` / `/` / 空白的密码片段一律不保留；`'` 是合法 userinfo 字符，不作终止符）。 */
function redactByLastAt(scheme: string, rest: string): string {
  const stop = rest.search(/[\s"<>]/);
  const token = stop < 0 ? rest : rest.slice(0, stop);
  const tail = stop < 0 ? "" : rest.slice(stop);
  const at = token.lastIndexOf("@");
  if (at >= 0) return `${scheme}://***${token.slice(at)}${tail}`;
  // token 内没有 `@`，但后面（例如含空白的非法密码）仍有 `@`：以整段最后一个 `@` 为界，宁可多脱敏。
  const lastAt = rest.lastIndexOf("@");
  return lastAt >= 0 ? `${scheme}://***${rest.slice(lastAt)}` : `${scheme}://${token}${tail}`;
}

/**
 * 严格脱敏单个代理 URL 的凭据，输出只保留 `scheme://[***@]host[:port]`，绝不泄露用户名 / 密码 / 会话模板片段：
 * 1. 合法 `http(s)` / `socks(4|5|h)` URL：`new URL` 解析后清空 `username` / `password`（只留 protocol + hostname + port）；
 * 2. 其余（含模板、`#` / `/` / 空白等导致解析失败的串，或无 scheme 的 `host:port:user:pass` / `user:pass@host:port` 简写）：
 *    在 authority 段内定位最后一个 `@` 并丢弃其之前的全部内容；四段冒号简写丢弃末两段。
 * 无凭据时原样保留主机部分；空串返回 `""`。仅用于单个代理 URL 字符串（文本级脱敏请用 accountHelpers 的 `redactProxyCredentialsInText`）。
 */
export function redactProxyCredentials(raw: string | null | undefined): string {
  const text = (raw ?? "").trim();
  if (!text) return "";
  if (CREDENTIAL_BEARING_PROXY_SCHEME_RE.test(text)) {
    try {
      const parsed = new URL(text);
      const hasCredentials = parsed.username !== "" || parsed.password !== "";
      const port = parsed.port ? `:${parsed.port}` : "";
      return `${parsed.protocol}//${hasCredentials ? "***@" : ""}${parsed.hostname}${port}`;
    } catch {
      // 含模板 / 特殊字符：退回 authority 扫描。
    }
  }
  const schemeMatch = SCHEME_RE.exec(text);
  if (schemeMatch) return redactByLastAt(schemeMatch[1].toLowerCase(), schemeMatch[2]);
  if (text.includes("@")) return `***${text.slice(text.lastIndexOf("@"))}`;
  const shorthand = HOST_PORT_USER_PASS_RE.exec(text);
  if (shorthand) return `${shorthand[1]}:${shorthand[2]}`;
  return text;
}

function runnableSubscriptionNodes(pool: ProxyPool): SubscriptionNode[] {
  return (pool.subscriptionNodes ?? []).filter((n) => n.enabled && !n.unsupported);
}

interface StaticPoolEntry {
  /** 与账号 `proxyPoolNodeId` 同构：手动代理为 `manual:<raw>`，订阅节点为节点 id。 */
  id: string;
  /** 手动静态代理的规范 URL；订阅节点 / 随机模板为 `null`（键退化为 `pool:<poolId>:node:<id>` 或判为动态）。 */
  url: string | null;
  /** 展示名（手动代理已脱敏凭据）。 */
  label: string;
  /** 命中后是否仍视为动态（如 `{rand}` 手动条目）。 */
  dynamic: boolean;
}

function buildStaticPoolEntries(pool: ProxyPool): StaticPoolEntry[] {
  const entries: StaticPoolEntry[] = [];
  for (const raw of pool.proxies ?? []) {
    const dynamic = proxyUrlHasRandTemplate(raw);
    const url = dynamic ? null : normalizeStaticProxyUrl(raw);
    entries.push({
      id: `manual:${raw}`,
      url,
      label: redactProxyCredentials(url || raw),
      dynamic,
    });
  }
  for (const node of runnableSubscriptionNodes(pool)) {
    entries.push({ id: node.id, url: null, label: node.name || node.id, dynamic: false });
  }
  return entries;
}

export interface AccountExitTarget {
  providerId: ProviderId;
  uuid?: string;
  proxyUrl?: string | null;
  proxyPoolId?: string | null;
  proxyPoolNodeId?: string | null;
  /** 仅用于展开 `{alias}` / `{session}` 模板（`AccountRecord` 可直接传入）。 */
  alias?: string | null;
  proxySessionNonce?: string | null;
}

export interface AccountExitResolution {
  /** 出口键：直连为 `""`；手动代理为规范小写 URL；池节点为 `pool:<poolId>:node:<nodeId>`；动态为 `dynamic:<uuid|new>`。 */
  key: string;
  /** 动态出口（轮换 / 随机 / 独立会话）不参与冲突判定。 */
  isDynamic: boolean;
  /** 无池无代理的本机直连。 */
  isDirect: boolean;
  /** 出口展示名（纯文本，调用方输出需转义；代理凭据已脱敏）。 */
  label: string;
}

/**
 * 解析一个账号（或新建草稿）的网络出口键，与 Rust `normalized_proxy_group` 同口径。
 * - 代理池：`dynamicRotating` 或任一手动代理含账号级模板 → 动态；否则按「手动代理 + 可运行订阅节点」列表，
 *   固定节点直接取，自动分配用 uuid 的 FNV-1a 下标；无 uuid 的草稿在单节点池直接命中，多节点池返回 `pool:<poolId>:auto`。
 * - 手动代理：`{rand}` → 动态；需 uuid 的模板在无 uuid 时视作动态独立；其余规范化为小写 URL。
 * - 无池无代理 → 直连（`key: ""`）。
 */
export function resolveAccountExitKey(state: ManagerSnapshot, target: AccountExitTarget): AccountExitResolution {
  const pools = state?.proxyPools ?? [];
  const uuid = (target.uuid ?? "").trim();
  const dynamicKey = `dynamic:${uuid || "new"}`;
  const poolId = (target.proxyPoolId ?? "").trim();
  if (poolId) {
    const pool = pools.find((p) => p.id === poolId);
    if (!pool) {
      return { key: `pool:${poolId}:missing`, isDynamic: true, isDirect: false, label: t("代理池 {0}", poolId) };
    }
    if (pool.dynamicRotating || (pool.proxies ?? []).some((p) => proxyUrlHasAccountTemplate(p))) {
      return { key: dynamicKey, isDynamic: true, isDirect: false, label: t("动态轮换出口") };
    }
    const entries = buildStaticPoolEntries(pool);
    const pref = (target.proxyPoolNodeId ?? "").trim();
    let chosen: StaticPoolEntry;
    if (pref) {
      const found = entries.find((e) => e.id === pref);
      if (found) {
        chosen = found;
      } else if (pref.startsWith("manual:")) {
        // 指向已不存在的手动代理：仍按 URL 规范化，保证与同样悬空的账号可比。
        const raw = pref.slice("manual:".length);
        const url = normalizeStaticProxyUrl(raw);
        chosen = { id: pref, url, label: redactProxyCredentials(url || raw), dynamic: proxyUrlHasRandTemplate(raw) };
      } else {
        // 指向已不存在的订阅节点：保留悬空 id 作键，只与同样悬空的账号相等。
        chosen = { id: pref, url: null, label: pref, dynamic: false };
      }
    } else if (entries.length > 0) {
      if (!uuid) {
        if (entries.length === 1) {
          chosen = entries[0];
        } else {
          return { key: `pool:${pool.id}:auto`, isDynamic: false, isDirect: false, label: `${pool.name} · ${t("自动分配")}` };
        }
      } else {
        chosen = entries[hashPoolNodeIndex(uuid, entries.length)];
      }
    } else {
      return { key: `pool:${pool.id}:empty`, isDynamic: false, isDirect: false, label: `${pool.name} · ${t("无可用节点")}` };
    }
    if (chosen.dynamic) {
      return { key: dynamicKey, isDynamic: true, isDirect: false, label: t("随机出口") };
    }
    if (chosen.url === null) {
      return { key: `pool:${pool.id}:node:${chosen.id}`, isDynamic: false, isDirect: false, label: `${pool.name} · ${chosen.label}` };
    }
    if (!chosen.url) {
      return { key: "", isDynamic: false, isDirect: true, label: t("本机直连") };
    }
    return { key: chosen.url, isDynamic: false, isDirect: false, label: redactProxyCredentials(chosen.url) };
  }
  const rawProxy = (target.proxyUrl ?? "").trim();
  if (!rawProxy) {
    return { key: "", isDynamic: false, isDirect: true, label: t("本机直连") };
  }
  if (proxyUrlHasRandTemplate(rawProxy)) {
    return { key: dynamicKey, isDynamic: true, isDirect: false, label: t("随机出口") };
  }
  const lowerRestored = unescapeTemplateBraces(rawProxy).toLowerCase();
  if (templateNeedsUuid(lowerRestored) && !uuid) {
    return { key: dynamicKey, isDynamic: true, isDirect: false, label: t("独立会话出口") };
  }
  const resolved = resolveProxyUrlTemplate(rawProxy, {
    providerId: target.providerId,
    uuid,
    alias: target.alias,
    sessionNonce: target.proxySessionNonce,
  });
  const normalized = normalizeStaticProxyUrl(resolved);
  if (!normalized) {
    return { key: "", isDynamic: false, isDirect: true, label: t("本机直连") };
  }
  return { key: normalized, isDynamic: false, isDirect: false, label: redactProxyCredentials(normalized) };
}

export interface SameExitConflictInfo {
  hasConflict: boolean;
  /** 当前出口为本机直连。 */
  isDirect: boolean;
  /** 当前出口展示名（纯文本）。 */
  exitLabel: string;
  /** 同平台、同出口的其他账号。 */
  peers: Array<{ uuid: string; alias: string }>;
}

/**
 * 在 `state.accounts` 中查找与 `target` 同平台（`providerId` 相同）、同出口（出口键相等）的其他账号。
 * 动态出口不参与；`target.uuid` 为空（新建草稿）时与该平台全部已存账号比较。
 */
export function findSamePlatformExitConflicts(state: ManagerSnapshot, target: AccountExitTarget): SameExitConflictInfo {
  const mine = resolveAccountExitKey(state, target);
  const empty: SameExitConflictInfo = { hasConflict: false, isDirect: mine.isDirect, exitLabel: mine.label, peers: [] };
  if (!state || mine.isDynamic) return empty;
  const peers: Array<{ uuid: string; alias: string }> = [];
  for (const acc of state.accounts ?? []) {
    if (!acc || acc.providerId !== target.providerId || acc.uuid === target.uuid) continue;
    const theirs = resolveAccountExitKey(state, acc);
    if (theirs.isDynamic || theirs.key !== mine.key) continue;
    peers.push({ uuid: acc.uuid, alias: sidebarAccountName(acc) || acc.alias || acc.uuid });
  }
  return { hasConflict: peers.length > 0, isDirect: mine.isDirect, exitLabel: mine.label, peers };
}

/** 便捷封装：以已存账号为 target。 */
export function findSameExitConflictsForAccount(
  state: ManagerSnapshot,
  account: AccountRecord | null | undefined
): SameExitConflictInfo | null {
  if (!account) return null;
  return findSamePlatformExitConflicts(state, account);
}

const ICON_WARN_TRIANGLE = `<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.5 14.5 13.5H1.5Z"/><path d="M8 7v3.2"/><path d="M8 12.4v.1"/></svg>`;

export interface SameExitWarningBannerOptions {
  /** 紧凑变体（弹窗内）。 */
  compact?: boolean;
  /** 附带「切换线路」按钮（需同时给出 `providerId` / `uuid`，复用 `data-recovery-action="edit-account"` 委托）。 */
  showSwitchAction?: boolean;
  providerId?: ProviderId;
  uuid?: string;
}

/**
 * 同出口琥珀色告警条 `.alma-isolation-warn`（`role="status"`）：
 * 列出最多 2 个同出口账号名（更多则写「等 N 个同平台账号」）与出口名，提示分配独立固定代理。
 * 无冲突返回 `""`。
 */
export function renderSameExitWarningBanner(
  conflict: SameExitConflictInfo | null | undefined,
  opts: SameExitWarningBannerOptions = {}
): string {
  if (!conflict || !conflict.hasConflict) return "";
  const peers = conflict.peers ?? [];
  const shownNames = peers
    .slice(0, 2)
    .map((p) => p.alias || p.uuid)
    .join("、");
  const names = peers.length > 2 ? `${shownNames} ${t("等 {0} 个同平台账号", peers.length)}` : shownNames;
  const compact = opts.compact === true;
  const showSwitch =
    opts.showSwitchAction === true && Boolean(opts.providerId) && Boolean(opts.uuid);
  const exitKind = conflict.isDirect ? "direct" : "proxy";
  const allNames = peers.map((p) => p.alias || p.uuid).join("、");
  return `
    <div class="alma-isolation-warn${compact ? " compact" : ""} is-${exitKind}" role="status" data-exit-kind="${exitKind}" data-exit-peer-count="${peers.length}"${allNames ? ` title="${escapeHtml(allNames)}"` : ""}>
      <span class="alma-isolation-warn-icon" aria-hidden="true">${ICON_WARN_TRIANGLE}</span>
      <span class="alma-isolation-warn-text">${tHtml("与 {0} 共用相同网络出口（{1}）", names, conflict.exitLabel)}${tHtml("，强风控平台建议分配独立固定代理")}</span>
      ${
        showSwitch
          ? `<button class="btn tiny alma-isolation-warn-action" type="button" data-recovery-action="edit-account" data-recovery-provider="${escapeHtml(opts.providerId ?? "")}" data-recovery-uuid="${escapeHtml(opts.uuid ?? "")}" title="${tHtml("为此账号切换独立代理线路")}">${tHtml("切换线路")}</button>`
          : ""
      }
    </div>
  `;
}

/* --------------------------------------------------------------------------
 * 3. 同平台群聊并发防撞检测
 * -------------------------------------------------------------------------- */

export interface GroupConcurrencyMember {
  providerId: ProviderId;
  uuid: string;
  alias?: string;
}

export interface SamePlatformGroupConflict {
  providerId: ProviderId;
  providerName: string;
  count: number;
  aliases: string[];
}

export interface SamePlatformConcurrencyWarning {
  groups: SamePlatformGroupConflict[];
  totalDuplicateAccounts: number;
}

/**
 * 按平台聚合群成员，保留 `count >= 2` 的平台（按 `count` 降序）；忽略 `api` / `cli` 外部成员。
 * 无冲突返回 `null`。`resolveProviderName` 用于把 `providerId` 映射为本地化短名。
 */
export function detectSamePlatformGroupConcurrency(
  members: ReadonlyArray<GroupConcurrencyMember>,
  resolveProviderName?: (pid: ProviderId) => string
): SamePlatformConcurrencyWarning | null {
  const byProvider = new Map<ProviderId, GroupConcurrencyMember[]>();
  for (const m of members ?? []) {
    if (!m || !m.providerId || m.providerId === "api" || m.providerId === "cli") continue;
    const list = byProvider.get(m.providerId);
    if (list) list.push(m);
    else byProvider.set(m.providerId, [m]);
  }
  const groups: SamePlatformGroupConflict[] = [];
  for (const [providerId, list] of byProvider) {
    if (list.length < 2) continue;
    const providerName = (resolveProviderName?.(providerId) || providerId).trim() || providerId;
    groups.push({
      providerId,
      providerName,
      count: list.length,
      aliases: list.map((m) => (m.alias || m.uuid).trim() || m.uuid),
    });
  }
  if (groups.length === 0) return null;
  groups.sort((a, b) => b.count - a.count || a.providerId.localeCompare(b.providerId));
  return {
    groups,
    totalDuplicateAccounts: groups.reduce((sum, g) => sum + g.count, 0),
  };
}

export interface SamePlatformGroupWarningOptions {
  /** `modal`：建群弹窗内提示条；`composer`：输入台上方紧凑胶囊。 */
  variant?: "modal" | "composer";
}

/**
 * 同平台多账号琥珀提示条 `.alma-concurrency-warn`（`role="status"`）：说明并发已自动错峰、强风控平台建议跨平台协同。
 * `warning` 为 `null` 时返回 `""`。
 */
export function renderSamePlatformGroupWarning(
  warning: SamePlatformConcurrencyWarning | null | undefined,
  opts: SamePlatformGroupWarningOptions = {}
): string {
  if (!warning || !warning.groups || warning.groups.length === 0) return "";
  const variant = opts.variant === "composer" ? "composer" : "modal";
  const detail = warning.groups.map((g) => t("{0} 个 {1}", g.count, g.providerName)).join("、");
  const aliases = warning.groups.flatMap((g) => g.aliases).join("、");
  const summary =
    variant === "composer"
      ? tHtml("同平台多账号（{0}），并发已自动错峰", detail)
      : `${tHtml("包含同平台多账号（{0}）", detail)}${tHtml("，并发发送已自动启用错峰延迟；强风控平台建议优先跨平台协同")}`;
  return `
    <div class="alma-concurrency-warn ${variant}" role="status" data-concurrency-groups="${warning.groups.length}"${aliases ? ` title="${escapeHtml(aliases)}"` : ""}>
      <span class="alma-concurrency-warn-icon" aria-hidden="true">${ICON_WARN_TRIANGLE}</span>
      <span class="alma-concurrency-warn-text">${summary}</span>
    </div>
  `;
}
